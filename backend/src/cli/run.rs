//! `outhey run` / `serve` / `worker` — the runtime.
//!
//! One code path for all three. `run` is the default and the compose command:
//! HTTP and workers on the same tokio runtime, which is safe here for a
//! specific reason — **no job in this product holds a CPU for long.** Every one
//! is dominated by network I/O, and the three genuinely CPU-bound operations
//! (Argon2 verification, DKIM signing, large CSV parsing) each go to
//! `spawn_blocking` so they cannot stall the HTTP reactor
//! (design-backend.md §5.4).
//!
//! # The boot sequence
//!
//! Ordered, and every step logs one line. A failure names the variable or the
//! resource, never a stack trace as the primary output
//! (design-ops-security.md §6.1).
//!
//! 1. Connect to Postgres, retrying while it comes up.
//! 2. Compare the schema to this binary; migrate or refuse.
//! 3. Mark readiness per subsystem.
//! 4. Start the subsystems this mode runs.
//! 5. Print the banner, including the setup URL when bootstrap is pending.
//! 6. `/readyz` turns 200.
//!
//! # Shutdown
//!
//! `/readyz` goes 503 **immediately**, before anything stops accepting, so a
//! load balancer drains while the process can still answer. Then the HTTP
//! server stops accepting and lets in-flight requests finish, and workers stop
//! claiming while in-flight jobs run to completion — a job interrupted mid-SMTP
//! manufactures exactly the indeterminate state design-backend.md §9.4 exists
//! to avoid.

#![allow(clippy::print_stdout, reason = "the boot banner is CLI output")]

use std::sync::Arc;

use anyhow::{Context as _, Result};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tp_app::{AppCtx, CtxParts};
use tp_db::Roles;

use crate::config::Effective;
use crate::{banner, signals, telemetry};

/// Run the roles this invocation asked for.
pub(crate) fn execute(effective: Effective, roles: Roles) -> Result<i32> {
    let worker_threads =
        std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .thread_name("tp-rt")
        .enable_all()
        .build()
        .context("building the tokio runtime")?;

    let code = runtime.block_on(run(effective, roles));

    // Give in-flight metric and trace exports a bounded window, then hard-stop.
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    code
}

#[expect(
    clippy::too_many_lines,
    reason = "the boot sequence is one ordered list; splitting it hides the order"
)]
async fn run(effective: Effective, roles: Roles) -> Result<i32> {
    let Effective {
        config, warnings, ..
    } = effective;

    let shutdown = CancellationToken::new();
    let tracker = TaskTracker::new();
    let metrics = telemetry::init_metrics().ok();
    telemetry::describe_metrics();

    // 1. Database.
    let pool = tp_db::connect(&config.database, roles)
        .await
        .context("connecting to the database")?;
    let server_version = server_version(&pool).await;

    // 2. Schema gate.
    let migration_report = tp_db::assert_compatible(
        config.database.migration_dsn(),
        config.database.auto_migrate,
    )
    .await?;

    // 3. Context and readiness.
    //
    // The job registry is attached here and nowhere else. Without it the
    // process serves HTTP and performs no background work whatsoever — no
    // sending, warmup, DNS checking, importing or ingest — while looking
    // perfectly healthy. `registry()` fails on a duplicate kind, so that is a
    // startup error rather than two handlers racing for the same jobs.
    let worker_id = uuid::Uuid::new_v4();
    let registry = crate::jobs::registry(worker_id)?;
    let registered_kinds = registry.len();

    // The keyring is attached to the context, not just validated and dropped.
    // Every path that opens a mailbox credential, an OAuth token or a DKIM
    // private key reads it from here; without it the sending path is inert
    // however healthy the process looks.
    let keyring = Arc::new(build_keyring(&config)?);
    let key_versions = keyring.versions().len();

    let ctx = AppCtx::build(
        CtxParts::new(pool, config, shutdown.clone())
            .with_jobs(registry)
            .with_workflow_traces()
            .with_keyring(Arc::clone(&keyring)),
    );
    tracing::info!(
        worker_id = %worker_id,
        kinds = registered_kinds,
        "job handlers registered"
    );
    ctx.readiness().set_database(true);
    ctx.readiness().set_migrations(true);

    // The keyring is structurally validated during config load. This is the
    // second, stronger check: does it actually cover the ciphertext already in
    // this database? A keyring missing a version that encrypted existing rows
    // orphans those rows silently — every affected mailbox would have to be
    // reconnected by hand — so booting is refused instead.
    //
    // design-ops-security.md §6.2's last table row specifies this, and
    // `KeyError::VersionRegression` was written for it. Until now nothing called
    // it, so the check existed and never ran.
    check_encryption_keyring(&ctx, &keyring, key_versions).await?;
    ctx.readiness().set_encryption(true);

    metrics::gauge!(
        "outhey_build_info",
        "version" => ctx.build_info().version,
        "git_sha" => ctx.build_info().git_sha.unwrap_or("unknown"),
    )
    .set(1.0);

    // 4. Subsystems.
    if roles.contains(Roles::WORKER) {
        tracker.spawn(crate::cli::worker::supervise(ctx.clone(), shutdown.clone()));
        ctx.readiness().set_workers(true);
    }

    let listener = if roles.contains(Roles::SERVE) {
        let listener = tokio::net::TcpListener::bind(ctx.config().bind_addr)
            .await
            .with_context(|| {
                format!(
                    "binding {}. Another process may already hold the port; \
                     set TP_BIND_ADDR to change it.",
                    ctx.config().bind_addr
                )
            })?;
        let local = listener.local_addr().unwrap_or(ctx.config().bind_addr);
        let app = tp_api::router(ctx.clone(), metrics.clone());
        let serve_token = shutdown.clone();
        tracker.spawn(async move {
            // `into_make_service_with_connect_info` is what puts the peer
            // address into the request extensions. Without it the rate
            // limiter's `client_ip` sees no peer, and on a deployment with no
            // `TP_TRUSTED_PROXIES` configured it declines to apply any IP
            // policy at all rather than pool every caller into one bucket —
            // so a directly-exposed instance would be entirely unlimited.
            if let Err(error) = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move { serve_token.cancelled().await })
            .await
            {
                tracing::error!(%error, "the HTTP server stopped");
            }
        });
        Some(local)
    } else {
        None
    };

    if let Some(addr) = metrics_listener(&ctx, metrics.as_ref()) {
        let metrics = metrics.clone();
        let token = shutdown.clone();
        tracker.spawn(async move {
            serve_metrics(addr, metrics, token).await;
        });
    }

    // 4b. The price audit — loud, and deliberately not a boot gate.
    spawn_price_check(&ctx, &tracker, shutdown.clone());

    tracker.close();

    // 5. Banner.
    let bootstrap = banner::bootstrap_state(&ctx).await;
    print!(
        "{}",
        banner::render(&banner::BootReport {
            build: ctx.build_info(),
            warnings: warnings.clone(),
            server_version,
            migrations: migration_report.banner_line(),
            key_source: if ctx.config().security.encryption_key_was_generated {
                "generated"
            } else {
                "env"
            },
            key_version: ctx
                .config()
                .security
                .encryption_keys
                .first()
                .map(|key| key.version),
            workers: roles
                .contains(Roles::WORKER)
                .then(|| ctx.config().worker.concurrency),
            listening: listener,
            public_url: ctx.config().public_url_base(),
            registration_disabled: ctx.config().security.disable_registration,
            bootstrap,
        })
    );
    for warning in &warnings {
        tracing::warn!("{warning}");
    }

    // 6. Ready.
    signals::wait_for_shutdown(&shutdown).await;
    ctx.readiness().begin_drain();
    tracing::info!("shutdown signalled; /readyz is now 503 and the drain has started");

    let grace = signals::clamp_grace(ctx.config().shutdown_timeout);
    tokio::select! {
        result = tokio::time::timeout(grace, tracker.wait()) => if let Ok(()) = result {
            ctx.shutdown_traces().await;
            tracing::info!("clean shutdown");
            Ok(0)
        } else {
            tracing::warn!(?grace, "grace period expired; forcing");
            Ok(signals::EXIT_DRAIN_TIMEOUT)
        },
        () = signals::second_signal() => {
            tracing::warn!("second signal; exiting immediately");
            Ok(signals::EXIT_INTERRUPTED)
        }
    }
}

/// Compare each plan with the price that Stripe would charge, in the background, at boot.
///
/// Checkout makes the same comparison and refuses a price that differs, so this only tells the
/// operator early. It never stops the boot: an outage at Stripe must not stop sending, the inbox or
/// an export. An instance with billing off makes no task and no client.
fn spawn_price_check(ctx: &AppCtx, tracker: &TaskTracker, shutdown: CancellationToken) {
    let service = tp_app::services::billing::BillingService::new(ctx.clone());
    if !service.enabled() {
        return;
    }
    tracker.spawn(async move {
        let checked = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            checked = service.check_prices() => checked,
        };
        let checked = match checked {
            Ok(checked) => checked,
            Err(error) => {
                tracing::warn!(%error, "the plan prices were not compared with Stripe");
                return;
            }
        };
        let mut wrong = 0_u32;
        for (plan, price) in &checked {
            if let Err(error) = price {
                wrong = wrong.saturating_add(1);
                tracing::error!(
                    plan = plan.key,
                    %error,
                    "nobody can buy this plan. Run scripts/stripe-plans.mjs"
                );
            }
        }
        metrics::gauge!("outhey_billing_price_mismatches").set(f64::from(wrong));
        if wrong == 0 {
            tracing::info!(plans = checked.len(), "the plan prices match Stripe");
        }
    });
}

/// The address for the separate metrics listener, when one should exist.
fn metrics_listener(
    ctx: &AppCtx,
    metrics: Option<&Arc<dyn tp_api::MetricsRenderer>>,
) -> Option<std::net::SocketAddr> {
    let observability = &ctx.config().observability;
    if !observability.metrics_enabled || metrics.is_none() {
        return None;
    }
    observability.metrics_bind_addr
}

/// Serve `/metrics` on its own listener, separate from the app port.
///
/// The point of the separate listener is that publishing the app port never
/// publishes the metrics. Config validation already refuses a non-loopback bind
/// with no token.
async fn serve_metrics(
    addr: std::net::SocketAddr,
    metrics: Option<Arc<dyn tp_api::MetricsRenderer>>,
    shutdown: CancellationToken,
) {
    let Some(metrics) = metrics else {
        return;
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%error, %addr, "cannot bind the metrics listener");
            return;
        }
    };
    tracing::info!(%addr, "metrics listener started");

    let app = axum::Router::new().route(
        "/metrics",
        axum::routing::get(move || {
            let metrics = metrics.clone();
            async move {
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    metrics.render(),
                )
            }
        }),
    );

    if let Err(error) = axum::serve(listener, app)
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await
    {
        tracing::error!(%error, "the metrics listener stopped");
    }
}

/// `PostgreSQL 17.2` for the banner, or `None` if the string is unfamiliar.
async fn server_version(pool: &sqlx::PgPool) -> Option<String> {
    let raw: String = sqlx::query_scalar("select version()")
        .fetch_one(pool)
        .await
        .ok()?;
    // "PostgreSQL 17.2 (Debian ...) on x86_64-pc-linux-gnu, compiled by ..."
    let mut parts = raw.split_whitespace();
    let product = parts.next()?;
    let version = parts.next()?;
    Some(format!("{product} {version}"))
}

/// Refuse to boot on a keyring that cannot decrypt what is already stored.
///
/// Runs after migrations and before the listener starts. It spans every
/// workspace deliberately: one omitted is one whose stored credentials this
/// check cannot vouch for.
fn build_keyring(config: &tp_app::config::AppConfig) -> Result<tp_db::crypto::master::Keyring> {
    use secrecy::ExposeSecret as _;

    let configured = &config.security.encryption_keys;
    if configured.is_empty() {
        anyhow::bail!(
            "no encryption key is configured. Generate one:\n    outhey gen-secrets --write .env"
        );
    }

    tp_db::crypto::master::Keyring::from_versions(
        configured
            .iter()
            .map(|key| (key.version, key.material.expose_secret().as_bytes())),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))
}

/// Refuse to boot on a keyring that cannot decrypt what is already stored.
async fn check_encryption_keyring(
    ctx: &AppCtx,
    keyring: &tp_db::crypto::master::Keyring,
    key_versions: usize,
) -> Result<()> {
    let workspaces = {
        let mut conn = tp_db::tx::WorkspaceScope::system()
            .acquire(ctx.pool())
            .await?;
        tp_db::repo::workspace::all_ids(&mut conn).await?
    };

    tp_db::crypto::rotate::check_keyring_covers_database(ctx.pool(), keyring, &workspaces)
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "{error}\n\nThis instance has encrypted rows that the configured keyring cannot \
                 decrypt. Restore the missing key version, or complete rotation before starting."
            )
        })?;

    tracing::info!(
        versions = key_versions,
        workspaces = workspaces.len(),
        "encryption keyring covers every stored key version"
    );
    Ok(())
}
