//! `system` endpoints — what this instance is and what it can do.
//!
//! `GET /api/v1/system/info` is "the first thing a bug report should contain"
//! (design-api.md §7), and it is also what the frontend reads at boot: SPEC.md
//! §7.21 fixes runtime configuration as coming from here rather than being
//! baked into the build, so one image serves every instance.
//!
//! Nothing here is a secret. `providers_configured` reports *whether* a
//! credential is present, never any part of it, and the list is exactly what a
//! screen needs to say "connect Google" versus "ask your operator to configure
//! the Google app".

use axum::Json;
use axum::extract::State;
use tp_app::AppCtx;
use tp_app::services::notification::NotificationService;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(info))
}

/// What the instance is, and which optional surfaces are usable.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SystemInfo {
    /// Always `"system_info"`.
    pub object: &'static str,
    /// Crate version.
    pub version: String,
    /// The commit this was built from, when the build supplied one. `null`
    /// rather than a fabricated value on a local build.
    pub git_sha: Option<String>,
    /// RFC 3339 build timestamp, when the build supplied one.
    pub built_at: Option<String>,
    /// Highest migration this binary embeds.
    pub schema_version: i64,
    /// How many migrations it embeds.
    pub migration_count: usize,
    /// The public URL every link is built from.
    pub public_url: String,
    /// `run`, `serve` or `worker`.
    pub mode: String,
    /// Whether Stripe is switched on. Off means no billing route is mounted and
    /// every entitlement is unlimited.
    pub billing_enabled: bool,
    /// Whether public self-signup is closed. Default-closed.
    pub registration_disabled: bool,
    /// Whether a session may be established with a password.
    pub password_login_enabled: bool,
    /// Which optional integrations have credentials configured.
    pub providers_configured: ProvidersConfigured,
    /// Instance-wide switches a screen needs to know about.
    pub features: Features,
    /// Job kinds this build can execute. Empty on a build with no handlers
    /// registered, which is honest rather than reassuring.
    pub job_kinds: Vec<String>,
    /// Seconds since this process started.
    pub uptime_seconds: i64,
}

/// Which optional credentials are present. Booleans only.
///
/// A flat set of independent yes/no facts, each answering "can this screen offer
/// that path". They do not form a state machine and folding them into one would
/// invent combinations that cannot occur.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per optional integration"
)]
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ProvidersConfigured {
    /// The operator's own Google OAuth app, for connecting Google mailboxes.
    pub google_oauth: bool,
    /// The operator's own Microsoft OAuth app.
    pub microsoft_oauth: bool,
    /// Single sign-on.
    pub oidc: bool,
    /// Whether the instance can send its own mail. When false, invitations show a
    /// copyable link and password resets are issued from the CLI — the product
    /// still works completely.
    pub transactional_smtp: bool,
    /// A model provider. When false, AI screens say so and never error.
    pub llm: bool,
    /// Object storage. `local` is fully supported and is the default.
    pub object_storage: bool,
}

/// Instance-wide switches.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per instance-wide switch"
)]
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct Features {
    /// Open and click tracking. **Off by default** — open rates are unreliable
    /// in both directions and a pixel is a deliverability cost.
    pub tracking: bool,
    /// App-managed certificates for tracking domains.
    pub acme: bool,
    /// Read-only shareable campaign reports.
    pub public_share_links: bool,
    /// The local MCP server.
    pub mcp: bool,
    /// Whether workspaces may store their own provider keys.
    pub workspace_provider_keys: bool,
    /// The default timezone new workspaces get.
    pub default_timezone: String,
}

/// Instance information.
#[utoipa::path(
    get,
    path = "/system/info",
    tag = "system",
    responses((status = 200, description = "Instance information", body = SystemInfo)),
)]
async fn info(State(ctx): State<AppCtx>) -> Json<SystemInfo> {
    let config = ctx.config();
    let build = ctx.build_info();

    Json(SystemInfo {
        object: "system_info",
        version: build.version.to_owned(),
        git_sha: build.git_sha.map(str::to_owned),
        built_at: build.built_at.map(str::to_owned),
        schema_version: tp_db::migrate::binary_version(),
        migration_count: build.migration_count,
        public_url: config.public_url_base(),
        mode: config.mode.to_string(),
        billing_enabled: config.billing.enabled,
        registration_disabled: config.security.disable_registration,
        password_login_enabled: config.security.allow_password_login,
        providers_configured: ProvidersConfigured {
            google_oauth: config.security.oauth.google_configured(),
            microsoft_oauth: config.security.oauth.microsoft_configured(),
            oidc: config.security.oidc.is_some(),
            transactional_smtp: NotificationService::new(ctx.clone()).mail_configured(),
            llm: config.llm.is_configured(),
            object_storage: config.storage.provider != "local",
        },
        features: Features {
            tracking: config.features.tracking_enabled,
            acme: config.features.acme_enabled,
            public_share_links: config.features.public_share_links,
            mcp: config.features.mcp_enabled,
            workspace_provider_keys: config.llm.allow_workspace_provider_keys,
            default_timezone: config.features.default_timezone.clone(),
        },
        job_kinds: ctx.jobs().kinds().into_iter().map(str::to_owned).collect(),
        uptime_seconds: ctx.uptime_seconds(),
    })
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use http::{Request, StatusCode};
    use tower::ServiceExt as _;

    async fn call() -> serde_json::Value {
        let response = crate::router(crate::test_support::ctx(), None)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/system/info")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("infallible");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body reads");
        serde_json::from_slice(&bytes).expect("valid json")
    }

    #[tokio::test]
    async fn info_reports_the_build_and_the_schema() {
        let body = call().await;
        assert_eq!(body["object"], "system_info");
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        assert!(body["migration_count"].as_u64().is_some_and(|n| n >= 76));
        assert!(body["schema_version"].as_i64().is_some_and(|v| v > 0));
    }

    #[tokio::test]
    async fn info_reports_the_default_security_posture() {
        let body = call().await;
        assert_eq!(
            body["registration_disabled"], true,
            "public self-signup is default-closed"
        );
        assert_eq!(body["billing_enabled"], false);
    }

    #[tokio::test]
    async fn nothing_optional_is_configured_on_a_bare_instance() {
        let body = call().await;
        let providers = &body["providers_configured"];
        for key in [
            "google_oauth",
            "microsoft_oauth",
            "oidc",
            "transactional_smtp",
            "llm",
            "object_storage",
        ] {
            assert_eq!(providers[key], false, "{key} should not be configured");
        }
        assert_eq!(
            body["features"]["tracking"], false,
            "tracking is off by default"
        );
    }

    #[tokio::test]
    async fn the_response_carries_no_secret_material() {
        let body = call().await;
        let text = body.to_string();
        // `for_tests` sets a recognisable key; if any field ever leaked a
        // credential this is where it would show.
        assert!(
            !text.contains("0123456789abcdef"),
            "the encryption key leaked"
        );
        assert!(!text.contains("postgres://"), "the database DSN leaked");
        // `password_login_enabled` legitimately contains the word; what must
        // never appear is a value.
        assert!(!text.contains("\"test\""), "the database password leaked");
        assert!(
            !text.contains("secret"),
            "something named `secret` is exposed"
        );
    }

    #[tokio::test]
    async fn a_build_with_no_job_handlers_says_so_rather_than_pretending() {
        let body = call().await;
        assert_eq!(
            body["job_kinds"].as_array().map(Vec::len),
            Some(0),
            "WP-01 registers no handlers; the list must be empty, not absent"
        );
    }

    #[tokio::test]
    async fn the_endpoint_appears_in_the_openapi_document() {
        let response = crate::router(crate::test_support::ctx(), None)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/openapi.json")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("infallible");
        let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body reads");
        let spec: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert!(
            spec["paths"]["/system/info"]["get"].is_object(),
            "an annotated handler must appear in the document without anyone editing openapi.rs"
        );
    }
}
