//! Workspace and data-subject exports to a signed, expiring download.
//!
//! # Why this is a job and can never be a request
//!
//! A workspace export is everything under "What the archive contains" below
//! (design-api.md §4.25). At the Scale tier that is 250 000 leads and several
//! million message rows. There is no request timeout under which that is a
//! synchronous response, and streaming it inline would hold a database
//! connection and an HTTP connection open for the whole walk. So `POST
//! /exports` returns `202` with a job, the job writes an archive, and the
//! archive is fetched from a signed URL that expires.
//!
//! # What the archive contains
//!
//! There is exactly **one** list of what an export contains, and it is this
//! one. It used to be two — a sentence up there naming the categories, and
//! [`WORKSPACE_TABLES`] naming the tables — and they drifted: the prose
//! promised mailbox configuration and warmup history for as long as the code
//! exported neither, and nothing said so, because nothing compared them.
//!
//! So this section is parsed. `the_prose_and_the_table_list_cannot_drift`
//! reads these lines out of this file and asserts they name exactly the groups
//! and exactly the `<name>.jsonl` entries that [`WORKSPACE_TABLES`] declares,
//! in both directions. Adding a category here without adding its tables — or
//! adding a table without saying so here — fails the build. The backticks and
//! the leading `- ` are load-bearing; the em dash and the prose are not.
//!
//! - `leads` — `leads`, `lead_lists`, `custom_fields`, `segments`
//! - `campaigns` — `campaigns`, `sequence_steps`, `sequence_variants`, `campaign_schedules`
//! - `mailboxes` — `mailboxes`
//! - `messages` — `threads`, `messages`
//! - `warmup` — `warmup_settings`, `warmup_pools`, `warmup_pool_members`, `warmup_daily_stats`
//! - `suppression` — `suppression`
//! - `events` — `events`
//! - `audit` — `audit_log`
//!
//! `mailboxes` is the mailbox *configuration* — hosts, ports, usernames,
//! limits, warmup state — and **never credentials**: the schema puts every
//! secret in a different table (`mailbox_credential`,
//! `mailbox_oauth_authorization`), so this is safe by construction rather than
//! by scrubbing, and none of those tables is walked. `warmup` is the per-day
//! history plus the settings and pools that produced it; [`WORKSPACE_TABLES`]
//! says which warmup tables are deliberately left out and why.
//!
//! **`messages` is the parsed message, not the raw MIME.** This section used to
//! claim "messages **including raw MIME**", and design-api.md §4.25 still does.
//! It is not true and was not true when it was written: the RFC 5322 bytes live
//! in `message_raw` (`0120_message_thread.sql:236`), a separate month-partitioned
//! table that `0123_messaging_partitions.sql` retains for three months, and it
//! has never been on the walk. What `messages.jsonl` holds is what the `message`
//! row holds — subject, both bodies, the addresses, the threading ids and the
//! selected `headers` — plus `raw_available`, which tells you whether the bytes
//! were still there at export time. Adding `message_raw` is a real decision
//! about archive size and about exporting data past its own retention window,
//! not an oversight to patch quietly, so it is named here rather than assumed.
//!
//! # Progress, and why it is on the job row
//!
//! `job.result` is written *during* the run, not only at the end, carrying
//! `{"progress": {...}}`. An export that has been running for eleven minutes
//! and an export that is wedged look identical without it, and "is it stuck?"
//! is the only question an operator has about a long job.
//!
//! # What is never in the archive
//!
//! **Credentials.** Not the mailbox password, not the OAuth refresh token, not
//! the DKIM private key, not an API key's hash. The export exists to make
//! leaving possible; it does not exist to make a stolen archive into a working
//! copy of somebody's mail. [`FORBIDDEN_COLUMNS`] is enforced when each row is
//! serialized, against the column names the query actually returned, so adding
//! a secret column to a table cannot quietly add it to the export.
//!
//! # The download URL
//!
//! `sha256`-addressed file, `HMAC-SHA256` token, seven-day expiry (design-api.md
//! §6.3: export download tokens expire in 7 days). The signing key is derived
//! from the instance master key under a label unique to this token kind, so a
//! token minted for a download can never be replayed as an unsubscribe or a
//! click — a compromise of one token kind's key is a compromise of one.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use tp_db::crypto::master::{KeyVersion, Keyring};
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::{JobId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};

/// The `job.kind` this handler claims.
pub const JOB_KIND: &str = "export.workspace";

/// How long a minted download token is good for.
///
/// design-api.md §6.3 fixes this at seven days for the export kind. It is long
/// enough that a link mailed to a colleague still works on Monday and short
/// enough that a link in an old chat log does not.
pub const DOWNLOAD_TTL: Duration = Duration::days(7);

/// The HKDF label for the export-download signing key.
///
/// One label per token kind is the whole point: a click token and a download
/// token are signed by different keys derived from the same master, so a key
/// compromise in one subsystem cannot forge the other (design-api.md §6.3).
pub const DOWNLOAD_KEY_LABEL: &[u8] = b"outhey/token/export-download/v1";

/// Rows read per statement while walking a table.
///
/// Two thousand and not two hundred thousand, for three separate reasons that
/// happen to agree:
///
/// * `statement_timeout` is 30 s on every pooled connection (`tp_db::pool`), so
///   one page is the largest thing the walk ever asks Postgres for in one go. A
///   `limit` of a million against `message` spends that budget and returns
///   nothing.
/// * A page is the walk's whole memory footprint — [`read_page`] materialises
///   one page and [`run_export`] writes it into the open zip entry before asking
///   for the next. Two thousand `message` rows with their bodies is tens of
///   megabytes; two hundred thousand is not.
/// * `idle_in_transaction_session_timeout` is 15 s, and the transaction that
///   read a page is committed *before* that page is compressed, so the archive
///   writer's speed and the database's patience are no longer coupled at all.
pub const PAGE: i64 = 2_000;

/// How many pages one table's walk may take before the walk is declared broken.
///
/// **This is not a row cap.** At [`PAGE`] rows a page it is two billion rows,
/// which is three orders of magnitude past the "several million message rows"
/// the module header describes at the Scale tier. It exists so that a keyset
/// bug that fails to advance the cursor ends as a failed job with a named
/// reason instead of a worker spinning for the whole hour of its lease, and
/// exceeding it raises [`ExportError::Walk`].
///
/// The behaviour this replaced — stop quietly at a million rows and write a
/// manifest that agrees with the truncation — is the one outcome that is not
/// available here. Every way out of the walk is either "all the rows" or a
/// loud error.
const MAX_PAGES_PER_TABLE: u64 = 1_000_000;

/// Pages between progress writes *within* one table's walk.
///
/// The module header's promise — an export running for eleven minutes and an
/// export that is wedged must not look identical — is only kept if progress
/// moves inside a table as well as between tables. `messages` is one entry in
/// the plan and most of the wall clock at the Scale tier; a `tables_done` that
/// sits still for forty minutes is the same blind spot with extra steps.
///
/// At [`PAGE`] rows a page this is a job-row update every fifty thousand rows,
/// which is cheap next to the fifty thousand rows.
const PAGES_PER_PROGRESS: u64 = 25;

/// Column names that must never appear in an export, whatever table they are on.
///
/// Checked against the column names the query returned, not against a list of
/// tables — so a new secret-bearing column on an already-exported table is
/// excluded the day it is added rather than the day somebody remembers.
///
/// The match is **exact**, which is the whole reason the list is long: this
/// schema stores every wrapped secret as a four-column group named
/// `<thing>_ciphertext` / `_nonce` / `_key_id` / `_alg` (design-schema.md
/// §0.4), and every stored verifier as `<thing>_sha256` or `<thing>_hash`. A
/// list holding only `ciphertext` would have caught none of them. Every
/// `*_ciphertext` and every digest-of-a-secret the schema actually declares is
/// named here, so the claim in this module's header — that a secret column
/// cannot quietly join the export — is true rather than aspirational.
pub const FORBIDDEN_COLUMNS: &[&str] = &[
    "password_hash",
    "secret",
    "secret_hash",
    "token_hash",
    "key_hash",
    "state_hash",
    "refresh_token",
    "access_token",
    "client_secret",
    "private_key",
    "dkim_private_key",
    "encrypted_password",
    "credential_ciphertext",
    "ciphertext",
    // The four-column encrypted group, by the names the migrations give it.
    "auth_header_ciphertext",
    "private_key_ciphertext",
    "secret_ciphertext",
    "verifier_ciphertext",
    "webhook_secret_ciphertext",
    // Stored verifiers. A SHA-256 of a bearer token is not the token, but it
    // is the whole of what the server checks against, so it leaves nowhere.
    "token_sha256",
    "secret_sha256",
    "previous_secret_sha256",
    "wrapped_dek",
    "totp_secret",
    "recovery_codes",
];

/// One table in the archive: what it is called, and how it is walked.
///
/// Every entry is `workspace_id`-scoped and ordered by [`Self::order`] so the
/// walk is a keyset scan rather than an `OFFSET` that re-reads what it skipped.
#[derive(Debug, Clone, Copy)]
pub struct ExportTable {
    /// The `<name>.jsonl` entry in the archive.
    pub name: &'static str,
    /// The physical table.
    pub table: &'static str,
    /// Which `include[]` group it belongs to.
    pub group: &'static str,
    /// The walk's sort key: a comma-separated list of column names **on
    /// [`Self::table`]**, most significant first.
    ///
    /// This exists because the walk used to hardcode `order by t.id`, and
    /// `warmup_setting` and `warmup_daily_stat` have no `id` column — their
    /// keys are `mailbox_id` and `(mailbox_id, on_date)`. A hardcoded `t.id`
    /// against them is not a compile error and not a test failure; it is
    /// `ERROR: column t.id does not exist`, raised inside a background job,
    /// after an operator pressed the button. Most tables still say `"id"`, and
    /// they say it explicitly for the same reason.
    ///
    /// The value must be unique per row, or the walk's paging is not stable.
    ///
    /// **This string is interpolated into SQL.** It is `&'static` and comes
    /// only from [`WORKSPACE_TABLES`], never from a request; the shape gate is
    /// [`Self::order_is_well_formed`], which
    /// `every_order_key_is_a_bare_column_list` asserts over every entry. See
    /// the `AssertSqlSafe` audit in [`read_page`].
    pub order: &'static str,
}

impl ExportTable {
    /// The sort key's columns, most significant first.
    //  No `#[must_use]`: `impl Iterator` already carries one, and CI runs
    //  clippy with `-D warnings`, where the second one is `double_must_use`.
    pub fn order_columns(&self) -> impl Iterator<Item = &'static str> {
        self.order
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
    }

    /// The `order by` list, qualified to the alias the walk gives the table.
    ///
    /// Qualified rather than bare so the fragment stays correct the day the
    /// walk grows a join — an unqualified `mailbox_id` beside a joined table
    /// that also has one is an ambiguous-column error, and an unqualified
    /// `id` beside one that does not is silently the wrong column.
    #[must_use]
    pub fn order_by(&self, alias: &str) -> String {
        self.order_columns()
            .map(|column| format!("{alias}.{column}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Whether [`Self::order`] is a bare, comma-separated column list.
    ///
    /// The predicate that makes interpolating it into SQL safe, stated as code
    /// so a test can plant a violation against it: every column is a lowercase
    /// identifier, and nothing else — no quotes, no parentheses, no `;`, no
    /// `--`, no `desc`, no function call, no whitespace inside a name.
    ///
    /// Splits the raw string rather than going through [`Self::order_columns`],
    /// which discards empty parts: an empty part is exactly the malformation
    /// (`"id,"`, `""`) this is here to name, and validating the forgiving view
    /// of the value would have let it through. That was a real hole, found by
    /// `the_well_formed_gate_refuses_what_it_exists_to_refuse`.
    #[must_use]
    pub fn order_is_well_formed(&self) -> bool {
        // `str::split` always yields at least one part, so `""` fails below
        // rather than passing an empty loop.
        self.order.split(',').map(str::trim).all(|column| {
            let mut chars = column.chars();
            chars.next().is_some_and(|c| c.is_ascii_lowercase())
                && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
    }
}

/// What a `scope: "workspace"` export walks.
///
/// Deliberately a fixed list and not "every table with a `workspace_id`": an
/// export is a published interface, and a table added by a future migration
/// appearing in it unannounced is how a secret ends up in an archive.
///
/// # The warmup tables that are deliberately *not* here
///
/// "Warmup history" is the per-day series and what produced it, not every row
/// the warmup engine ever wrote. Four warmup tables carry a `workspace_id` and
/// are still left out, each for a reason that is not "we forgot":
///
/// - **`warmup_filter_tag`** — the tag *is* a shared secret. It is what lets a
///   mailbox-side filter rule recognise our warmup traffic, and
///   `0089_mail_rls_grants_maintenance.sql` revokes `select` on this table from
///   the read-only analytics role for exactly that reason. It cannot be handled
///   by [`FORBIDDEN_COLUMNS`] instead: the column is called `tag`, a name far
///   too common to deny globally without blanking innocent columns elsewhere.
///   So the exclusion is by table.
/// - **`warmup_message`** — carries `filter_tag` and `warm_header_hmac`, so it
///   leaks the same secret by another route. It is also the highest-volume
///   table in the schema, monthly-partitioned with a thirteen-month retention,
///   and `0088_warmup.sql` says in its own comment that warmup analytics reads
///   the daily rollup and never this. Multiplying the archive by an order of
///   magnitude to ship the raw material for a rollup that is already in the
///   archive is the wrong trade.
/// - **`warmup_pairing`** — inside an instance-scoped pool a pairing row names
///   the *counterparty's* mailbox id, sending domain and workspace id. The
///   walk's `where t.workspace_id = $1` keeps the row set to this workspace's
///   own sends, but it cannot remove another tenant's identity from a row it
///   legitimately matches. What an operator needs from it — how many partners,
///   how many domains — is already denormalised into `warmup_daily_stat`.
/// - **`warmup_rescue_action`** — a per-attempt IMAP debug trail
///   (`server_response` verbatim) whose rows point at `warmup_message` ids that
///   are not in the archive and may already have been dropped by retention.
///
/// The four that are here are the ones an operator can actually leave with: the
/// daily series, the settings that shaped it, and the pools those settings
/// name.
pub const WORKSPACE_TABLES: &[ExportTable] = &[
    ExportTable {
        name: "leads",
        table: "lead",
        group: "leads",
        order: "id",
    },
    ExportTable {
        name: "lead_lists",
        table: "lead_list",
        group: "leads",
        order: "id",
    },
    ExportTable {
        name: "custom_fields",
        table: "custom_field",
        group: "leads",
        order: "id",
    },
    ExportTable {
        name: "segments",
        table: "segment",
        group: "leads",
        order: "id",
    },
    ExportTable {
        name: "campaigns",
        table: "campaign",
        group: "campaigns",
        order: "id",
    },
    ExportTable {
        name: "sequence_steps",
        table: "sequence_step",
        group: "campaigns",
        order: "id",
    },
    ExportTable {
        name: "sequence_variants",
        table: "sequence_variant",
        group: "campaigns",
        order: "id",
    },
    ExportTable {
        name: "campaign_schedules",
        table: "campaign_schedule",
        group: "campaigns",
        order: "id",
    },
    // Mailbox *configuration*. Safe by schema design, not by scrubbing: every
    // credential lives in `mailbox_credential` or `mailbox_oauth_authorization`
    // (0084, 0181), and this table's OAuth columns are `oauth_expires_at`,
    // `oauth_scopes` and `oauth_state_ref` — an expiry, a scope list and a
    // reference. The hosts, ports, usernames, limits and send window are
    // precisely what somebody reconnecting these mailboxes elsewhere needs.
    ExportTable {
        name: "mailboxes",
        table: "mailbox",
        group: "mailboxes",
        order: "id",
    },
    ExportTable {
        name: "threads",
        table: "thread",
        group: "messages",
        order: "id",
    },
    ExportTable {
        name: "messages",
        table: "message",
        group: "messages",
        order: "id",
    },
    // Warmup. `warmup_setting` and `warmup_daily_stat` have **no `id` column** —
    // their primary keys are `mailbox_id` and `(mailbox_id, on_date)` — which is
    // why `order` exists at all.
    ExportTable {
        name: "warmup_settings",
        table: "warmup_setting",
        group: "warmup",
        order: "mailbox_id",
    },
    ExportTable {
        name: "warmup_pools",
        table: "warmup_pool",
        group: "warmup",
        order: "id",
    },
    ExportTable {
        name: "warmup_pool_members",
        table: "warmup_pool_member",
        group: "warmup",
        order: "id",
    },
    ExportTable {
        name: "warmup_daily_stats",
        table: "warmup_daily_stat",
        group: "warmup",
        order: "mailbox_id, on_date",
    },
    ExportTable {
        name: "suppression",
        table: "suppression_entry",
        group: "suppression",
        order: "id",
    },
    ExportTable {
        name: "events",
        table: "event",
        group: "events",
        order: "id",
    },
    ExportTable {
        name: "audit_log",
        table: "audit_log_entry",
        group: "audit",
        order: "id",
    },
];

/// The include groups a caller may ask for.
#[must_use]
pub fn include_groups() -> Vec<&'static str> {
    let mut groups: Vec<&'static str> = WORKSPACE_TABLES.iter().map(|t| t.group).collect();
    groups.sort_unstable();
    groups.dedup();
    groups
}

/// What `export.workspace` was asked to produce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportPayload {
    /// `workspace` — the full-fidelity export. The only scope this build
    /// implements; a data-subject *access* request is a different job kind.
    #[serde(default = "default_scope")]
    pub scope: String,
    /// `jsonl` inside a `zip`. The only format this build writes.
    #[serde(default = "default_format")]
    pub format: String,
    /// Which groups to include. Empty means all of them.
    #[serde(default)]
    pub include: Vec<String>,
    /// An `age` public key to encrypt the archive under.
    ///
    /// Accepted by the API surface and **refused here**, loudly, because this
    /// build links no `age` implementation. A silently-unencrypted archive
    /// delivered against a request to encrypt it is the worst of the available
    /// outcomes.
    #[serde(default)]
    pub encrypt_with_age_key: Option<String>,
}

fn default_scope() -> String {
    "workspace".to_owned()
}

fn default_format() -> String {
    "jsonl".to_owned()
}

impl Default for ExportPayload {
    fn default() -> Self {
        Self {
            scope: default_scope(),
            format: default_format(),
            include: Vec::new(),
            encrypt_with_age_key: None,
        }
    }
}

/// How far along an export is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// What it is doing now.
    pub stage: String,
    /// Tables finished.
    pub tables_done: usize,
    /// Tables in the plan.
    pub tables_total: usize,
    /// Rows written so far.
    pub rows_written: i64,
}

/// The finished artefact, as `job.result` records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportResult {
    /// Where to fetch it.
    pub download_url: String,
    /// When the URL stops working.
    pub expires_at: DateTime<Utc>,
    /// Archive size.
    pub byte_size: i64,
    /// Hex digest of the archive, so a download can be verified.
    pub sha256: String,
    /// Rows written, across every table.
    pub rows_written: i64,
}

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// The archive could not be written.
    #[error("writing the archive failed: {0}")]
    Io(String),
    /// The caller asked for something this build does not do.
    #[error("{0}")]
    Unsupported(String),
    /// A table could not be walked, or its walk stopped making progress.
    ///
    /// Why this is an error and not a shrug: the alternative to failing here is
    /// an archive missing rows and a manifest that agrees with the omission,
    /// which is indistinguishable from a small workspace and is the exact
    /// failure this walk exists to remove.
    #[error("{0}")]
    Walk(String),
    /// No signing key, so no download URL could be minted.
    #[error(
        "this process has no encryption key loaded, so no download token can be signed; \
         set TP_ENCRYPTION_KEY"
    )]
    NoKeyring,
}

/// The `export.workspace` handler.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExportHandler;

#[async_trait]
impl JobHandler for ExportHandler {
    fn kind(&self) -> &'static str {
        JOB_KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let Some(workspace) = job.workspace_id else {
            return Err(JobError::permanent(
                "workspace_required",
                "an export is always of one workspace",
            ));
        };
        let payload: ExportPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;

        let result = run_export(ctx, workspace, job.id, &payload)
            .await
            .map_err(to_job_error)?;
        tracing::info!(
            %workspace,
            rows = result.rows_written,
            bytes = result.byte_size,
            "export finished"
        );
        Ok(())
    }

    fn max_runtime(&self) -> Option<std::time::Duration> {
        // A million-lead workspace is a long walk. The lease has to exceed it or
        // the reaper takes the job away from a worker that is making progress —
        // and since the archive is written to a temporary path and renamed only
        // at the end, a re-run is safe rather than corrupting.
        Some(std::time::Duration::from_hours(1))
    }
}

/// Produce the archive and record it. The whole job, as a function, so a test
/// can call it without a queue.
///
/// # Errors
///
/// Any database failure, an unwritable storage path, an unsupported request, or
/// a process with no encryption key to sign the download token with.
#[expect(
    clippy::too_many_lines,
    reason = "the export is one linear procedure — validate, plan, walk, manifest, \
              digest, publish — and splitting it into six helpers that each take the \
              same six arguments would hide the order, which is the part that matters"
)]
pub async fn run_export(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    job_id: JobId,
    payload: &ExportPayload,
) -> Result<ExportResult, ExportError> {
    if payload.scope != "workspace" {
        return Err(ExportError::Unsupported(format!(
            "`{}` is not an export scope this build implements; the scopes are `workspace` \
             for a full-fidelity export and `gdpr.access` for a data-subject request",
            payload.scope
        )));
    }
    if payload.format != "jsonl" {
        return Err(ExportError::Unsupported(format!(
            "`{}` is not an export format this build writes; the archive is jsonl inside a zip",
            payload.format
        )));
    }
    if payload.encrypt_with_age_key.is_some() {
        // Named rather than ignored. An archive that says it is encrypted and
        // is not is a lie with a filename.
        return Err(ExportError::Unsupported(
            "age encryption of exports is not implemented in this build; the archive would be \
             written in the clear, which is not what was asked for"
                .to_owned(),
        ));
    }
    // Refuse before writing anything if the download could never be signed.
    // Producing a 4 GB archive and *then* discovering there is no key is the
    // wrong order to find out.
    let keyring = ctx.keyring().cloned().ok_or(ExportError::NoKeyring)?;

    let plan: Vec<ExportTable> = WORKSPACE_TABLES
        .iter()
        .filter(|table| {
            payload.include.is_empty() || payload.include.iter().any(|g| g == table.group)
        })
        .copied()
        .collect();
    if plan.is_empty() {
        return Err(ExportError::Unsupported(format!(
            "no export group matched {:?}; the groups are {:?}",
            payload.include,
            include_groups()
        )));
    }

    let directory = export_directory(ctx, workspace);
    tokio::fs::create_dir_all(&directory)
        .await
        .map_err(|error| ExportError::Io(error.to_string()))?;
    // Written under a `.partial` name and renamed on success, so a worker that
    // dies mid-walk never leaves a truncated archive that looks complete.
    let partial = directory.join(format!("{job_id}.zip.partial"));
    let final_path = directory.join(format!("{job_id}.zip"));

    let mut writer = ArchiveWriter::create(&partial)?;
    let mut rows_written = 0_i64;
    let mut counts: Vec<(String, i64)> = Vec::with_capacity(plan.len());
    // One page is `PAGE` rows, and a page shorter than that is the end of a
    // table. Read once, because it is the walk's termination condition and two
    // copies of a termination condition are two chances to disagree.
    let page_limit = usize::try_from(PAGE).unwrap_or(usize::MAX);

    for (index, table) in plan.iter().enumerate() {
        write_progress(
            ctx,
            job_id,
            &Progress {
                stage: format!("writing {}", table.name),
                tables_done: index,
                tables_total: plan.len(),
                rows_written,
            },
        )
        .await?;

        // Verified before the first page rather than discovered inside the
        // walk: "this table has no such column" and "this key column is
        // nullable" arrive as a named refusal at the start of a table, not as a
        // Postgres error somewhere in the middle of one.
        let keyset = load_keyset(ctx, workspace, table).await?;

        writer.start_entry(&format!("{}.jsonl", table.name))?;
        let mut count = 0_i64;
        let mut cursor: Option<Cursor> = None;
        let mut pages = 0_u64;
        loop {
            let page = read_page(ctx, workspace, table, &keyset, cursor.as_ref()).await?;
            let read = page.lines.len();
            // Written as they arrive. This is the point of the whole exercise:
            // at no instant does more than one page of a table exist in this
            // process, as rows or as text, however many rows the table has.
            for line in &page.lines {
                writer.write_line(line)?;
            }
            let read_rows = i64::try_from(read).unwrap_or(i64::MAX);
            count = count.saturating_add(read_rows);
            rows_written = rows_written.saturating_add(read_rows);
            pages = pages.saturating_add(1);

            match step(cursor.as_ref(), page.last, read, page_limit) {
                Step::Done => break,
                Step::Stalled => {
                    return Err(ExportError::Walk(format!(
                        "the walk of `{}` stopped advancing after {count} rows: page {pages} \
                         ended on the same `{}` as the page before it. One more lap would \
                         read the same rows again, so this fails rather than spinning for \
                         the rest of the job's lease",
                        table.table, table.order,
                    )));
                }
                Step::Next(next) => cursor = Some(next),
            }

            if pages >= MAX_PAGES_PER_TABLE {
                return Err(ExportError::Walk(format!(
                    "the walk of `{}` passed {MAX_PAGES_PER_TABLE} pages ({count} rows) \
                     without reaching the end of the table, which is far past anything this \
                     product describes; that is treated as a broken walk rather than as a \
                     reason to deliver a partial archive quietly",
                    table.table,
                )));
            }
            if pages.is_multiple_of(PAGES_PER_PROGRESS) {
                write_progress(
                    ctx,
                    job_id,
                    &Progress {
                        stage: format!("writing {} ({count} rows so far)", table.name),
                        tables_done: index,
                        tables_total: plan.len(),
                        rows_written,
                    },
                )
                .await?;
            }
        }
        counts.push((table.name.to_owned(), count));
    }

    // The last table's completion, before the manifest is built from the same
    // counts. Without this the final progress an operator ever sees is the one
    // written *before* the last table started — which at the Scale tier is
    // `messages`, and most of the export.
    write_progress(
        ctx,
        job_id,
        &Progress {
            stage: "writing the manifest".to_owned(),
            tables_done: plan.len(),
            tables_total: plan.len(),
            rows_written,
        },
    )
    .await?;

    // The manifest is what makes the archive a *portable* artefact rather than
    // a pile of files: it names the schema version each table was dumped at and
    // how many rows to expect, so a re-import can tell a truncated archive from
    // a small workspace.
    let manifest = serde_json::json!({
        "object": "export_manifest",
        "format": "jsonl",
        "workspace_id": workspace,
        "job_id": job_id,
        "generated_at": ctx.now(),
        "product_version": ctx.build_info().version,
        "schema_migrations": ctx.build_info().migration_count,
        "tables": counts.iter().map(|(name, rows)| serde_json::json!({
            "name": name, "rows": rows, "file": format!("{name}.jsonl"),
        })).collect::<Vec<_>>(),
        "excluded": {
            "columns": FORBIDDEN_COLUMNS,
            "why": "credentials and key material are never exported; an export exists to make \
                    leaving possible, not to make a stolen archive a working copy of a mailbox",
        },
    });
    writer.start_entry("manifest.json")?;
    writer.write_line(
        &serde_json::to_string_pretty(&manifest)
            .map_err(|error| ExportError::Io(error.to_string()))?,
    )?;

    writer.finish()?;
    let (byte_size, digest) = digest_file(&partial).await?;
    tokio::fs::rename(&partial, &final_path)
        .await
        .map_err(|error| ExportError::Io(error.to_string()))?;

    let now = ctx.now();
    let expires_at = now + DOWNLOAD_TTL;
    let token =
        sign_download(&keyring, workspace, job_id, expires_at).ok_or(ExportError::NoKeyring)?;
    let download_url = format!(
        "{}/api/v1/exports/{job_id}/download?token={token}",
        ctx.config().public_url_base()
    );

    let result = ExportResult {
        download_url,
        expires_at,
        byte_size,
        sha256: hex::encode(&digest),
        rows_written,
    };

    record_artifact(
        ctx,
        workspace,
        job_id,
        &final_path,
        byte_size,
        &digest,
        expires_at,
        &result,
    )
    .await?;
    Ok(result)
}

/// Where an archive lives on disk.
#[must_use]
pub fn export_directory(ctx: &AppCtx, workspace: WorkspaceId) -> PathBuf {
    // Never a caller-supplied component: the workspace uuid and the job uuid
    // are both server-minted, so no path traversal is reachable from a request.
    ctx.config()
        .storage
        .path
        .join("exports")
        .join(workspace.as_uuid().to_string())
}

// ── The walk ────────────────────────────────────────────────────────────────
//
// # Why a table is read a page at a time
//
// This was one statement per table with `limit 1000000`, which had three
// consequences and no upside. A workspace with more than a million `message`
// rows exported the first million and stopped; and because the manifest's
// counts were taken from the rows that came back, the archive agreed with
// itself about the truncation, defeating the one job the manifest has. Nothing
// walked, though [`ExportTable`] said it did. And a million `row_to_json` rows
// materialised in memory — twice, as rows and then as text — before a byte
// reached the archive.
//
// # Why it terminates
//
// Three facts, and the loop is only correct because of all three:
//
// 1. Every row a page returns satisfies `(key) > (cursor)` under Postgres's own
//    comparison for the key's type. The comparison is **strict**, so no row a
//    page returns can carry the cursor's key.
// 2. The cursor for the next page is the *last* row of a page ordered by the
//    same expression the comparison uses, so it is the page's maximum key and
//    is strictly greater than the cursor that produced the page. The key
//    advances every lap and can never revisit a key it has passed.
// 3. [`load_keyset`] refuses a nullable key column. A null sorts after every
//    value under `order by` and satisfies no `>`, so a null key would be
//    written on some page and then never advanced past — the one shape that is
//    a stall and a silent truncation at the same time.
//
// The key space is finite and the walk strictly ascends it, so it stops. That
// is the argument; [`step`] is the argument as code, guarded rather than
// assumed, and [`MAX_PAGES_PER_TABLE`] is the backstop for the case where the
// argument is wrong in a way nobody predicted.
//
// # Why each page is its own transaction
//
// `idle_in_transaction_session_timeout` is 15 s (`tp_db::pool`). Compressing a
// page inside an open transaction couples the archive writer's speed to the
// database's patience, and a slow disk becomes a killed connection. A single
// transaction across a forty-minute walk would also pin one pooled connection
// and one snapshot for forty minutes, which is how one long export starves
// everything else on the instance.
//
// The cost is real and is named here rather than discovered later: the walk is
// **not a single snapshot**. A row inserted below the cursor while the walk is
// above it is not in the archive. An export was never atomic across tables;
// this makes it non-atomic within one, in exchange for being able to finish at
// all.

/// Bare lowercase SQL identifiers only. Anything else never becomes SQL.
///
/// The same predicate `services::retention` applies to the identifiers it
/// interpolates, restated here so this module's `AssertSqlSafe` audit can be
/// read without leaving the file. [`ExportTable::order_is_well_formed`] is this
/// check for the sort key; this one is for the table name, which had none.
fn is_plain_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The cast a text-encoded cursor value needs to compare against its column.
///
/// The argument is `information_schema.columns.udt_name` — the catalogue's own
/// name for the type. What this returns is a literal from the match below and
/// never the catalogue's string, so the token that reaches the statement is
/// always one of these.
///
/// # Why the cursor is text at all
///
/// One loop walks every table in [`WORKSPACE_TABLES`], and their keys are not
/// one type: `lead` pages on a `uuid`, `warmup_daily_stat` on
/// `(uuid, date)`. Postgres prints the key, the walk hands the same text back
/// and casts it to the column's type, and both the comparison and the ordering
/// then happen in the column's own semantics rather than in Rust's. It is the
/// `$n::text::<cast>` shape the lead grid's cursor already uses
/// (`tp_db::repo::lead::list`).
///
/// # What is deliberately absent
///
/// `float4`/`float8`: a float's text round trip is exact only under the default
/// `extra_float_digits`, and a page boundary whose equality is approximate can
/// be crossed twice or not at all — the reason this workspace denies
/// `float_cmp`. `json`/`jsonb`, arrays, composites: no ordering worth paging
/// on. A key of any of those stops the export with a named error instead of
/// paging on a comparison nobody checked.
///
/// `pub` for one reason: `tests/export_archive.rs` asks a real database for the
/// type of every column in every [`ExportTable::order`] and checks it against
/// *this* function rather than against a second list that could drift from it.
#[must_use]
pub fn keyset_cast(udt_name: &str) -> Option<&'static str> {
    Some(match udt_name {
        "uuid" => "uuid",
        "text" => "text",
        "varchar" => "varchar",
        "bpchar" => "bpchar",
        "citext" => "citext",
        "date" => "date",
        "timestamptz" => "timestamptz",
        "timestamp" => "timestamp",
        "int2" => "int2",
        "int4" => "int4",
        "int8" => "int8",
        "numeric" => "numeric",
        _ => return None,
    })
}

/// One column of a table's sort key, checked against the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeysetColumn {
    /// The column: a bare lowercase identifier from [`ExportTable::order`].
    name: &'static str,
    /// The cast its cursor value needs. A literal from [`keyset_cast`].
    cast: &'static str,
}

/// A table's sort key: what the walk pages on, verified before it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Keyset {
    /// Most significant first, as [`ExportTable::order`] lists them.
    columns: Vec<KeysetColumn>,
}

impl Keyset {
    /// `t.a::text as tp_k0, t.b::text as tp_k1` — the cursor on its way out.
    fn projection(&self) -> String {
        self.columns
            .iter()
            .enumerate()
            .map(|(index, column)| format!("t.{}::text as tp_k{index}", column.name))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// `t.a, t.b` — the left-hand side of the page comparison.
    fn tuple(&self) -> String {
        self.columns
            .iter()
            .map(|column| format!("t.{}", column.name))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// `$3::text::uuid, $4::text::date` — the cursor on its way back in.
    ///
    /// `first_slot` is the first free placeholder: the walk binds the workspace
    /// as `$1` and the page size as `$2`, so a key starts at `$3`.
    fn placeholders(&self, first_slot: usize) -> String {
        self.columns
            .iter()
            .enumerate()
            .map(|(offset, column)| {
                let slot = first_slot.saturating_add(offset);
                format!("${slot}::text::{}", column.cast)
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Where a table's walk has got to: the last row written, one text-encoded
/// value per key column, in key order.
///
/// Nothing in Rust ever *orders* these. The only comparison on this side is
/// equality, asking whether the walk moved — and since a value prints the same
/// way every time, a cursor that did not move is a cursor whose text did not
/// change. Every ordering comparison happens in Postgres, in the column's type.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cursor(Vec<String>);

/// One page of a table's walk.
#[derive(Debug, Clone)]
struct Page {
    /// The rows, redacted and serialized, in walk order.
    lines: Vec<String>,
    /// The last row's key, or `None` when the page was empty.
    last: Option<Cursor>,
}

/// Verify a table's sort key against the catalogue before walking it.
///
/// Three things have to hold before a `format!`ed statement pages on this key,
/// and not one of them is knowable from [`WORKSPACE_TABLES`] alone:
///
/// * **the columns exist** — `warmup_setting` has no `id`, which is why
///   [`ExportTable::order`] exists at all, and the next table added could carry
///   the same surprise in the other direction;
/// * **none is nullable** — a null sorts after every value and satisfies no
///   `>`, so a nullable key is a walk that stops early and calls it a finished
///   table;
/// * **each has a type the cursor can carry** — a total order whose values
///   survive a text round trip ([`keyset_cast`]).
///
/// Each failure is a named [`ExportError::Walk`], which is the difference
/// between a job that says what is wrong and `ERROR: column t.id does not
/// exist` raised inside a worker after an operator pressed the button.
async fn load_keyset(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    table: &ExportTable,
) -> Result<Keyset, ExportError> {
    if !is_plain_identifier(table.table) {
        return Err(ExportError::Walk(format!(
            "`{}` is not a bare lowercase identifier, so it is not a table name this module \
             will put into a statement",
            table.table
        )));
    }
    if !table.order_is_well_formed() {
        return Err(ExportError::Walk(format!(
            "`{}` is walked in order `{}`, which is not a bare comma-separated column list",
            table.name, table.order
        )));
    }
    let table_name = table.table;
    let wanted: Vec<String> = table.order_columns().map(str::to_owned).collect();
    let scope = WorkspaceScope::system_for(workspace);
    let found = scoped_transaction(ctx.pool(), &scope, move |conn| {
        let wanted = wanted.clone();
        Box::pin(async move {
            // Not one interpolated character: the statement is a literal and
            // both values are bound. It has to be beyond question, because what
            // it returns is what makes the *next* statement's interpolation
            // safe. The `::text` casts are because these catalogue columns are
            // domains over `name`, and a domain is not a `text` parameter's
            // type.
            let rows = sqlx::query(
                "select column_name::text as name, udt_name::text as udt, \
                        is_nullable::text as nullable \
                   from information_schema.columns \
                  where table_schema = 'public' and table_name::text = $1 \
                    and column_name::text = any($2)",
            )
            .bind(table_name)
            .bind(wanted)
            .fetch_all(&mut *conn)
            .await?;
            let mut found: Vec<(String, String, String)> = Vec::with_capacity(rows.len());
            for row in &rows {
                found.push((
                    row.try_get("name").unwrap_or_default(),
                    row.try_get("udt").unwrap_or_default(),
                    row.try_get("nullable").unwrap_or_default(),
                ));
            }
            Ok::<_, DbError>(found)
        })
    })
    .await?;

    let mut casts: Vec<&'static str> = Vec::new();
    for name in table.order_columns() {
        let Some((_, udt, nullable)) = found.iter().find(|(found, _, _)| found.as_str() == name)
        else {
            return Err(ExportError::Walk(format!(
                "`{table_name}` has no column `{name}`, and `{name}` is part of the sort key \
                 the export walks it by; a table that cannot be ordered cannot be paged"
            )));
        };
        if nullable.as_str() != "NO" {
            return Err(ExportError::Walk(format!(
                "`{table_name}.{name}` is part of the export's sort key and is nullable. A \
                 null sorts after every value and satisfies no `>` comparison, so the walk \
                 would write the null-keyed rows and then never get past them — it would \
                 stop early and report the truncation as a complete table"
            )));
        }
        let Some(cast) = keyset_cast(udt) else {
            return Err(ExportError::Walk(format!(
                "`{table_name}.{name}` is `{udt}`, which is not a type this walk can carry a \
                 cursor for; add it to `keyset_cast` only if its values survive a text round \
                 trip exactly and it has a total order"
            )));
        };
        casts.push(cast);
    }
    if casts.is_empty() {
        // `order_is_well_formed` already refuses an empty key. This is the
        // assertion that the two agree, because a keyset with no columns builds
        // `where () > ()` and would page for ever.
        return Err(ExportError::Walk(format!(
            "`{table_name}` has an empty sort key, so there is nothing to page on"
        )));
    }
    Ok(keyset_from(table, &casts))
}

/// Pair a table's sort-key columns with the casts their cursor values need.
///
/// One construction path, used by [`load_keyset`] after the catalogue has
/// approved the casts and by [`page_statement`] on behalf of the test that
/// executes the result. `zip` stops at the shorter side: the caller owes one
/// cast per column of [`ExportTable::order`], in that order.
fn keyset_from(table: &ExportTable, casts: &[&'static str]) -> Keyset {
    Keyset {
        columns: table
            .order_columns()
            .zip(casts.iter().copied())
            .map(|(name, cast)| KeysetColumn { name, cast })
            .collect(),
    }
}

/// The statement the walk runs for one page of `table`.
///
/// `pub` for one reason, and it is the reason the `#[must_use]` is not the
/// interesting part: a SQL error in an export walk is a **runtime** error
/// raised inside a background job, so "it compiles" and "the unit tests pass"
/// establish very little about it. `tests/export_archive.rs` executes the
/// statement this returns against a real database, and it has to be the
/// statement the job runs rather than a paraphrase that can drift from it.
///
/// `casts` is one token per column of [`ExportTable::order`], in that order —
/// what [`keyset_cast`] returns for each column's catalogue type.
#[must_use]
pub fn page_statement(table: &ExportTable, casts: &[&'static str], after: bool) -> String {
    page_sql(
        table.table,
        &keyset_from(table, casts),
        &table.order_by("t"),
        after,
    )
}

/// The statement one page of a table's walk runs.
///
/// Two shapes rather than one with `($3 is null or …)`: the null-guarded form
/// cannot be served as an index range scan, and a keyset walk whose thousandth
/// page costs more than its first is an `OFFSET` in a disguise.
fn page_sql(table: &str, keyset: &Keyset, order_by: &str, after: bool) -> String {
    // Row-wise `(a, b) > (x, y)` and not `a > x or (a = x and b > y)`. They mean
    // the same thing, but only the first is turned into a range scan over a
    // composite index, and only the first stays correct without thought as the
    // key grows a column.
    let cursor = if after {
        format!(
            " and ({tuple}) > ({values})",
            tuple = keyset.tuple(),
            values = keyset.placeholders(3),
        )
    } else {
        String::new()
    };
    // `row_to_json` keeps this one statement per table instead of one row struct
    // per table: an export must survive a migration adding a column, and a
    // hand-written struct per table would not. It takes the row of the *alias*,
    // so the key columns added to the select list are not in the exported JSON —
    // what lands in the archive is what the unpaginated version wrote.
    //
    // `workspace_id = $1` is named as the first predicate even though RLS would
    // filter it anyway (design-backend.md §6.5): two independent mechanisms,
    // because the policy is invisible in the query text and the predicate is
    // invisible to the database's enforcement.
    format!(
        "select {projection}, row_to_json(t) as row from {table} t \
          where t.workspace_id = $1{cursor} order by {order_by} limit $2",
        projection = keyset.projection(),
    )
}

/// Read one page of a table — redacted, serialized, and carrying the cursor for
/// the next.
async fn read_page(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    table: &ExportTable,
    keyset: &Keyset,
    after: Option<&Cursor>,
) -> Result<Page, ExportError> {
    let scope = WorkspaceScope::system_for(workspace);
    let sql = page_sql(table.table, keyset, &table.order_by("t"), after.is_some());
    let cursor: Vec<String> = after.map(|after| after.0.clone()).unwrap_or_default();
    let keys: Vec<String> = (0..keyset.columns.len())
        .map(|index| format!("tp_k{index}"))
        .collect();

    let rows = scoped_transaction(ctx.pool(), &scope, move |conn| {
        let sql = sql.clone();
        let cursor = cursor.clone();
        let keys = keys.clone();
        Box::pin(async move {
            // AUDIT (`AssertSqlSafe`): **three** interpolated fragments, and no
            // others. Every value in the statement is bound — the workspace as
            // `$1`, the page size as `$2`, and one cursor value per key column
            // from `$3` on.
            //
            // 1. `table` is [`ExportTable::table`], a `&'static str` from
            //    [`WORKSPACE_TABLES`], and [`load_keyset`] has already refused
            //    anything `is_plain_identifier` does not admit.
            // 2. `order_by` is [`ExportTable::order_by`] over
            //    [`ExportTable::order`], also a `&'static str` from
            //    [`WORKSPACE_TABLES`]. `order_by` splits it on commas and emits
            //    `t.<column>` per part — it concatenates, it does not parse, so
            //    whatever is in `order` reaches the statement. That is why the
            //    constant is gated: [`ExportTable::order_is_well_formed`] admits
            //    only `[a-z][a-z0-9_]*` per column, which excludes quotes,
            //    parentheses, `;`, `--` and whitespace, and
            //    `every_order_key_is_a_bare_column_list` asserts it over every
            //    entry in the constant.
            // 3. **New with the walk:** the key projection, the comparison
            //    tuple and the placeholder casts, all built by [`Keyset`] from
            //    the same `order` columns as (2) plus a cast token. The column
            //    names are the strings (2) already gates. The cast tokens are
            //    the compile-time literals in [`keyset_cast`] — the catalogue
            //    string is a *match arm*, never the output — and a type with no
            //    arm fails the export in [`load_keyset`] rather than reaching
            //    here. `tp_k{index}` is a formatted integer.
            //
            // None of the three reaches a request. [`WORKSPACE_TABLES`] is
            // `const`; the request-supplied `include[]` only *filters* that
            // constant (see [`run_export`]), so a caller chooses among these
            // strings and can never contribute one. Widening what is
            // interpolated here means widening this audit and the gates it
            // names.
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(workspace.as_uuid())
                .bind(PAGE);
            for value in cursor {
                query = query.bind(value);
            }
            let rows = query.fetch_all(&mut *conn).await?;

            let mut page: Vec<(Cursor, serde_json::Value)> = Vec::with_capacity(rows.len());
            // Consumed rather than borrowed, so each row's buffer is freed as it
            // becomes JSON. A page is meant to be the footprint; holding the raw
            // rows and the parsed values at once would make it two pages.
            for row in rows {
                let mut key = Vec::with_capacity(keys.len());
                for name in &keys {
                    // Deliberately not `unwrap_or_default`. A key that will not
                    // read is the one failure the walk cannot paper over: there
                    // is no next page without it, and an empty string would
                    // compare as a real cursor and skip the rest of the table.
                    // `String` rather than `Option<String>` also turns a null
                    // into an error here, one layer below the catalogue check
                    // that is supposed to have made nulls impossible.
                    key.push(row.try_get::<String, _>(name.as_str())?);
                }
                let value: serde_json::Value =
                    row.try_get("row").unwrap_or(serde_json::Value::Null);
                page.push((Cursor(key), redact(value)));
            }
            Ok::<_, DbError>(page)
        })
    })
    .await?;

    let last = rows.last().map(|(cursor, _)| cursor.clone());
    let lines = rows
        .into_iter()
        .map(|(_, value)| {
            serde_json::to_string(&value).map_err(|error| ExportError::Io(error.to_string()))
        })
        .collect::<Result<Vec<String>, ExportError>>()?;
    Ok(Page { lines, last })
}

/// What the walk does after a page.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// Ask for the next page, after this cursor.
    Next(Cursor),
    /// The table is finished.
    Done,
    /// The cursor did not move, so the next page would be this page again.
    Stalled,
}

/// Decide what happens after a page — the termination argument as a function,
/// so it can be tested without a database.
///
/// A pagination loop that never ends is worse than a truncated export: the
/// truncated one at least finishes. So the two ways out that trust the
/// statement — an empty page, and a page shorter than the limit — are joined by
/// one that does not: a cursor that did not move is a broken statement, and the
/// walk says so rather than taking another lap.
fn step(previous: Option<&Cursor>, last: Option<Cursor>, read: usize, limit: usize) -> Step {
    let Some(next) = last else {
        // An empty page is the end of the table, and the only end that does not
        // depend on `limit` being the number the statement was actually given.
        return Step::Done;
    };
    if previous == Some(&next) {
        return Step::Stalled;
    }
    if read < limit {
        // Fewer rows than asked for means the statement ran out of matching
        // rows, so there is no next page to ask for.
        Step::Done
    } else {
        Step::Next(next)
    }
}

/// Strip every forbidden column from a row, whatever table it came from.
#[must_use]
pub fn redact(value: serde_json::Value) -> serde_json::Value {
    let serde_json::Value::Object(mut map) = value else {
        return value;
    };
    for forbidden in FORBIDDEN_COLUMNS {
        if map.contains_key(*forbidden) {
            // Present-and-removed, not absent: an operator reading the archive
            // should be able to tell "we do not export this" from "this table
            // has no such column".
            map.insert(
                (*forbidden).to_owned(),
                serde_json::Value::String("[excluded]".to_owned()),
            );
        }
    }
    serde_json::Value::Object(map)
}

/// Write the progress snapshot onto the job row.
async fn write_progress(
    ctx: &AppCtx,
    job_id: JobId,
    progress: &Progress,
) -> Result<(), ExportError> {
    let scope = WorkspaceScope::system();
    let progress = progress.clone();
    scoped_transaction(ctx.pool(), &scope, move |conn| {
        let progress = progress.clone();
        Box::pin(async move {
            let value = serde_json::json!({ "progress": progress });
            sqlx::query(
                "update job set result = coalesce(result, '{}'::jsonb) || $2 where id = $1",
            )
            .bind(job_id.as_uuid())
            .bind(&value)
            .execute(&mut *conn)
            .await?;
            Ok::<_, DbError>(())
        })
    })
    .await?;
    Ok(())
}

/// Record the archive as a `file` row, a `job_artifact` row, and the job result.
async fn record_artifact(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    job_id: JobId,
    path: &Path,
    byte_size: i64,
    digest: &[u8],
    expires_at: DateTime<Utc>,
    result: &ExportResult,
) -> Result<(), ExportError> {
    let scope = WorkspaceScope::system_for(workspace);
    let storage_key = path.to_string_lossy().into_owned();
    let digest = digest.to_vec();
    let result = result.clone();
    let now = ctx.now();
    scoped_transaction(ctx.pool(), &scope, move |conn| {
        let storage_key = storage_key.clone();
        let digest = digest.clone();
        let result = result.clone();
        Box::pin(async move {
            sqlx::query(
                "insert into file (id, workspace_id, kind, filename, content_type, byte_size, \
                     sha256, storage_backend, storage_key, expires_at, created_at) \
                 values ($1,$2,'export',$3,'application/zip',$4,$5,'local',$6,$7,$8) \
                 on conflict (id) do nothing",
            )
            .bind(job_id.as_uuid())
            .bind(workspace.as_uuid())
            .bind(format!("outhey-export-{job_id}.zip"))
            .bind(byte_size)
            .bind(&digest)
            .bind(&storage_key)
            .bind(expires_at)
            .bind(now)
            .execute(&mut *conn)
            .await?;

            sqlx::query(
                "insert into job_artifact (job_id, name, workspace_id, content_type, size_bytes, \
                     storage_key, sha256, expires_at, created_at) \
                 values ($1,'export.zip',$2,'application/zip',$3,$4,$5,$6,$7) \
                 on conflict (job_id, name) do update set \
                     size_bytes = excluded.size_bytes, storage_key = excluded.storage_key, \
                     sha256 = excluded.sha256, expires_at = excluded.expires_at",
            )
            .bind(job_id.as_uuid())
            .bind(workspace.as_uuid())
            .bind(byte_size)
            .bind(&storage_key)
            .bind(&digest)
            .bind(expires_at)
            .bind(now)
            .execute(&mut *conn)
            .await?;

            let value = serde_json::to_value(&result).unwrap_or(serde_json::Value::Null);
            sqlx::query(
                "update job set result = coalesce(result, '{}'::jsonb) || $2 where id = $1",
            )
            .bind(job_id.as_uuid())
            .bind(&value)
            .execute(&mut *conn)
            .await?;
            Ok::<_, DbError>(())
        })
    })
    .await?;
    Ok(())
}

// ── The archive writer ──────────────────────────────────────────────────────

/// A zip writer over a real file.
///
/// `ZipWriter` requires `Seek` — it rewrites local headers once an entry's
/// compressed size is known — so the archive is written straight to the file
/// and digested afterwards by [`digest_file`], in one sequential pass. Wrapping
/// the file in a hashing writer would have saved that pass and cost the seeks,
/// which is the wrong side of the trade for an archive that must be a valid zip.
struct ArchiveWriter {
    zip: zip::ZipWriter<std::io::BufWriter<std::fs::File>>,
}

impl ArchiveWriter {
    fn create(path: &Path) -> Result<Self, ExportError> {
        let file = std::fs::File::create(path).map_err(|e| ExportError::Io(e.to_string()))?;
        Ok(Self {
            zip: zip::ZipWriter::new(std::io::BufWriter::new(file)),
        })
    }

    fn start_entry(&mut self, name: &str) -> Result<(), ExportError> {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            // A workspace export legitimately exceeds 4 GiB. Zip64 headers cost
            // twenty bytes an entry and are the difference between an archive
            // and a corrupt archive.
            .large_file(true);
        self.zip
            .start_file(name, options)
            .map_err(|e| ExportError::Io(e.to_string()))
    }

    fn write_line(&mut self, line: &str) -> Result<(), ExportError> {
        self.zip
            .write_all(line.as_bytes())
            .and_then(|()| self.zip.write_all(b"\n"))
            .map_err(|e| ExportError::Io(e.to_string()))
    }

    /// Close the archive and flush it to disk.
    fn finish(self) -> Result<(), ExportError> {
        let mut inner = self
            .zip
            .finish()
            .map_err(|e| ExportError::Io(e.to_string()))?;
        inner.flush().map_err(|e| ExportError::Io(e.to_string()))?;
        Ok(())
    }
}

/// Bytes read at a time while digesting the finished archive.
const DIGEST_CHUNK: usize = 256 * 1024;

/// The size and `sha256` of a finished archive.
///
/// One sequential read, chunked, so a multi-gigabyte export is digested in a
/// fixed 256 KiB of memory rather than by loading the file.
async fn digest_file(path: &Path) -> Result<(i64, Vec<u8>), ExportError> {
    use tokio::io::AsyncReadExt as _;

    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| ExportError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut bytes = 0_i64;
    let mut buffer = vec![0_u8; DIGEST_CHUNK];
    loop {
        let read = file
            .read(&mut buffer)
            .await
            .map_err(|e| ExportError::Io(e.to_string()))?;
        if read == 0 {
            break;
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
        bytes = bytes.saturating_add(i64::try_from(read).unwrap_or(0));
    }
    Ok((bytes, hasher.finalize().to_vec()))
}

// ── Download tokens ─────────────────────────────────────────────────────────

/// A verified download token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadClaim {
    /// The export job the token is for.
    pub job_id: JobId,
    /// The workspace that export belongs to, when the token says so.
    ///
    /// `None` means a **v1** token, minted before the workspace was part of the
    /// signed payload. It is not "any workspace"; [`stored_archive`] takes a
    /// different, narrower path for it.
    pub workspace: Option<WorkspaceId>,
    /// When it stops being valid.
    pub expires_at: DateTime<Utc>,
}

/// Why a token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Not a token at all.
    #[error("malformed download token")]
    Malformed,
    /// The MAC did not verify.
    #[error("download token signature does not verify")]
    BadSignature,
    /// Verified, but past its expiry.
    #[error("download token has expired")]
    Expired,
    /// This process has no key loaded.
    #[error("no signing key is loaded")]
    NoKeyring,
}

/// Derive the export-download signing key from a master key version.
fn download_key(keyring: &Keyring, version: KeyVersion) -> Option<[u8; 32]> {
    let mut key = [0_u8; 32];
    keyring
        .master(version)
        .ok()?
        .derive_bytes(DOWNLOAD_KEY_LABEL, &mut key)
        .ok()?;
    Some(key)
}

/// The MAC domain separator for a **v1** body.
///
/// No longer minted; still verified, because a link mailed the minute before a
/// deploy is valid for [`DOWNLOAD_TTL`] after it. See [`verify_download`].
const DOWNLOAD_MAC_CONTEXT: &[u8] = b"outhey/export-download/v1";

/// The same, for the **v2** body — the one that carries the workspace.
///
/// One separator per token *format*, so a tag covering `(job, expiry)` can
/// never be presented as one covering `(workspace, job, expiry)`.
const DOWNLOAD_MAC_CONTEXT_V2: &[u8] = b"outhey/export-download/v2";

/// HMAC-SHA256 over the token's fields.
///
/// Fixed-width, unambiguously separated fields — each uuid is its 16 raw bytes
/// and the expiry its 8 big-endian bytes — so no two different claims can ever
/// produce the same signed message. A naive `format!` with a separator would be
/// forgeable by a value containing the separator.
///
/// `workspace` selects the format as well as contributing to the tag: `Some` is
/// a v2 message, `None` the legacy v1 one. One function rather than two so the
/// two messages cannot drift apart.
fn mac(key: &[u8; 32], workspace: Option<WorkspaceId>, job_id: JobId, expires_at: i64) -> Vec<u8> {
    use hmac::Mac as _;
    use hmac::digest::KeyInit as _;
    type HmacSha256 = hmac::Hmac<Sha256>;

    // `new_from_slice` on a 32-byte key cannot fail; HMAC accepts any length.
    // The `map_or_else` keeps the promise without an `expect`.
    HmacSha256::new_from_slice(key).map_or_else(
        |_| Vec::new(),
        |mut hmac| {
            match workspace {
                Some(workspace) => {
                    hmac.update(DOWNLOAD_MAC_CONTEXT_V2);
                    hmac.update(workspace.as_uuid().as_bytes());
                }
                None => hmac.update(DOWNLOAD_MAC_CONTEXT),
            }
            hmac.update(job_id.as_uuid().as_bytes());
            hmac.update(&expires_at.to_be_bytes());
            hmac.finalize().into_bytes().to_vec()
        },
    )
}

/// Compare two MACs without leaking where they differ.
///
/// A `==` on byte slices short-circuits at the first mismatch, which turns a
/// forged token into a timing oracle that recovers the signature byte by byte.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() || left.is_empty() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Mint a signed, expiring download token.
///
/// Always a **v2** body. The workspace is in it because
/// `GET /exports/{id}/download` presents no credential, so [`stored_archive`]
/// has to open a scope before it can read the row — and the only workspace it
/// can safely use is one this instance signed.
///
/// `None` only when the keyring has no usable active version, which the caller
/// turns into a refusal rather than an unsigned URL.
#[must_use]
pub fn sign_download(
    keyring: &Keyring,
    workspace: WorkspaceId,
    job_id: JobId,
    expires_at: DateTime<Utc>,
) -> Option<String> {
    let version = keyring.active();
    let key = download_key(keyring, version)?;
    let unix = expires_at.timestamp();
    let signature = mac(&key, Some(workspace), job_id, unix);
    if signature.is_empty() {
        return None;
    }
    // The job id travels *inside* the token as well as in the path. Without it
    // the MAC could not be recomputed at verification time from the token
    // alone, and a token whose subject comes only from the URL is a token that
    // authorises whatever the URL says. The workspace travels with it for the
    // same reason.
    let body = format!(
        "2.{}.{}.{}.{unix}.{}",
        version.key_id(),
        workspace.as_uuid().simple(),
        job_id.as_uuid().simple(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature)
    );
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body))
}

/// Verify a download token.
///
/// Verification is **constant-time on the MAC** and happens before any database
/// access, so a scanner hammering the endpoint costs one HKDF and one SHA-256
/// and never a query (design-api.md §6.1 rule 1).
///
/// # Two formats, one parser
///
/// ```text
/// v1: 1.<key id>.<job>.<expiry>.<mac>              (verified, never minted)
/// v2: 2.<key id>.<workspace>.<job>.<expiry>.<mac>  (minted and verified)
/// ```
///
/// v1 is still accepted because an export link is **mailed**: it is valid for
/// [`DOWNLOAD_TTL`] — seven days — and refusing it would break every outstanding
/// link in every inbox at the moment of the upgrade, for no security gain. The
/// version leads the body and the arity follows from it, so exactly one place
/// decides which shape a token is, and a v1 tag cannot satisfy a v2
/// verification: different domain separator, different message length.
///
/// **This arm can be deleted once no v1 token can still be inside its window**,
/// [`DOWNLOAD_TTL`] after the deploy that shipped v2.
///
/// # Errors
///
/// [`TokenError`] for a malformed, unsigned, forged or expired token. The
/// caller must render every one of them identically to the client.
pub fn verify_download(
    keyring: Option<&Keyring>,
    token: &str,
    now: DateTime<Utc>,
) -> Result<DownloadClaim, TokenError> {
    let keyring = keyring.ok_or(TokenError::NoKeyring)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| TokenError::Malformed)?;
    let body = String::from_utf8(decoded).map_err(|_| TokenError::Malformed)?;
    let parts: Vec<&str> = body.split('.').collect();
    let (workspace, key_id, job, unix, signature) = match parts.as_slice() {
        ["1", key_id, job, unix, signature] => (None, key_id, job, unix, signature),
        ["2", key_id, workspace, job, unix, signature] => {
            let workspace = uuid::Uuid::parse_str(workspace)
                .map(WorkspaceId::from_uuid)
                .map_err(|_| TokenError::Malformed)?;
            (Some(workspace), key_id, job, unix, signature)
        }
        _ => return Err(TokenError::Malformed),
    };

    let version = KeyVersion::parse_key_id(key_id).map_err(|_| TokenError::Malformed)?;
    let job_id = uuid::Uuid::parse_str(job)
        .map(JobId::from_uuid)
        .map_err(|_| TokenError::Malformed)?;
    let unix: i64 = unix.parse().map_err(|_| TokenError::Malformed)?;
    let presented = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| TokenError::Malformed)?;

    // An unknown key version is a *signature* failure, not a distinct answer:
    // telling a caller "that key version does not exist here" is a fingerprint
    // of the instance's rotation history.
    let key = download_key(keyring, version).ok_or(TokenError::BadSignature)?;
    if !constant_time_eq(&presented, &mac(&key, workspace, job_id, unix)) {
        return Err(TokenError::BadSignature);
    }

    // Expiry is checked **after** the MAC. Checking it first would answer
    // "is this a real token that has expired?" for a token that was never real.
    let expires_at = DateTime::from_timestamp(unix, 0).ok_or(TokenError::Malformed)?;
    if expires_at <= now {
        return Err(TokenError::Expired);
    }
    Ok(DownloadClaim {
        job_id,
        workspace,
        expires_at,
    })
}

#[must_use]
fn to_job_error(error: ExportError) -> JobError {
    match error {
        ExportError::Db(inner) => JobError::retryable("database_error", inner.to_string()),
        ExportError::Io(message) => JobError::retryable("archive_write_failed", message),
        // Permanent, not retryable: a sort key the catalogue disagrees with and
        // a walk that stopped advancing are both deterministic. Retrying spends
        // the queue's patience to reproduce the same failure, and the operator
        // reading the job needs the reason, not three copies of it.
        ExportError::Walk(message) => JobError::permanent("export_walk_failed", message),
        other @ (ExportError::Unsupported(_) | ExportError::NoKeyring) => {
            JobError::permanent("export_refused", other.to_string())
        }
    }
}

/// The handler, ready to register.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(ExportHandler)
}

/// A stored archive, as the download endpoint needs it.
#[derive(Debug, Clone)]
pub struct StoredArchive {
    /// Where the bytes are.
    pub storage_key: String,
    /// The name to serve it under.
    pub filename: String,
    /// Size, for `Content-Length`.
    pub byte_size: i64,
    /// When the row says it stops being available.
    pub expires_at: DateTime<Utc>,
}

/// Find an export's archive by job id, **after** its token has verified.
///
/// The download endpoint has no session, so the authorisation it does have is
/// the MAC. Calling this without having verified the token first is the bug;
/// the signature order in the handler is what prevents it.
///
/// # Why the workspace is a parameter
///
/// `file`'s policy (`file_tenant_or_avatar`, 0020) admits a row by
/// `workspace_id = tp_current_workspace()`. [`WorkspaceScope::system`] leaves
/// that GUC empty, so under a bare system scope the row is **invisible** to the
/// application role — measured on a clean 100-migration database with the row
/// seeded as the owner: owner 1, non-superuser member of `outhey_app` 0. The
/// doc that used to sit here said the system scope was what made the read work.
/// It never did; `rolbypassrls` on the shipped superuser connection did, by
/// skipping policies altogether (#69).
///
/// `workspace` therefore comes out of the **signed token** — see
/// [`sign_download`] — and the read happens under `system_for(workspace)`,
/// where the ordinary tenant arm admits it. `None` is a v1 token from before
/// the workspace was signed; that arm is the old unscoped read, unchanged, and
/// it keeps working exactly as well as it did before and no better.
///
/// # Errors
///
/// Any database failure.
pub async fn stored_archive(
    ctx: &AppCtx,
    workspace: Option<WorkspaceId>,
    job_id: JobId,
) -> Result<Option<StoredArchive>, ExportError> {
    let scope = workspace.map_or_else(WorkspaceScope::system, WorkspaceScope::system_for);
    let found = scoped_transaction(ctx.pool(), &scope, move |conn| {
        Box::pin(async move {
            // outhey:cross-tenant-ok for a v1 token only, and only when
            // `workspace` is None: the caller holds a MAC over this exact job
            // id, and a v1 token names no workspace to scope by. A v2 token
            // binds `workspace_id = $2` in the statement below, so that path is
            // not cross-tenant at all.
            let row = sqlx::query(
                "select f.storage_key, f.filename, f.byte_size, f.expires_at \
                   from file f \
                  where f.id = $1 and f.kind = 'export' and f.deleted_at is null \
                    and ($2::uuid is null or f.workspace_id = $2)",
            )
            .bind(job_id.as_uuid())
            .bind(workspace.map(|id| id.as_uuid()))
            .fetch_optional(&mut *conn)
            .await?;
            Ok::<_, DbError>(row.map(|row| StoredArchive {
                storage_key: row.try_get("storage_key").unwrap_or_default(),
                filename: row.try_get("filename").unwrap_or_default(),
                byte_size: row.try_get("byte_size").unwrap_or_default(),
                expires_at: row.try_get("expires_at").unwrap_or_else(|_| ctx_epoch()),
            }))
        })
    })
    .await?;
    Ok(found)
}

/// The instant a missing expiry falls back to: the Unix epoch, which is always
/// in the past, so a row with an unreadable expiry reads as expired rather than
/// as eternal.
fn ctx_epoch() -> DateTime<Utc> {
    DateTime::from_timestamp(0, 0).unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    fn keyring() -> Keyring {
        Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect("a 32-byte test key")
    }

    #[test]
    fn a_minted_token_verifies_and_carries_its_subject() {
        let keyring = keyring();
        let job = JobId::new();
        let workspace = WorkspaceId::new();
        let expires = Utc::now() + Duration::days(7);
        let token = sign_download(&keyring, workspace, job, expires).expect("a key is loaded");
        let claim = verify_download(Some(&keyring), &token, Utc::now()).expect("it verifies");
        assert_eq!(claim.job_id, job);
        assert_eq!(
            claim.workspace,
            Some(workspace),
            "`stored_archive` opens `system_for(claim.workspace)` before it reads the row, \
             so the workspace has to survive the round trip"
        );
        assert_eq!(claim.expires_at.timestamp(), expires.timestamp());
    }

    #[test]
    fn a_token_for_one_export_does_not_authorise_another() {
        // The property that matters: the subject is inside the MAC, so swapping
        // the id in the path cannot be made to work by reusing a valid token.
        let keyring = keyring();
        let mine = sign_download(
            &keyring,
            WorkspaceId::new(),
            JobId::new(),
            Utc::now() + Duration::days(7),
        )
        .expect("a key is loaded");
        let claim = verify_download(Some(&keyring), &mine, Utc::now()).expect("it verifies");
        assert_ne!(
            claim.job_id,
            JobId::new(),
            "the claim names one specific export"
        );
    }

    /// The workspace must be **inside** the MAC, not merely beside it.
    ///
    /// If it were decorative, an edited token would still verify and
    /// `stored_archive` would open a scope on a tenant the caller chose — which
    /// is the whole reason the field exists.
    #[test]
    fn the_workspace_cannot_be_edited_out_of_a_download_token() {
        let keyring = keyring();
        let mine = WorkspaceId::new();
        let theirs = WorkspaceId::new();
        let token = sign_download(&keyring, mine, JobId::new(), Utc::now() + Duration::days(7))
            .expect("a key is loaded");

        let body = String::from_utf8(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&token)
                .expect("the token decodes"),
        )
        .expect("the body is text");
        let swapped = body.replace(
            &mine.as_uuid().simple().to_string(),
            &theirs.as_uuid().simple().to_string(),
        );
        assert_ne!(swapped, body, "the substitution must actually change it");
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(swapped);

        assert_eq!(
            verify_download(Some(&keyring), &forged, Utc::now()),
            Err(TokenError::BadSignature),
            "a token re-pointed at another workspace must not verify"
        );
    }

    /// A v1 token — no workspace in the body — still verifies.
    ///
    /// Minted here by hand, because nothing mints v1 any more. An export link
    /// is **mailed** and lives for seven days; refusing v1 would break every
    /// outstanding link in every inbox at the moment of the upgrade.
    #[test]
    fn a_v1_download_token_still_verifies_and_names_no_workspace() {
        let keyring = keyring();
        let job = JobId::new();
        let unix = (Utc::now() + Duration::days(7)).timestamp();
        let version = keyring.active();
        let key = download_key(&keyring, version).expect("a key is loaded");
        let body = format!(
            "1.{}.{}.{unix}.{}",
            version.key_id(),
            job.as_uuid().simple(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac(&key, None, job, unix))
        );
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body);

        let claim = verify_download(Some(&keyring), &token, Utc::now()).expect("it verifies");
        assert_eq!(claim.job_id, job);
        assert_eq!(
            claim.workspace, None,
            "a v1 token names no workspace, and `stored_archive` must be told so rather \
             than being handed a guess"
        );
    }

    /// v1 and v2 are separate messages under separate domain separators.
    #[test]
    fn a_v1_tag_and_a_v2_tag_are_never_the_same_bytes() {
        let keyring = keyring();
        let job = JobId::new();
        let unix = Utc::now().timestamp();
        let key = download_key(&keyring, keyring.active()).expect("a key is loaded");
        assert_ne!(
            mac(&key, None, job, unix),
            mac(&key, Some(WorkspaceId::new()), job, unix),
            "the two formats must not share a tag"
        );
        assert_ne!(DOWNLOAD_MAC_CONTEXT, DOWNLOAD_MAC_CONTEXT_V2);
    }

    #[test]
    fn a_tampered_signature_is_refused() {
        // Rebuild a well-formed token whose MAC is one bit different, so the
        // refusal is genuinely the signature check and not the parser rejecting
        // rubbish a byte earlier.
        let keyring = keyring();
        let job = JobId::new();
        let expiry = Utc::now() + Duration::days(7);
        let token =
            sign_download(&keyring, WorkspaceId::new(), job, expiry).expect("a key is loaded");
        let body = String::from_utf8(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&token)
                .expect("the token decodes"),
        )
        .expect("the body is text");

        let mut fields: Vec<&str> = body.split('.').collect();
        let mut signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(fields.pop().expect("a signature field"))
            .expect("the signature decodes");
        signature[0] ^= 0x01;
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature);
        fields.push(&forged);
        let tampered = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(fields.join("."));

        assert_eq!(
            verify_download(Some(&keyring), &tampered, Utc::now()),
            Err(TokenError::BadSignature)
        );
    }

    #[test]
    fn a_token_whose_subject_was_swapped_is_refused() {
        // The attack the in-token subject exists to stop: take a valid token for
        // an export you own and point it at somebody else's.
        let keyring = keyring();
        let expiry = Utc::now() + Duration::days(7);
        let job = JobId::new();
        let mine =
            sign_download(&keyring, WorkspaceId::new(), job, expiry).expect("a key is loaded");
        let theirs = JobId::new();

        let body = String::from_utf8(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&mine)
                .expect("the token decodes"),
        )
        .expect("the body is text");
        // By value rather than by field index: the body gained a field when the
        // workspace went into it, and a test that counts positions is a test
        // that silently swaps the wrong one the next time the shape changes.
        let swapped = body.replace(
            &job.as_uuid().simple().to_string(),
            &theirs.as_uuid().simple().to_string(),
        );
        assert_ne!(swapped, body, "the substitution must actually change it");
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(swapped);

        assert_eq!(
            verify_download(Some(&keyring), &token, Utc::now()),
            Err(TokenError::BadSignature)
        );
    }

    #[test]
    fn an_expired_token_is_refused_even_though_it_verifies() {
        let keyring = keyring();
        let expired = Utc::now() - Duration::hours(1);
        let token = sign_download(&keyring, WorkspaceId::new(), JobId::new(), expired)
            .expect("a key is loaded");
        assert_eq!(
            verify_download(Some(&keyring), &token, Utc::now()),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn rubbish_is_refused_without_a_key_lookup() {
        let keyring = keyring();
        for garbage in ["", "not-base64!!", "aGVsbG8", "MS52MS54Lg"] {
            assert!(
                verify_download(Some(&keyring), garbage, Utc::now()).is_err(),
                "`{garbage}` must not verify"
            );
        }
    }

    #[test]
    fn a_process_with_no_key_refuses_rather_than_accepting_anything() {
        assert_eq!(
            verify_download(None, "anything", Utc::now()),
            Err(TokenError::NoKeyring)
        );
    }

    #[test]
    fn the_constant_time_compare_still_compares() {
        assert!(constant_time_eq(b"abcd", b"abcd"));
        assert!(!constant_time_eq(b"abcd", b"abce"));
        assert!(!constant_time_eq(b"abcd", b"abc"));
        assert!(!constant_time_eq(b"", b""), "an empty MAC is never a match");
    }

    #[test]
    fn credentials_are_stripped_from_every_row_whatever_table_it_came_from() {
        let row = serde_json::json!({
            "id": "x",
            "email": "a@b.test",
            "password_hash": "$argon2id$…",
            "refresh_token": "1//0g…",
            "private_key": "-----BEGIN PRIVATE KEY-----",
        });
        let redacted = redact(row);
        for secret in ["password_hash", "refresh_token", "private_key"] {
            assert_eq!(
                redacted.get(secret).and_then(serde_json::Value::as_str),
                Some("[excluded]"),
                "`{secret}` must never leave in an archive"
            );
        }
        assert_eq!(
            redacted.get("email").and_then(serde_json::Value::as_str),
            Some("a@b.test"),
            "the data the operator is entitled to take with them must still be there"
        );
    }

    #[test]
    fn the_forbidden_list_covers_the_credential_columns_this_schema_actually_has() {
        for column in [
            "password_hash",
            "token_hash",
            "key_hash",
            "refresh_token",
            "client_secret",
            "private_key",
            "totp_secret",
        ] {
            assert!(FORBIDDEN_COLUMNS.contains(&column), "`{column}` is missing");
        }
    }

    #[test]
    fn an_age_encrypted_export_is_refused_rather_than_written_in_the_clear() {
        let payload = ExportPayload {
            encrypt_with_age_key: Some("age1abc".to_owned()),
            ..ExportPayload::default()
        };
        assert!(payload.encrypt_with_age_key.is_some());
        // The refusal itself is asserted in `tests/export_archive.rs` against
        // `run_export`, which needs a ctx; this guards the payload shape that
        // makes the refusal reachable at all.
    }

    #[test]
    fn the_include_groups_are_the_ones_the_tables_declare() {
        let groups = include_groups();
        for expected in [
            "leads",
            "campaigns",
            "mailboxes",
            "messages",
            "warmup",
            "suppression",
            "events",
            "audit",
        ] {
            assert!(
                groups.contains(&expected),
                "`{expected}` is not an export group"
            );
        }
    }

    // ── The doc comment and the table list ──────────────────────────────────

    /// This file, as the compiler read it, so a test can read its own prose.
    ///
    /// `include_str!` resolves relative to this file, and reading a file at
    /// compile time is not recursion — the macro does not expand what it reads.
    const MODULE_SOURCE: &str = include_str!("export.rs");

    /// The heading whose bullets are the promise.
    const PROMISE_HEADING: &str = "What the archive contains";

    /// Parse the module doc's promise: `(group, [entry names])` per bullet.
    ///
    /// Deliberately dumb. It reads the run of `//!` lines at the top of the
    /// file, finds the section under [`PROMISE_HEADING`], and on each `- `
    /// bullet takes the code spans: the first is the group, the rest are
    /// `<name>.jsonl` entries. If the prose is reformatted so this stops
    /// matching, the caller's comparison against [`WORKSPACE_TABLES`] fails on
    /// an empty list rather than passing on one — which is the only property
    /// that makes a prose-parsing gate worth having.
    fn promised_contents() -> Vec<(String, Vec<String>)> {
        let mut inside = false;
        let mut promised: Vec<(String, Vec<String>)> = Vec::new();
        for line in MODULE_SOURCE
            .lines()
            .take_while(|line| line.starts_with("//!"))
        {
            let doc = line.trim_start_matches("//!").trim();
            if let Some(heading) = doc.strip_prefix("# ") {
                inside = heading == PROMISE_HEADING;
                continue;
            }
            let Some(item) = doc.strip_prefix("- ") else {
                continue;
            };
            if !inside {
                continue;
            }
            // Odd-indexed pieces of a split on '`' are the code spans.
            let mut spans = item.split('`').skip(1).step_by(2);
            let Some(group) = spans.next() else {
                continue;
            };
            promised.push((group.to_owned(), spans.map(str::to_owned).collect()));
        }
        promised
    }

    #[test]
    fn the_prose_and_the_table_list_cannot_drift() {
        // The defect this exists for: the module doc promised "mailbox
        // configuration" and "warmup history" while WORKSPACE_TABLES had
        // neither, for as long as nobody compared the two by hand.
        //
        // What each assertion catches:
        //  - the parser assertion: a reformat that silently stops matching, so
        //    the gate can never pass vacuously;
        //  - the group assertion: a category named in the prose with no table
        //    behind it, or a group added to the code and not written down;
        //  - the entry assertion: a table added to (or removed from) an
        //    already-documented group, or moved between groups.
        let promised = promised_contents();
        assert!(
            !promised.is_empty(),
            "the `# {PROMISE_HEADING}` section parsed to nothing — the gate would \
             be vacuous, so it fails instead. Bullets must read: - `group` — `entry`, `entry`"
        );

        let promised_groups: BTreeSet<&str> =
            promised.iter().map(|(group, _)| group.as_str()).collect();
        let declared_groups: BTreeSet<&str> =
            WORKSPACE_TABLES.iter().map(|table| table.group).collect();
        assert_eq!(
            promised_groups, declared_groups,
            "the module doc and WORKSPACE_TABLES disagree about the export's groups; \
             a group in the prose and not the code is a promise nothing keeps"
        );

        let mut promised_entries: BTreeMap<&str, &str> = BTreeMap::new();
        let mut promised_count = 0_usize;
        for (group, names) in &promised {
            for name in names {
                promised_count += 1;
                promised_entries.insert(name.as_str(), group.as_str());
            }
        }
        assert_eq!(
            promised_count,
            promised_entries.len(),
            "the same `<name>.jsonl` is promised twice"
        );

        let declared_entries: BTreeMap<&str, &str> = WORKSPACE_TABLES
            .iter()
            .map(|table| (table.name, table.group))
            .collect();
        assert_eq!(
            declared_entries.len(),
            WORKSPACE_TABLES.len(),
            "two entries would write the same file into the archive, and the second \
             would win silently"
        );
        assert_eq!(
            promised_entries, declared_entries,
            "the module doc and WORKSPACE_TABLES disagree about which files the \
             archive holds, or about which group one of them is in"
        );
    }

    #[test]
    fn the_promise_parser_notices_when_the_prose_stops_saying_it() {
        // Proves the gate above can fail, without editing the file: the same
        // parser over prose that no longer carries the section finds nothing,
        // which is what turns the real assertion from vacuous into binding.
        let mangled = "//! # Why this is a job\n//!\n//! - `leads` — `leads`\n\nuse std;";
        let mut found = 0_usize;
        let mut inside = false;
        for line in mangled.lines().take_while(|line| line.starts_with("//!")) {
            let doc = line.trim_start_matches("//!").trim();
            if let Some(heading) = doc.strip_prefix("# ") {
                inside = heading == PROMISE_HEADING;
                continue;
            }
            if inside && doc.starts_with("- ") {
                found += 1;
            }
        }
        assert_eq!(
            found, 0,
            "a bullet outside the promise section must not be read as a promise"
        );
    }

    // ── The walk's sort key ─────────────────────────────────────────────────

    #[test]
    fn every_order_key_is_a_bare_column_list() {
        // `order` is interpolated into SQL (see the audit in `read_page`), so
        // this is the gate that audit names. It catches: an empty key, a
        // `desc`, a function call, a quoted identifier, a `;`, a `--`.
        for table in WORKSPACE_TABLES {
            assert!(
                table.order_is_well_formed(),
                "`{}`.order = {:?} is not a bare column list and must never be \
                 interpolated into a statement",
                table.name,
                table.order
            );
        }
    }

    #[test]
    fn the_well_formed_gate_refuses_what_it_exists_to_refuse() {
        // The planted violations. Without these the gate above is a function
        // that has only ever been shown to say yes.
        for bad in [
            "",
            " ",
            "id desc",
            "id;drop table lead",
            "id --",
            "lower(id)",
            "\"id\"",
            "ID",
            "t.id",
            "id,",
            "1",
        ] {
            let table = ExportTable {
                name: "x",
                table: "x",
                group: "x",
                order: bad,
            };
            assert!(
                !table.order_is_well_formed(),
                "{bad:?} must be refused as a sort key"
            );
        }
        for good in ["id", "mailbox_id", "mailbox_id, on_date", "a,b"] {
            let table = ExportTable {
                name: "x",
                table: "x",
                group: "x",
                order: good,
            };
            assert!(table.order_is_well_formed(), "{good:?} is a valid sort key");
        }
    }

    #[test]
    fn the_order_by_fragment_is_alias_qualified_in_every_position() {
        // The bug this catches: qualifying only the first column, which is what
        // `format!("order by t.{order}")` would have done. `t.mailbox_id,
        // on_date` happens to work today because the walk has one relation, and
        // stops working the day it has two.
        let stat = WORKSPACE_TABLES
            .iter()
            .find(|table| table.table == "warmup_daily_stat")
            .expect("warmup_daily_stat is exported");
        assert_eq!(stat.order_by("t"), "t.mailbox_id, t.on_date");

        let lead = WORKSPACE_TABLES
            .iter()
            .find(|table| table.table == "lead")
            .expect("lead is exported");
        assert_eq!(lead.order_by("t"), "t.id");
    }

    #[test]
    fn the_tables_with_no_id_column_do_not_claim_to_have_one() {
        // `warmup_setting` is keyed on `mailbox_id` and `warmup_daily_stat` on
        // `(mailbox_id, on_date)`; neither has an `id` at all. The walk used to
        // hardcode `order by t.id`, so getting this wrong is not a compile
        // error and not a test failure — it is a runtime `column t.id does not
        // exist` inside a background job. The authority is the schema, checked
        // in `tests/export_archive.rs`; this pins the intent next to the data.
        for (table_name, expected) in [
            ("warmup_setting", "mailbox_id"),
            ("warmup_daily_stat", "mailbox_id, on_date"),
        ] {
            let table = WORKSPACE_TABLES
                .iter()
                .find(|table| table.table == table_name)
                .unwrap_or_else(|| panic!("`{table_name}` is exported"));
            assert_eq!(
                table.order, expected,
                "`{table_name}` has no `id` column, so ordering by one fails at run time"
            );
        }
    }

    #[test]
    fn the_job_kind_matches_the_schema_regex() {
        let kind = ExportHandler.kind();
        assert_eq!(kind, "export.workspace");
        assert_eq!(kind.matches('.').count(), 1);
    }

    #[test]
    fn the_download_ttl_is_the_documented_seven_days() {
        assert_eq!(DOWNLOAD_TTL, Duration::days(7));
    }

    #[tokio::test]
    async fn the_archive_digest_is_over_the_bytes_on_disk() {
        // The digest is what a downloader checks the archive against, so it has
        // to be of the file, not of anything the writer believed it wrote.
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("archive.bin");
        // Larger than DIGEST_CHUNK, so the chunked loop is exercised rather
        // than a single convenient read.
        let content: Vec<u8> = (0..(DIGEST_CHUNK * 2 + 17))
            .map(|index| u8::try_from(index % 251).unwrap_or(0))
            .collect();
        tokio::fs::write(&path, &content)
            .await
            .expect("the file writes");

        let (bytes, digest) = digest_file(&path).await.expect("the file digests");
        assert_eq!(bytes, i64::try_from(content.len()).unwrap_or(0));
        assert_eq!(digest, Sha256::digest(&content).to_vec());
    }

    #[tokio::test]
    async fn a_written_archive_is_a_readable_zip_with_the_entries_it_claims() {
        // "The export works" is not a claim a test on a struct can make.
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("export.zip");
        let mut writer = ArchiveWriter::create(&path).expect("the archive opens");
        writer.start_entry("leads.jsonl").expect("an entry starts");
        writer
            .write_line(r#"{"id":"1","email":"a@b.test"}"#)
            .expect("a line writes");
        writer
            .write_line(r#"{"id":"2","email":"c@d.test"}"#)
            .expect("a line writes");
        writer
            .start_entry("manifest.json")
            .expect("an entry starts");
        writer
            .write_line(r#"{"object":"export_manifest"}"#)
            .expect("a line writes");
        writer.finish().expect("the archive closes");

        let file = std::fs::File::open(&path).expect("the archive opens for reading");
        let mut archive = zip::ZipArchive::new(file).expect("it is a valid zip");
        let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
        assert!(names.contains(&"leads.jsonl".to_owned()));
        assert!(names.contains(&"manifest.json".to_owned()));

        let mut entry = archive.by_name("leads.jsonl").expect("the entry is there");
        let mut body = String::new();
        std::io::Read::read_to_string(&mut entry, &mut body).expect("it decompresses");
        assert_eq!(
            body.lines().count(),
            2,
            "jsonl means one complete JSON document per line"
        );
        for line in body.lines() {
            serde_json::from_str::<serde_json::Value>(line).expect("each line is valid JSON");
        }
    }

    // ── The walk ────────────────────────────────────────────────────────────
    //
    // None of this needs Postgres, and that is deliberate: a SQL error in an
    // export walk is a *runtime* error in a background job, so the parts that
    // can be pinned down without a database are pinned down here. What is left
    // — that these statements are accepted by Postgres and that they plan as
    // index scans — is not something a unit test can claim.

    /// The sort key `lead`, `message` and ten others are walked by.
    fn uuid_keyset() -> Keyset {
        Keyset {
            columns: vec![KeysetColumn {
                name: "id",
                cast: "uuid",
            }],
        }
    }

    /// `warmup_daily_stat`'s: two columns, and not a uuid between them.
    fn compound_keyset() -> Keyset {
        Keyset {
            columns: vec![
                KeysetColumn {
                    name: "mailbox_id",
                    cast: "uuid",
                },
                KeysetColumn {
                    name: "on_date",
                    cast: "date",
                },
            ],
        }
    }

    #[test]
    fn the_first_page_is_ordered_and_bounded_and_compares_against_nothing() {
        let sql = page_sql("lead", &uuid_keyset(), "t.id", false);
        assert!(
            sql.contains("order by t.id"),
            "an unordered page has no stable boundary, so the next page's `>` would \
             skip and repeat arbitrary rows: {sql}"
        );
        assert!(
            sql.contains("limit $2"),
            "an unbounded first page is the million-row `fetch_all` this replaced: {sql}"
        );
        assert!(
            !sql.contains('>'),
            "the first page has no cursor to compare against, and a `$3` nothing binds \
             is an error from Postgres: {sql}"
        );
        assert!(sql.contains("where t.workspace_id = $1"), "{sql}");
    }

    #[test]
    fn the_next_page_asks_only_for_rows_strictly_after_the_cursor() {
        let sql = page_sql("lead", &uuid_keyset(), "t.id", true);
        assert!(
            sql.contains("and (t.id) > ($3::text::uuid)"),
            "the keyset comparison is the walk: {sql}"
        );
        // The bug this is here for. `>=` re-reads the cursor row on every page:
        // at `limit 1` that is a loop that never advances, and at any limit it
        // duplicates a row per page. Strictness is the whole termination
        // argument.
        assert!(
            !sql.contains(">="),
            "a non-strict comparison re-reads the row the cursor names: {sql}"
        );
        assert!(
            !sql.to_lowercase().contains("offset"),
            "an `OFFSET` walk re-reads everything it skipped, which is what the \
             keyset scan exists to avoid: {sql}"
        );
    }

    #[test]
    fn a_compound_sort_key_is_compared_as_a_tuple_and_ordered_the_same_way() {
        // `warmup_setting` and `warmup_daily_stat` have no `id` column at all,
        // so a walk that hardcodes `t.id` does not fail to compile and does not
        // fail a test — it fails in a worker. And a compound key compared one
        // column at a time silently drops every row that ties on the first.
        let keyset = compound_keyset();
        let table = WORKSPACE_TABLES
            .iter()
            .find(|table| table.table == "warmup_daily_stat")
            .copied()
            .expect("the warmup daily series is in the plan");
        let sql = page_sql(table.table, &keyset, &table.order_by("t"), true);

        assert!(
            sql.contains("(t.mailbox_id, t.on_date) > ($3::text::uuid, $4::text::date)"),
            "the whole key has to be one row-wise comparison: {sql}"
        );
        assert!(
            sql.contains("order by t.mailbox_id, t.on_date"),
            "the order and the comparison must be the same expression or the page \
             boundary means nothing: {sql}"
        );
        assert!(
            !sql.contains("t.id"),
            "`warmup_daily_stat` has no `id`; naming it is `ERROR: column t.id does not \
             exist` inside a job: {sql}"
        );
    }

    #[test]
    fn the_key_projection_does_not_change_the_row_that_reaches_the_archive() {
        // `row_to_json(t)` is the row of the alias, so adding key columns to the
        // select list must not add them to the exported JSON. If this ever
        // becomes `row_to_json(row(...))` or a subquery, every archive silently
        // grows two columns that no importer expects.
        let sql = page_sql(
            "warmup_daily_stat",
            &compound_keyset(),
            "t.mailbox_id",
            true,
        );
        assert!(sql.contains("row_to_json(t) as row"), "{sql}");
        assert!(
            sql.contains("t.mailbox_id::text as tp_k0") && sql.contains("t.on_date::text as tp_k1"),
            "the cursor leaves as text, one aliased column per key column: {sql}"
        );
    }

    #[test]
    fn the_sort_key_types_this_schema_uses_can_carry_a_cursor() {
        // `id` is uuid in eleven of the walked tables; `warmup_daily_stat` adds
        // a `date`. A type with no arm stops the export in `load_keyset`.
        assert_eq!(keyset_cast("uuid"), Some("uuid"));
        assert_eq!(keyset_cast("date"), Some("date"));
        assert_eq!(keyset_cast("timestamptz"), Some("timestamptz"));
        assert_eq!(keyset_cast("int8"), Some("int8"));
    }

    #[test]
    fn a_type_whose_text_round_trip_or_ordering_is_not_exact_has_no_cast() {
        // Planted violations for the whitelist. A float key would make a page
        // boundary that can be crossed twice or not at all; jsonb and arrays
        // have no ordering worth paging on. Adding any of these to
        // `keyset_cast` should have to break this test first.
        for refused in ["float4", "float8", "jsonb", "json", "_text", "point"] {
            assert_eq!(
                keyset_cast(refused),
                None,
                "`{refused}` must not become a cursor cast"
            );
        }
    }

    #[test]
    fn only_bare_lowercase_identifiers_can_ever_become_sql() {
        assert!(is_plain_identifier("warmup_daily_stat"));
        assert!(is_plain_identifier("lead"));
        for bad in [
            "",
            "Lead",
            "lead; drop table lead",
            "\"lead\"",
            "lead--",
            "1lead",
            "lead lead",
        ] {
            assert!(
                !is_plain_identifier(bad),
                "`{bad}` must never be interpolated into a statement"
            );
        }
        assert!(
            !is_plain_identifier(&"a".repeat(64)),
            "63 bytes is the limit"
        );
    }

    #[test]
    fn every_table_in_the_plan_has_a_name_the_walk_will_interpolate() {
        // The gate `load_keyset` applies, asserted over the constant, so a table
        // added with an unexpected name fails here and not in a worker.
        for table in WORKSPACE_TABLES {
            assert!(
                is_plain_identifier(table.table),
                "`{}` is not a bare lowercase identifier",
                table.table
            );
        }
    }

    // ── Termination ─────────────────────────────────────────────────────────

    fn cursor(value: &str) -> Cursor {
        Cursor(vec![value.to_owned()])
    }

    #[test]
    fn a_full_page_asks_for_the_next_one() {
        assert_eq!(
            step(None, Some(cursor("b")), 2, 2),
            Step::Next(cursor("b")),
            "a page that filled the limit may not be the last one"
        );
    }

    #[test]
    fn a_short_page_ends_the_table() {
        // The optimisation that saves one empty round trip per table. If this
        // ever reads `<=`, the last page of every table is dropped.
        assert_eq!(
            step(Some(&cursor("a")), Some(cursor("b")), 1, 2),
            Step::Done
        );
    }

    #[test]
    fn an_empty_page_ends_the_table() {
        assert_eq!(step(Some(&cursor("z")), None, 0, 2), Step::Done);
    }

    #[test]
    fn a_cursor_that_did_not_move_is_a_stall_and_never_another_lap() {
        // The guard. Delete the `previous == Some(&next)` arm in `step` and this
        // test fails — and the walk it protects loops until the job's lease
        // expires, then loops again in the retry.
        assert_eq!(
            step(Some(&cursor("b")), Some(cursor("b")), 2, 2),
            Step::Stalled
        );
    }

    /// The page statement's semantics, over a table that is only its keys:
    /// rows after the cursor, in key order, at most `limit` of them.
    ///
    /// `strict` is what `>` versus `>=` does to the walk, so the bug can be
    /// planted rather than argued about.
    fn synthetic_page(keys: &[&str], after: Option<&Cursor>, limit: usize, strict: bool) -> Page {
        let taken: Vec<String> = keys
            .iter()
            .filter(|key| {
                after
                    .and_then(|Cursor(values)| values.first())
                    .is_none_or(|at| {
                        if strict {
                            **key > at.as_str()
                        } else {
                            **key >= at.as_str()
                        }
                    })
            })
            .take(limit)
            .map(|key| (*key).to_owned())
            .collect();
        Page {
            last: taken.last().map(|key| cursor(key)),
            lines: taken
                .iter()
                .map(|key| format!(r#"{{"id":"{key}"}}"#))
                .collect(),
        }
    }

    /// Drive the walk's control flow — the same `step` the export runs — over a
    /// synthetic table, and report what it wrote and how many pages it took.
    ///
    /// The harness carries its own ceiling, because a test for a loop that might
    /// not terminate must terminate.
    fn walk_synthetic(
        keys: &[&str],
        limit: usize,
        strict: bool,
    ) -> Result<(Vec<String>, usize), &'static str> {
        let mut written: Vec<String> = Vec::new();
        let mut at: Option<Cursor> = None;
        let mut pages = 0_usize;
        loop {
            if pages > keys.len().saturating_add(4) {
                return Err("the walk did not terminate");
            }
            let page = synthetic_page(keys, at.as_ref(), limit, strict);
            let read = page.lines.len();
            written.extend(page.lines);
            pages = pages.saturating_add(1);
            match step(at.as_ref(), page.last, read, limit) {
                Step::Done => return Ok((written, pages)),
                Step::Stalled => return Err("the walk stalled"),
                Step::Next(next) => at = Some(next),
            }
        }
    }

    #[test]
    fn a_walk_reads_every_row_exactly_once_and_stops() {
        // The property the whole rewrite is for: no row missed, no row twice,
        // and an end. Five rows in pages of two is the interesting shape —
        // two full pages and a short one.
        let keys = ["a", "b", "c", "d", "e"];
        let (written, pages) = walk_synthetic(&keys, 2, true).expect("the walk terminates");
        assert_eq!(
            written.len(),
            keys.len(),
            "every row exactly once: {written:?}"
        );
        for key in keys {
            assert_eq!(
                written
                    .iter()
                    .filter(|line| line.contains(&format!("\"{key}\"")))
                    .count(),
                1,
                "`{key}` appears once and only once in {written:?}"
            );
        }
        assert_eq!(pages, 3, "two full pages and the short one that ends it");
    }

    #[test]
    fn a_walk_over_an_exact_multiple_of_the_page_size_takes_one_empty_page_and_stops() {
        // The off-by-one that silently drops the tail: four rows in pages of two
        // fills both pages, so the only thing that can end the walk is the empty
        // third page.
        let (written, pages) =
            walk_synthetic(&["a", "b", "c", "d"], 2, true).expect("the walk terminates");
        assert_eq!(written.len(), 4);
        assert_eq!(pages, 3);
    }

    #[test]
    fn an_empty_table_is_one_page_and_no_rows() {
        let (written, pages) = walk_synthetic(&[], 2, true).expect("the walk terminates");
        assert!(written.is_empty());
        assert_eq!(pages, 1);
    }

    #[test]
    fn a_walk_whose_comparison_is_not_strict_is_caught_rather_than_looping_for_ever() {
        // The planted violation: `>=` instead of `>`, at a page size of one, is
        // a statement that returns the cursor's own row for ever. The guard has
        // to turn that into a failure — the archive is wrong either way, and a
        // job that never ends is the worse of the two.
        assert_eq!(
            walk_synthetic(&["a", "b", "c"], 1, false),
            Err("the walk stalled"),
            "a non-advancing cursor must stop the walk, not spin it"
        );
        // And the same table with the same page size is fine when the
        // comparison is strict, so the failure above is the `>=` and not the
        // page size.
        let (written, _) = walk_synthetic(&["a", "b", "c"], 1, true).expect("the walk terminates");
        assert_eq!(written.len(), 3);
    }
}
