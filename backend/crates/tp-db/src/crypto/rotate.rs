//! Re-wrapping every DEK under a new master key version.
//!
//! Rotation is online, batched and restartable (design-ops-security.md
//! §10.2.4). Both versions stay in `TP_ENCRYPTION_KEY` until every row has
//! moved; the old version keeps decrypting the whole time, so there is no flag
//! day and no window where a mailbox cannot be opened.
//!
//! Nothing here is clever. The interesting part is the refusal:
//! [`check_keyring_covers_database`] runs at boot and fails loudly when the
//! keyring lacks a version rows are still sealed under, because dropping a
//! version does not delete those rows — it orphans them permanently, and an
//! operator who discovers that from a decrypt failure six weeks later has
//! already restored the wrong backup.

use sqlx::{PgConnection, PgPool, Row as _};
use tp_domain::ids::WorkspaceId;
use uuid::Uuid;

use super::dek::{self, FieldSpec};
use super::envelope::{Aad, CryptoError, Envelope};
use super::master::{KeyVersion, Keyring};
use crate::error::DbError;
use crate::tx::WorkspaceScope;

/// Rows re-encrypted per transaction.
///
/// design-ops-security.md §10.2.4's default. It is a tuning knob, not a
/// measurement: small enough that no statement holds a long lock, large enough
/// that a rotation is not one round trip per row. Callers may pass their own.
pub const ROTATION_BATCH_ROWS: usize = 500;

/// The nil uuid, used for the owner slot of the one encrypted table whose
/// `workspace_id` is nullable (`notification_channel`, where NULL means
/// instance-level rather than belonging to a workspace).
const INSTANCE_OWNER: Uuid = Uuid::nil();

/// One encrypted column group in the schema, and everything needed to rebuild
/// its AAD.
///
/// This registry is the answer to "which columns must a rotation walk". It is
/// read from `migrations/`, and `crypto_rotation.rs` checks it against
/// `information_schema` when a database is available, so a column group added
/// without a line here fails a test instead of quietly never rotating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedColumn {
    /// The table.
    pub table: &'static str,
    /// The tenant column that opens the AAD. See [`Aad::for_row`].
    ///
    /// Ignored when [`Self::owner_expr`] is set; kept populated anyway so the
    /// registry always names the column the tenant *logically* comes from.
    pub owner_column: &'static str,
    /// A constant SQL scalar expression yielding the owner, for the child
    /// tables that deliberately carry no `workspace_id` of their own because
    /// their parent is the tenancy boundary.
    ///
    /// The expression is a `&'static str` written in this file — no caller
    /// input reaches it — and it is evaluated under the same RLS-forced
    /// connection as the rest of the statement, so it cannot reach a row the
    /// scan could not already see.
    pub owner_expr: Option<&'static str>,
    /// True when `owner_column` is nullable and NULL means instance-level.
    pub owner_nullable: bool,
    /// The primary key column.
    pub id_column: &'static str,
    /// The logical column name recorded in the AAD (`secret`, not
    /// `secret_ciphertext`).
    pub aad_column: &'static str,
    /// `<name>_ciphertext`.
    pub ciphertext_column: &'static str,
    /// `<name>_nonce`.
    pub nonce_column: &'static str,
    /// `<name>_key_id`.
    pub key_id_column: &'static str,
    /// `<name>_alg`, where the table has one.
    pub alg_column: Option<&'static str>,
    /// Which key derivation and HKDF label the column uses.
    pub spec: FieldSpec,
    /// True when the table's RLS policy names `tp_is_system()`, so one
    /// instance-wide connection can read every row of it. False for the tables
    /// carrying the generated `workspace_id = tp_current_workspace()` policy,
    /// which must be visited once per workspace — see
    /// [`observed_key_ids_across`].
    pub system_visible: bool,
}

/// The OAuth verifier, grant or API key for a workspace.
pub const VICEVOX_CREDENTIAL: EncryptedColumn = EncryptedColumn {
    table: "vicevox_credential",
    owner_column: "workspace_id",
    owner_expr: None,
    owner_nullable: false,
    id_column: "id",
    aad_column: "secret",
    ciphertext_column: "secret_ciphertext",
    nonce_column: "secret_nonce",
    key_id_column: "secret_key_id",
    alg_column: None,
    spec: FieldSpec::per_row("vicevox-credential"),
    system_visible: false,
};

/// Every envelope-encrypted column group in the schema.
pub const ENCRYPTED_COLUMNS: &[EncryptedColumn] = &[
    EncryptedColumn {
        table: "user_mfa_factor",
        owner_column: "user_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "secret",
        ciphertext_column: "secret_ciphertext",
        nonce_column: "secret_nonce",
        key_id_column: "secret_key_id",
        alg_column: None,
        spec: dek::MFA_SECRET,
        // `user_mfa_factor_self` is `tp_is_system() or user_id = tp_current_user()`.
        system_visible: true,
    },
    EncryptedColumn {
        table: "mailbox_credential",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "secret",
        ciphertext_column: "secret_ciphertext",
        nonce_column: "secret_nonce",
        key_id_column: "secret_key_id",
        alg_column: Some("secret_alg"),
        spec: dek::MAILBOX_CREDENTIAL,
        system_visible: false,
    },
    // The PKCE verifier of a pending OAuth consent. Sealed in
    // `tp_app::services::mailbox_oauth::seal_verifier` under
    // [`dek::MAILBOX_CREDENTIAL`] — the *same* label as `mailbox_credential`,
    // deliberately: a `per_row` spec folds the AAD (owner, table, column, row
    // id) into the HKDF `info`, so this column's keys and that one's are
    // different keys despite the shared label. The label cannot be changed to
    // something tidier without orphaning every pending consent.
    //
    // A verifier lives fifteen minutes, so a rotation will usually find nothing
    // here. "Usually nothing" is not "nothing": the rows that *are* present are
    // sealed under whatever version was active when consent started, and until
    // this entry existed they were invisible to `versions_still_in_use`, so a
    // `key retire` could drop the version still holding them.
    EncryptedColumn {
        table: "mailbox_oauth_authorization",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "verifier",
        ciphertext_column: "verifier_ciphertext",
        nonce_column: "verifier_nonce",
        key_id_column: "verifier_key_id",
        alg_column: Some("verifier_alg"),
        spec: dek::MAILBOX_CREDENTIAL,
        // `mailbox_oauth_authorization_tenant` is
        // `workspace_id = tp_current_workspace() or tp_is_system()`.
        system_visible: true,
    },
    EncryptedColumn {
        table: "provider_tenant_credential",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "secret",
        ciphertext_column: "secret_ciphertext",
        nonce_column: "secret_nonce",
        key_id_column: "secret_key_id",
        alg_column: Some("secret_alg"),
        spec: dek::PROVIDER_TENANT_CREDENTIAL,
        system_visible: false,
    },
    VICEVOX_CREDENTIAL,
    EncryptedColumn {
        table: "provider",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "secret",
        ciphertext_column: "secret_ciphertext",
        nonce_column: "secret_nonce",
        key_id_column: "secret_key_id",
        alg_column: Some("secret_alg"),
        spec: dek::PROVIDER_SECRET,
        system_visible: false,
    },
    EncryptedColumn {
        table: "domain_dkim_key",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "private_key",
        ciphertext_column: "private_key_ciphertext",
        nonce_column: "private_key_nonce",
        key_id_column: "private_key_key_id",
        alg_column: Some("private_key_alg"),
        spec: dek::DKIM_PRIVATE_KEY,
        system_visible: false,
    },
    EncryptedColumn {
        table: "webhook",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "destination",
        ciphertext_column: "destination_ciphertext",
        nonce_column: "destination_nonce",
        key_id_column: "destination_key_id",
        alg_column: None,
        spec: crate::repo::webhook::DESTINATION,
        system_visible: false,
    },
    EncryptedColumn {
        table: "webhook",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "auth_header",
        ciphertext_column: "auth_header_ciphertext",
        nonce_column: "auth_header_nonce",
        key_id_column: "auth_header_key_id",
        alg_column: None,
        spec: dek::WEBHOOK_AUTH_HEADER,
        system_visible: false,
    },
    EncryptedColumn {
        table: "notification_channel",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: true,
        id_column: "id",
        aad_column: "credential",
        ciphertext_column: "credential_ciphertext",
        nonce_column: "credential_nonce",
        key_id_column: "credential_key_id",
        alg_column: None,
        spec: dek::NOTIFICATION_CREDENTIAL,
        // `notification_channel_tenant` is `workspace_id is null or
        // workspace_id = tp_current_workspace() or tp_is_system()`.
        //
        // This said `false` until the RLS cross-check below was written, and
        // the difference is not cosmetic. Under `false` the table is visited
        // once per workspace, and an instance with **no** workspaces is never
        // visited at all — so its instance-level channels (`workspace_id is
        // null`, the ops alerting an operator configures before onboarding the
        // first tenant, or what is left after the last one is deleted) were
        // never rotated, and `versions_still_in_use` never reported the version
        // still sealing them. A `key retire` would then orphan exactly the
        // credentials that page the operator.
        system_visible: true,
    },
    EncryptedColumn {
        table: "sequence_step",
        owner_column: "workspace_id",
        owner_expr: None,
        owner_nullable: false,
        id_column: "id",
        aad_column: "webhook_secret",
        ciphertext_column: "webhook_secret_ciphertext",
        nonce_column: "webhook_secret_nonce",
        key_id_column: "webhook_secret_key_id",
        alg_column: None,
        spec: dek::SEQUENCE_WEBHOOK_SECRET,
        system_visible: false,
    },
    // The one child table in the registry. `webhook_secret` carries no
    // `workspace_id` on purpose — `webhook` is the tenancy boundary and its RLS
    // policy reaches through — so the owner that opens the AAD is read back
    // from the parent. Its columns are `ciphertext`/`nonce`/`key_id` with no
    // prefix, which is also why the `%\_nonce` scan in `crypto_rotation.rs`
    // could not see it: that test now scans for a bare `nonce` too.
    EncryptedColumn {
        table: "webhook_secret",
        owner_column: "workspace_id",
        owner_expr: Some(
            "(select w.workspace_id from webhook w where w.id = webhook_secret.webhook_id)",
        ),
        owner_nullable: false,
        id_column: "id",
        aad_column: "secret",
        ciphertext_column: "ciphertext",
        nonce_column: "nonce",
        key_id_column: "key_id",
        alg_column: None,
        spec: crate::repo::webhook::SIGNING_SECRET,
        system_visible: false,
    },
];

/// A column recording which key version signed a long-lived HMAC token, rather
/// than which one encrypted a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenKeyColumn {
    /// The table.
    pub table: &'static str,
    /// The column holding the key version.
    pub key_id_column: &'static str,
    /// As [`EncryptedColumn::system_visible`].
    pub system_visible: bool,
}

/// Columns that name a key version without holding ciphertext.
///
/// Rotation does not rewrite them — there is nothing to re-encrypt — but
/// retiring a version they still name invalidates the tokens, and an
/// unsubscribe link that stops working two years after the email was sent is a
/// compliance failure rather than an inconvenience (§10.2.4). The coverage
/// check therefore counts them too.
pub const TOKEN_KEY_ID_COLUMNS: &[TokenKeyColumn] = &[TokenKeyColumn {
    table: "message_event",
    key_id_column: "token_key_id",
    system_visible: false,
}];

impl EncryptedColumn {
    /// The AAD for one row of this column.
    #[must_use]
    pub fn aad(&self, owner_id: Uuid, row_id: Uuid) -> Aad {
        Aad::for_row(owner_id, self.table, self.aad_column, row_id)
    }
}

/// Re-seal one value under the keyring's active version.
///
/// Returns `None` when the envelope is already active and byte-identical work
/// would be wasted — a resumed rotation therefore skips the rows an interrupted
/// one already moved, without needing a cursor.
pub fn rewrap(
    keyring: &Keyring,
    spec: FieldSpec,
    aad: &Aad,
    envelope: &Envelope,
) -> Result<Option<Envelope>, CryptoError> {
    if !needs_rotation(keyring, envelope)? {
        return Ok(None);
    }
    let plaintext = envelope.open(keyring, spec, aad)?;
    Envelope::seal(keyring, spec, aad, &plaintext).map(Some)
}

/// Whether a value is sealed under something other than the active version.
///
/// Also true for a row whose `key_id` is the legacy bare `1` form written by
/// WP-04's interim seal: rotation normalises it to `v1`.
pub fn needs_rotation(keyring: &Keyring, envelope: &Envelope) -> Result<bool, CryptoError> {
    let version = envelope.key_version()?;
    Ok(version != keyring.active() || envelope.key_id != keyring.active().key_id())
}

/// How much of one column has moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RotationProgress {
    /// Rows holding a value in this column.
    pub total: u64,
    /// Rows already on the active version.
    pub rotated: u64,
}

impl RotationProgress {
    /// Rows still to move.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.total.saturating_sub(self.rotated)
    }

    /// Whole percent complete. An empty column is complete.
    #[must_use]
    pub const fn percent(&self) -> u64 {
        if self.total == 0 {
            return 100;
        }
        self.rotated.saturating_mul(100).div_euclid(self.total)
    }
}

/// Run a statement assembled from the identifiers in [`ENCRYPTED_COLUMNS`].
///
/// This is the audit `AssertSqlSafe` asks for, written once: **every**
/// interpolated fragment in this module is a `&'static str` from the registry
/// above or from [`HMAC_KEY_ID_COLUMNS`], and every value is bound. Nothing a
/// caller supplies ever reaches the statement text. sqlx cannot express "these
/// identifiers are constants" in its type system, so it is stated here instead
/// of scattered across five call sites.
async fn run_dynamic(
    conn: &mut PgConnection,
    sql: String,
) -> Result<Vec<sqlx::postgres::PgRow>, DbError> {
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// Every distinct `key_id` a column's rows reference.
pub async fn observed_key_ids(
    conn: &mut PgConnection,
    column: &EncryptedColumn,
) -> Result<Vec<String>, DbError> {
    let sql = format!(
        "select distinct {key} as key_id from {table} where {key} is not null",
        key = column.key_id_column,
        table = column.table,
    );
    let rows = run_dynamic(&mut *conn, sql).await?;
    rows.iter()
        .map(|row| row.try_get::<String, _>("key_id").map_err(DbError::from))
        .collect()
}

/// Every distinct key version **this connection can see**.
///
/// `system_visible` selects which half of the registry to scan; see
/// [`observed_key_ids_across`] for why there are two halves and why calling
/// this on its own is not a coverage check.
pub async fn observed_key_ids_visible(
    conn: &mut PgConnection,
    system_visible: bool,
    seen: &mut Vec<String>,
) -> Result<(), DbError> {
    for column in ENCRYPTED_COLUMNS
        .iter()
        .filter(|column| column.system_visible == system_visible)
    {
        for key_id in observed_key_ids(conn, column).await? {
            if !seen.contains(&key_id) {
                seen.push(key_id);
            }
        }
    }
    for token in TOKEN_KEY_ID_COLUMNS
        .iter()
        .filter(|token| token.system_visible == system_visible)
    {
        let sql = format!(
            "select distinct {key} as key_id from {table} where {key} is not null",
            key = token.key_id_column,
            table = token.table,
        );
        for row in run_dynamic(&mut *conn, sql).await? {
            let key_id: String = row.try_get("key_id")?;
            if !seen.contains(&key_id) {
                seen.push(key_id);
            }
        }
    }
    Ok(())
}

/// Every distinct key version referenced anywhere in the database.
///
/// # Why this takes a pool and a workspace list
///
/// RLS is FORCED and the application role is `nobypassrls`, so "scan every
/// row" is not something one connection can do. Most encrypted tables carry the
/// generated tenant policy `workspace_id = tp_current_workspace()`, which
/// admits **no** system read: a scan under [`WorkspaceScope::system`] returns
/// zero rows and would pass a coverage check vacuously — the worst possible
/// outcome for a check whose entire job is to refuse. So the sweep visits each
/// workspace under [`WorkspaceScope::system_for`], and only the tables whose
/// policy names `tp_is_system()` (today: `user_mfa_factor`) are read once
/// instance-wide.
///
/// The caller supplies the workspace list because listing workspaces belongs to
/// the workspace repository, not to the crypto layer.
pub async fn observed_key_ids_across(
    pool: &PgPool,
    workspaces: &[WorkspaceId],
) -> Result<Vec<String>, DbError> {
    let mut seen: Vec<String> = Vec::new();
    {
        let mut conn = WorkspaceScope::system().acquire(pool).await?;
        observed_key_ids_visible(&mut conn, true, &mut seen).await?;
    }
    for workspace in workspaces {
        let mut conn = WorkspaceScope::system_for(*workspace).acquire(pool).await?;
        observed_key_ids_visible(&mut conn, false, &mut seen).await?;
    }
    Ok(seen)
}

/// Refuse to boot on a keyring that would orphan ciphertext.
///
/// This is the check design-ops-security.md §6.2's last table row describes and
/// the one the `VersionRegression` message was written for. Run it after
/// migrations and before the server starts serving, with every workspace in the
/// instance — a workspace omitted here is a workspace whose credentials this
/// check cannot vouch for.
pub async fn check_keyring_covers_database(
    pool: &PgPool,
    keyring: &Keyring,
    workspaces: &[WorkspaceId],
) -> Result<(), DbError> {
    let observed = observed_key_ids_across(pool, workspaces).await?;
    keyring
        .check_covers(observed.iter().map(String::as_str))
        .map_err(DbError::from)
}

/// How far one column's rotation has got.
pub async fn progress(
    conn: &mut PgConnection,
    column: &EncryptedColumn,
    keyring: &Keyring,
) -> Result<RotationProgress, DbError> {
    let sql = format!(
        "select count(*) as total, \
                count(*) filter (where {key} = $1) as rotated \
           from {table} where {ciphertext} is not null",
        key = column.key_id_column,
        table = column.table,
        ciphertext = column.ciphertext_column,
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(keyring.active().key_id())
        .fetch_one(&mut *conn)
        .await?;
    let total: i64 = row.try_get("total")?;
    let rotated: i64 = row.try_get("rotated")?;
    Ok(RotationProgress {
        total: u64::try_from(total).unwrap_or(0),
        rotated: u64::try_from(rotated).unwrap_or(0),
    })
}

/// Move up to `batch` rows of one column onto the active key version.
///
/// Returns how many rows moved. Zero means the column is done. The caller loops
/// until zero, one transaction per call, which is what makes an interrupted
/// rotation resumable with no cursor to store: the `key_id <> active` predicate
/// *is* the cursor.
///
/// Each update re-checks the old `key_id`, so a row that another process moved
/// in between is skipped rather than clobbered.
pub async fn rotate_batch(
    conn: &mut PgConnection,
    keyring: &Keyring,
    column: &EncryptedColumn,
    batch: usize,
) -> Result<u64, DbError> {
    let active = keyring.active().key_id();
    let owner_source = column.owner_expr.unwrap_or(column.owner_column);
    let owner_expr = if column.owner_nullable {
        format!("coalesce({owner_source}, $3)")
    } else {
        owner_source.to_owned()
    };
    let select = format!(
        "select {id} as row_id, {owner} as owner_id, \
                {ciphertext} as ciphertext, {nonce} as nonce, {key} as key_id \
           from {table} \
          where {ciphertext} is not null and {key} is distinct from $1 \
          order by {id} \
          limit $2",
        id = column.id_column,
        owner = owner_expr,
        ciphertext = column.ciphertext_column,
        nonce = column.nonce_column,
        key = column.key_id_column,
        table = column.table,
    );

    let limit = i64::try_from(batch).unwrap_or(i64::MAX);
    let mut query = sqlx::query(sqlx::AssertSqlSafe(select))
        .bind(&active)
        .bind(limit);
    if column.owner_nullable {
        query = query.bind(INSTANCE_OWNER);
    }
    let rows = query.fetch_all(&mut *conn).await?;

    let update = format!(
        "update {table} set {ciphertext} = $1, {nonce} = $2, {key} = $3 \
          where {id} = $4 and {key} is not distinct from $5",
        table = column.table,
        ciphertext = column.ciphertext_column,
        nonce = column.nonce_column,
        key = column.key_id_column,
        id = column.id_column,
    );

    let mut moved = 0_u64;
    for row in rows {
        let row_id: Uuid = row.try_get("row_id")?;
        let owner_id: Uuid = row.try_get("owner_id")?;
        let ciphertext: Vec<u8> = row.try_get("ciphertext")?;
        let nonce: Vec<u8> = row.try_get("nonce")?;
        let key_id: String = row.try_get("key_id")?;

        let aad = column.aad(owner_id, row_id);
        let envelope = Envelope::from_columns(ciphertext, &nonce, &key_id, None)?;
        let Some(resealed) = rewrap(keyring, column.spec, &aad, &envelope)? else {
            continue;
        };

        moved = moved.saturating_add(
            sqlx::query(sqlx::AssertSqlSafe(update.clone()))
                .bind(&resealed.ciphertext)
                .bind(resealed.nonce.as_slice())
                .bind(&resealed.key_id)
                .bind(row_id)
                .bind(&key_id)
                .execute(&mut *conn)
                .await?
                .rows_affected(),
        );
    }
    Ok(moved)
}

/// Rotate one column to completion, batch by batch.
///
/// Safe to interrupt: the next call starts from whatever is left.
pub async fn rotate_column(
    conn: &mut PgConnection,
    keyring: &Keyring,
    column: &EncryptedColumn,
    batch: usize,
) -> Result<u64, DbError> {
    let mut total = 0_u64;
    loop {
        let moved = rotate_batch(conn, keyring, column, batch).await?;
        if moved == 0 {
            return Ok(total);
        }
        total = total.saturating_add(moved);
    }
}

/// Rotate every encrypted column in the instance onto the active key version.
///
/// The scope story is [`observed_key_ids_across`]'s: the system-visible tables
/// once, then every workspace's tables under
/// [`WorkspaceScope::system_for`]. A workspace missing from `workspaces` is a
/// workspace that does not get rotated — and one whose old key version
/// therefore cannot be retired, which [`versions_still_in_use`] will say so
/// long as the same list is passed to both.
///
/// Returns the number of rows moved. Safe to interrupt and re-run.
pub async fn rotate_everything(
    pool: &PgPool,
    keyring: &Keyring,
    workspaces: &[WorkspaceId],
    batch: usize,
) -> Result<u64, DbError> {
    let mut moved = 0_u64;
    {
        let mut conn = WorkspaceScope::system().acquire(pool).await?;
        for column in ENCRYPTED_COLUMNS.iter().filter(|c| c.system_visible) {
            moved = moved.saturating_add(rotate_column(&mut conn, keyring, column, batch).await?);
        }
    }
    for workspace in workspaces {
        let mut conn = WorkspaceScope::system_for(*workspace).acquire(pool).await?;
        for column in ENCRYPTED_COLUMNS.iter().filter(|c| !c.system_visible) {
            moved = moved.saturating_add(rotate_column(&mut conn, keyring, column, batch).await?);
        }
    }
    Ok(moved)
}

/// The version a `key retire` would remove, and whether anything still needs it.
///
/// `retire` refuses while this returns rows; §10.2.4 additionally requires an
/// explicit `--force` acknowledgement for the HMAC consequence, which is the
/// CLI's business, not this module's.
pub async fn versions_still_in_use(
    pool: &PgPool,
    workspaces: &[WorkspaceId],
) -> Result<Vec<KeyVersion>, DbError> {
    let mut versions: Vec<KeyVersion> = Vec::new();
    for key_id in observed_key_ids_across(pool, workspaces).await? {
        let version = KeyVersion::parse_key_id(&key_id).map_err(DbError::from)?;
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    versions.sort_unstable();
    Ok(versions)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a test assertion that cannot fail loudly is not one"
)]
mod tests {
    use super::*;

    const V1: &str = "5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=";
    const V2: &str = "9tQ2c0Fb7Kx1sVn4LpJ6HdG1sEuRfMoNiKlQwEaXbY0=";

    #[test]
    fn every_registered_column_has_a_distinct_label_and_a_matching_group() {
        // The physical columns are normally `<aad_column>_ciphertext` and
        // friends, and the AAD depends on `aad_column` being the logical name
        // the sealing code passed — get that wrong and nothing decrypts.
        //
        // One table is exempt, and the exemption is enumerated rather than
        // loosened into a general rule: `webhook_secret` names its columns
        // `ciphertext`/`nonce`/`key_id` with no prefix, because the whole row
        // *is* one secret. Its AAD still says `secret`, matching
        // `repo::webhook::secret_aad`, and that name cannot be changed to fit
        // the convention — changing it orphans every stored secret.
        const BARE_COLUMN_TABLES: &[&str] = &["webhook_secret"];

        // Uniqueness is per derivation, and the reason is in how the key is
        // derived (`dek::DataKey::derive`).
        //
        // `Derivation::Field` derives from the label *alone*, so two Field
        // columns sharing a label share one key across both columns. Still
        // banned outright.
        //
        // `Derivation::Row` folds `label || 0x00 || aad` into the HKDF `info`,
        // and the AAD names the owner, the table, the column and the row id. So
        // two Row columns may share a label and still never share a key, which
        // is what `mailbox_credential.secret` and
        // `mailbox_oauth_authorization.verifier` do on purpose. What must be
        // unique for those is the (table, aad_column) pair — the thing a
        // copy-pasted registry entry gets wrong, and the thing that decides the
        // key.
        let mut groups: Vec<(&str, &str)> = ENCRYPTED_COLUMNS
            .iter()
            .map(|column| (column.table, column.aad_column))
            .collect();
        groups.sort_unstable();
        let group_count = groups.len();
        groups.dedup();
        assert_eq!(
            groups.len(),
            group_count,
            "two registry entries name the same (table, aad_column)"
        );

        let mut field_labels: Vec<&str> = ENCRYPTED_COLUMNS
            .iter()
            .filter(|column| column.spec.derivation == dek::Derivation::Field)
            .map(|column| column.spec.label)
            .collect();
        field_labels.sort_unstable();
        let field_count = field_labels.len();
        field_labels.dedup();
        assert_eq!(
            field_labels.len(),
            field_count,
            "two Derivation::Field columns share an HKDF label, so they share a key"
        );

        // A label must pick one derivation and keep it. Two derivations behind
        // one label are not colliding today — the `0x00` separator and the AAD
        // keep the `info` strings apart — but it leaves a trap where flipping
        // the Row column to Field silently merges it into the Field column's
        // key, and nothing else would catch that.
        for column in ENCRYPTED_COLUMNS {
            for other in ENCRYPTED_COLUMNS {
                assert!(
                    column.spec.label != other.spec.label
                        || column.spec.derivation == other.spec.derivation,
                    "{} and {} share the label {} with different derivations",
                    column.table,
                    other.table,
                    column.spec.label
                );
            }
        }

        for column in ENCRYPTED_COLUMNS {
            if BARE_COLUMN_TABLES.contains(&column.table) {
                assert_eq!(column.ciphertext_column, "ciphertext");
                assert_eq!(column.nonce_column, "nonce");
                assert_eq!(column.key_id_column, "key_id");
                continue;
            }
            assert!(column.ciphertext_column.starts_with(column.aad_column));
            assert!(column.nonce_column.starts_with(column.aad_column));
            assert!(column.key_id_column.starts_with(column.aad_column));
        }
    }

    #[test]
    fn only_a_child_table_carries_an_owner_expression() {
        // `owner_expr` exists for the tables whose tenant lives on a parent.
        // Every one of them must still name the column it logically comes from,
        // and every *other* entry must leave it None — an owner expression on a
        // table that has its own `workspace_id` would be a slower way to read
        // the same value, and a sign somebody copied the wrong entry.
        for column in ENCRYPTED_COLUMNS {
            if let Some(expr) = column.owner_expr {
                assert!(
                    expr.contains(column.owner_column),
                    "{}'s owner expression does not mention {}",
                    column.table,
                    column.owner_column
                );
                assert!(
                    expr.contains(column.table),
                    "{}'s owner expression must correlate with its own table",
                    column.table
                );
            }
        }
        assert_eq!(
            ENCRYPTED_COLUMNS
                .iter()
                .filter(|column| column.owner_expr.is_some())
                .count(),
            1,
            "a new child-table entry needs its own review of the RLS reach-through"
        );
    }

    #[test]
    fn rewrap_moves_a_value_forward_and_leaves_an_active_one_alone() {
        let old = Keyring::parse(&format!("v1:{V1}")).unwrap();
        let both = Keyring::parse(&format!("v2:{V2},v1:{V1}")).unwrap();
        let column = &ENCRYPTED_COLUMNS[1];
        let aad = column.aad(Uuid::from_u128(1), Uuid::from_u128(2));

        let sealed = Envelope::seal(&old, column.spec, &aad, b"hunter2").unwrap();
        assert!(needs_rotation(&both, &sealed).unwrap());

        let moved = rewrap(&both, column.spec, &aad, &sealed).unwrap().unwrap();
        assert_eq!(moved.key_id, "v2");
        assert_eq!(
            moved.open(&both, column.spec, &aad).unwrap().as_slice(),
            b"hunter2"
        );

        assert!(!needs_rotation(&both, &moved).unwrap());
        assert!(rewrap(&both, column.spec, &aad, &moved).unwrap().is_none());
    }

    #[test]
    fn progress_percent_is_whole_and_an_empty_column_is_complete() {
        assert_eq!(RotationProgress::default().percent(), 100);
        let half = RotationProgress {
            total: 40_207,
            rotated: 12_481,
        };
        assert_eq!(half.percent(), 31);
        assert_eq!(half.remaining(), 27_726);
    }
}
