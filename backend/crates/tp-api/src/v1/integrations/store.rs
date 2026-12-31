//! Session-bound authorizations and workspace credentials.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Serialize, de::DeserializeOwned};
use sqlx::{Postgres, Transaction};
use tp_app::AppCtx;
use tp_db::DbError;
use tp_db::crypto::envelope::Envelope;
use tp_db::crypto::master::Keyring;
use tp_db::crypto::rotate::VICEVOX_CREDENTIAL as FIELD;
use uuid::Uuid;

use super::invalid;
use super::remote::{Credential, Pending, ViceVox};
use crate::middleware::tenancy::Scoped;
use crate::{ApiError, ApiResult, ErrorCode};

pub(super) struct Store<'a> {
    ctx: &'a AppCtx,
    scoped: &'a Scoped,
    workspace: Uuid,
}

pub(super) struct Connection {
    pub id: Uuid,
    pub token: Credential,
    pub remote_workspace: Option<Uuid>,
    pub account_ids: Vec<Uuid>,
}

impl Connection {
    pub(super) fn selected(&self) -> ApiResult<Uuid> {
        self.remote_workspace
            .ok_or_else(|| invalid("Select the ViceVox accounts for this workspace first."))
    }

    pub(super) fn check_id(&self, expected: Uuid) -> ApiResult<()> {
        if self.id == expected {
            return Ok(());
        }
        Err(stale())
    }
}

#[derive(sqlx::FromRow)]
struct Encrypted {
    id: Uuid,
    secret_ciphertext: Vec<u8>,
    secret_nonce: Vec<u8>,
    secret_key_id: String,
    remote_workspace: Option<Uuid>,
    account_ids: Vec<Uuid>,
}

fn stale() -> ApiError {
    ApiError::with_detail(
        ErrorCode::PreconditionFailed,
        "The ViceVox connection changed. Refresh this page.",
    )
}

fn internal() -> ApiError {
    ApiError::new(ErrorCode::InternalError)
}

fn seal<T: Serialize>(
    keyring: &Keyring,
    workspace: Uuid,
    id: Uuid,
    value: &T,
) -> ApiResult<Envelope> {
    let bytes = serde_json::to_vec(value).map_err(|_| internal())?;
    Ok(
        Envelope::seal(keyring, FIELD.spec, &FIELD.aad(workspace, id), &bytes)
            .map_err(DbError::from)?,
    )
}

impl Encrypted {
    fn open<T: DeserializeOwned>(self, keyring: &Keyring, workspace: Uuid) -> ApiResult<T> {
        let secret = Envelope::from_columns(
            self.secret_ciphertext,
            &self.secret_nonce,
            &self.secret_key_id,
            None,
        )
        .map_err(DbError::from)?;
        let bytes = secret
            .open(keyring, FIELD.spec, &FIELD.aad(workspace, self.id))
            .map_err(DbError::from)?;
        serde_json::from_slice(&bytes).map_err(|_| internal())
    }
}

impl<'a> Store<'a> {
    pub(super) fn new(ctx: &'a AppCtx, scoped: &'a Scoped) -> Self {
        Self {
            ctx,
            scoped,
            workspace: scoped.tenant.workspace_id.as_uuid(),
        }
    }

    async fn begin(&self) -> ApiResult<Transaction<'static, Postgres>> {
        Ok(self.scoped.tenant.scope.begin(self.ctx.pool()).await?)
    }

    fn keyring(&self) -> ApiResult<&Keyring> {
        self.ctx.keyring().map(AsRef::as_ref).ok_or_else(|| {
            ApiError::with_detail(
                ErrorCode::ProviderNotConfigured,
                "Set the server encryption key before you connect ViceVox.",
            )
        })
    }

    pub(super) async fn authorize(&self, provider: &ViceVox) -> ApiResult<String> {
        if self.current().await?.is_some() {
            return Err(stale());
        }
        let session = self
            .scoped
            .principal()
            .require_session()?
            .session_id
            .as_uuid();
        let redirect = format!("{}/app/social", self.ctx.config().public_url_base());
        let mut tx = self.begin().await?;
        // Dynamic registration is rate limited for the entire installation.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('vicevox_client'))")
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?;
        let registered: Option<String> =
            sqlx::query_scalar("SELECT client_id FROM vicevox_client WHERE redirect_uri = $1")
                .bind(&redirect)
                .fetch_optional(&mut *tx)
                .await
                .map_err(DbError::from)?;
        let client_id = if let Some(id) = registered {
            id
        } else {
            let id = provider.register(&redirect).await?;
            sqlx::query(
                "INSERT INTO vicevox_client (id, redirect_uri, client_id) VALUES ($1,$2,$3)",
            )
            .bind(Uuid::now_v7())
            .bind(&redirect)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?;
            id
        };
        let state = Uuid::new_v4();
        let pending = Pending {
            client_id,
            redirect,
            verifier: URL_SAFE_NO_PAD
                .encode([Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat()),
        };
        let url = ViceVox::authorize(&pending, state)?;
        let id = Uuid::now_v7();
        let secret = seal(self.keyring()?, self.workspace, id, &pending)?;
        sqlx::query(
            "DELETE FROM vicevox_credential WHERE workspace_id = $1 AND method = 'pending'
            AND (session_id = $2 OR expires_at <= now())",
        )
        .bind(self.workspace)
        .bind(session)
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;
        sqlx::query("INSERT INTO vicevox_credential
            (id, workspace_id, method, session_id, state, expires_at, secret_ciphertext, secret_nonce, secret_key_id)
            VALUES ($1, $2, 'pending', $3, $4, now() + interval '10 minutes', $5, $6, $7)")
            .bind(id).bind(self.workspace).bind(session).bind(state)
            .bind(secret.ciphertext).bind(secret.nonce.as_slice()).bind(secret.key_id)
            .execute(&mut *tx).await.map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(url)
    }

    pub(super) async fn take(&self, state: Uuid) -> ApiResult<Pending> {
        let session = self
            .scoped
            .principal()
            .require_session()?
            .session_id
            .as_uuid();
        let mut tx = self.begin().await?;
        let pending = sqlx::query_as::<_, Encrypted>(
            "DELETE FROM vicevox_credential WHERE workspace_id = $1 AND method = 'pending'
                AND session_id = $2 AND state = $3 AND expires_at > now() RETURNING *",
        )
        .bind(self.workspace)
        .bind(session)
        .bind(state)
        .fetch_optional(&mut *tx)
        .await
        .map_err(DbError::from)?
        .ok_or_else(|| {
            invalid("This ViceVox request expired or belongs to another session. Connect again.")
        })?;
        tx.commit().await.map_err(DbError::from)?;
        pending.open(self.keyring()?, self.workspace)
    }

    pub(super) async fn save(&self, token: &Credential) -> ApiResult<()> {
        let id = Uuid::now_v7();
        let secret = seal(self.keyring()?, self.workspace, id, token)?;
        let mut tx = self.begin().await?;
        // An old consent tab must never replace a newer connection.
        let saved = sqlx::query(
            "INSERT INTO vicevox_credential
            (id, workspace_id, method, secret_ciphertext, secret_nonce, secret_key_id)
            VALUES ($1,$2,$3,$4,$5,$6)
            ON CONFLICT (workspace_id) WHERE method <> 'pending' DO NOTHING",
        )
        .bind(id)
        .bind(self.workspace)
        .bind(token.method())
        .bind(secret.ciphertext)
        .bind(secret.nonce.as_slice())
        .bind(secret.key_id)
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;
        if saved.rows_affected() != 1 {
            return Err(stale());
        }
        self.clear_pending(&mut tx).await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    async fn read(&self, provider: &ViceVox) -> ApiResult<Option<Connection>> {
        let mut tx = self.begin().await?;
        // A refresh rotates the grant. The next caller must use the replacement.
        let row = sqlx::query_as::<_, Encrypted>(
            "SELECT * FROM vicevox_credential WHERE workspace_id = $1 AND method <> 'pending' FOR UPDATE")
            .bind(self.workspace).fetch_optional(&mut *tx).await.map_err(DbError::from)?;
        let Some(mut row) = row else {
            tx.commit().await.map_err(DbError::from)?;
            return Ok(None);
        };
        let id = row.id;
        let account_ids = std::mem::take(&mut row.account_ids);
        let remote_workspace = row.remote_workspace;
        let mut token = row.open(self.keyring()?, self.workspace)?;
        if let Some(renewed) = provider.renew(&token, self.ctx.now()).await? {
            let secret = seal(self.keyring()?, self.workspace, id, &renewed)?;
            sqlx::query("UPDATE vicevox_credential SET secret_ciphertext=$3, secret_nonce=$4, secret_key_id=$5
                WHERE workspace_id = $1 AND id = $2")
                .bind(self.workspace).bind(id).bind(secret.ciphertext)
                .bind(secret.nonce.as_slice()).bind(secret.key_id)
                .execute(&mut *tx).await.map_err(DbError::from)?;
            token = renewed;
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(Some(Connection {
            id,
            token,
            remote_workspace,
            account_ids,
        }))
    }

    pub(super) async fn connected(&self, provider: &ViceVox) -> ApiResult<Connection> {
        self.read(provider)
            .await?
            .ok_or_else(|| invalid("Connect ViceVox first."))
    }

    pub(super) async fn allow(
        &self,
        id: Uuid,
        group: Option<Uuid>,
        accounts: &[Uuid],
    ) -> ApiResult<()> {
        let mut tx = self.begin().await?;
        let result = sqlx::query(
            "UPDATE vicevox_credential SET remote_workspace = $3, account_ids = $4
            WHERE workspace_id = $1 AND id = $2 AND method <> 'pending'",
        )
        .bind(self.workspace)
        .bind(id)
        .bind(group)
        .bind(accounts)
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;
        if result.rows_affected() != 1 {
            return Err(stale());
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    pub(super) async fn current(&self) -> ApiResult<Option<(Uuid, String, Vec<Uuid>)>> {
        let mut tx = self.begin().await?;
        let summary = sqlx::query_as(
            "SELECT id, method, account_ids FROM vicevox_credential WHERE workspace_id = $1 AND method <> 'pending'")
            .bind(self.workspace).fetch_optional(&mut *tx).await.map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(summary)
    }

    pub(super) async fn remove(&self, id: Uuid) -> ApiResult<Credential> {
        let mut tx = self.begin().await?;
        let current = sqlx::query_as::<_, Encrypted>(
            "DELETE FROM vicevox_credential WHERE workspace_id = $1 AND id = $2 AND method <> 'pending' RETURNING *")
            .bind(self.workspace).bind(id).fetch_optional(&mut *tx).await.map_err(DbError::from)?
            .ok_or_else(stale)?;
        self.clear_pending(&mut tx).await?;
        tx.commit().await.map_err(DbError::from)?;
        current.open(self.keyring()?, self.workspace)
    }

    async fn clear_pending(&self, tx: &mut Transaction<'_, Postgres>) -> ApiResult<()> {
        sqlx::query(
            "DELETE FROM vicevox_credential WHERE workspace_id = $1 AND method = 'pending'",
        )
        .bind(self.workspace)
        .execute(&mut **tx)
        .await
        .map_err(DbError::from)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_is_bound_to_its_workspace_and_row() {
        let key = [7u8; 32];
        let keys = Keyring::from_versions([(1, key.as_slice())]).unwrap();
        let workspace = Uuid::now_v7();
        let id = Uuid::now_v7();
        let envelope = seal(&keys, workspace, id, &Credential::Key("example".to_owned())).unwrap();
        let row = |id| Encrypted {
            id,
            secret_ciphertext: envelope.ciphertext.clone(),
            secret_nonce: envelope.nonce.to_vec(),
            secret_key_id: envelope.key_id.clone(),
            remote_workspace: None,
            account_ids: Vec::new(),
        };
        assert_eq!(
            row(id)
                .open::<Credential>(&keys, workspace)
                .unwrap()
                .access(),
            "example"
        );
        assert!(row(id).open::<Credential>(&keys, Uuid::now_v7()).is_err());
        assert!(
            row(Uuid::now_v7())
                .open::<Credential>(&keys, workspace)
                .is_err()
        );
    }
}
