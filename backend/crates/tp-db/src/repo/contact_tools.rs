//! Recheck the workspace, connection and contact before each transfer.
use super::{
    lead::{self, LeadRow},
    suppression,
};
use crate::DbError;
use sqlx::PgConnection;
use tp_domain::ids::{LeadId, WorkspaceId};

pub async fn eligible(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadId,
) -> Result<Option<LeadRow>, DbError> {
    let active: Option<uuid::Uuid> = sqlx::query_scalar(
        "select id from lead where workspace_id=$1 and id=$2
         and deleted_at is null and suppressed_at is null for update",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    if active.is_none() {
        return Ok(None);
    }
    let Some(row) = lead::find(conn, workspace, id).await? else {
        return Ok(None);
    };
    let candidate = suppression::Candidate {
        key: id.to_string(),
        email_sha256: row.email_sha256.clone(),
        email_domain: row
            .email_normalized
            .as_deref()
            .and_then(|address| address.rsplit_once('@'))
            .map(|(_, host)| host.to_owned()),
        company_domain: row.company_domain.clone(),
    };
    Ok(suppression::check(conn, workspace, &[candidate], None)
        .await?
        .is_empty()
        .then_some(row))
}
