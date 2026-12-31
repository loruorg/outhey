//! Short-lived activity in one workspace. Never store a route, title or search term.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{SessionId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::DbError;

/// A colleague's most recent active window.
#[derive(Debug, sqlx::FromRow)]
pub struct Colleague {
    /// Stable account ID, independent of sessions or devices.
    pub id: UserId,
    /// Display name only.
    pub name: String,
    /// A workspace section from the fixed list.
    pub page: String,
}

/// A release from an old tab must not remove a newer tab in the same session.
pub async fn refresh(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: UserId,
    session: SessionId,
    tab: Uuid,
    page: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Vec<Colleague>, DbError> {
    sqlx::query(
        "delete from workspace_presence where workspace_id = $1
         and (expires_at <= $2 or ($3 and session_id = $4 and tab_id = $5 and user_id = $6))",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(page.is_none())
    .bind(session.as_uuid())
    .bind(tab)
    .bind(user.as_uuid())
    .execute(&mut *conn)
    .await?;
    let Some(page) = page else {
        return Ok(Vec::new());
    };
    sqlx::query(
        "insert into workspace_presence (workspace_id, session_id, user_id, tab_id, page, seen_at, expires_at)
         select m.workspace_id, s.id, m.user_id, $4, $5, $6, least($7, s.idle_expires_at, s.absolute_expires_at)
           from member m join session s on s.user_id = m.user_id
          where m.workspace_id = $1 and m.user_id = $2 and s.id = $3
            and m.removed_at is null and m.status = 'active' and s.revoked_at is null
         on conflict (workspace_id, session_id) do update
            set tab_id = excluded.tab_id, page = excluded.page,
                seen_at = excluded.seen_at, expires_at = excluded.expires_at
          where workspace_presence.user_id = excluded.user_id
            and workspace_presence.seen_at <= excluded.seen_at",
    )
    .bind(workspace.as_uuid())
    .bind(user.as_uuid())
    .bind(session.as_uuid())
    .bind(tab)
    .bind(page)
    .bind(now)
    .bind(now + Duration::seconds(55))
    .execute(&mut *conn)
    .await?;
    // Check current membership on every read so a removal takes effect before expiry.
    sqlx::query_as(
        "select distinct on (p.user_id) p.user_id as id, u.name, p.page
           from workspace_presence p
           join member m on m.workspace_id = p.workspace_id and m.user_id = p.user_id
           join app_user u on u.id = p.user_id
          where p.workspace_id = $1 and p.user_id <> $2 and p.expires_at > $3
            and m.status = 'active' and m.removed_at is null
            and u.status = 'active' and u.deleted_at is null
          order by p.user_id, p.seen_at desc, p.session_id",
    )
    .bind(workspace.as_uuid())
    .bind(user.as_uuid())
    .bind(now)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}
