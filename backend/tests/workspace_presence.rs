//! Visibility, stale tab cleanup and expiry use the application role.

mod common;

use chrono::Duration;
use tp_db::repo::presence::refresh;
use tp_db::{Actor, WorkspaceScope};
use uuid::Uuid;

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn presence_is_per_workspace_and_old_tabs_cannot_clear_fresh_activity()
-> Result<(), tp_db::DbError> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let first = common::register_owner(&ctx, "presence").await;
    let second = common::register_owner(&ctx, "colleague").await;
    let workspace = first.workspace_id;
    let one = first.session.principal;
    let two = second.session.principal;
    let now = ctx.now();
    let old_tab = Uuid::now_v7();
    let new_tab = Uuid::now_v7();
    let observer_tab = Uuid::now_v7();
    let owner = WorkspaceScope::authorized(workspace, Actor::User(one.user_id));
    let mut conn = owner.acquire(ctx.pool()).await?;
    sqlx::query("insert into member(id, workspace_id, user_id, role) values ($1,$2,$3,'viewer')")
        .bind(Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(two.user_id.as_uuid())
        .execute(&mut *conn)
        .await?;
    let peer = WorkspaceScope::authorized(workspace, Actor::User(two.user_id));
    let other_workspace = WorkspaceScope::authorized(second.workspace_id, Actor::User(two.user_id));
    let entered = refresh(
        &mut conn,
        workspace,
        one.user_id,
        one.session_id,
        old_tab,
        Some("inbox"),
        now,
    )
    .await?;
    assert!(entered.is_empty());
    refresh(
        &mut conn,
        workspace,
        one.user_id,
        one.session_id,
        new_tab,
        Some("leads"),
        now,
    )
    .await?;
    refresh(
        &mut conn,
        workspace,
        one.user_id,
        one.session_id,
        old_tab,
        None,
        now,
    )
    .await?;
    drop(conn);
    let mut conn = other_workspace.acquire(ctx.pool()).await?;
    let outside = refresh(
        &mut conn,
        second.workspace_id,
        two.user_id,
        two.session_id,
        observer_tab,
        Some("team"),
        now,
    )
    .await?;
    assert!(outside.is_empty());
    drop(conn);
    let mut conn = peer.acquire(ctx.pool()).await?;
    let visible = refresh(
        &mut conn,
        workspace,
        two.user_id,
        two.session_id,
        observer_tab,
        Some("team"),
        now,
    )
    .await?;
    assert_eq!(visible.len(), 1);
    assert!(
        visible
            .first()
            .is_some_and(|row| row.id == one.user_id && row.page == "leads")
    );
    let expired = refresh(
        &mut conn,
        workspace,
        two.user_id,
        two.session_id,
        observer_tab,
        Some("team"),
        now + Duration::minutes(1),
    )
    .await?;
    assert!(expired.is_empty());
    Ok(())
}
