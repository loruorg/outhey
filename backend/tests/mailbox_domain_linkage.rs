//! The mailbox address determines which sending domain can supply DNS evidence.

mod common;

use tp_app::services::mailbox::{ConnectRequest, MailboxService};
use tp_db::WorkspaceScope;
use tp_domain::ids::{DomainId, MailboxId, WorkspaceId};

async fn add_domain(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    host: &str,
    purpose: &str,
) -> Result<DomainId, sqlx::Error> {
    sqlx::query_scalar(
        "insert into domain (workspace_id, id, domain, registrable_domain, purpose)
         values ($1, $2, $3, $3, $4) returning id",
    )
    .bind(workspace)
    .bind(DomainId::new())
    .bind(host)
    .bind(purpose)
    .fetch_one(conn)
    .await
}

async fn add_mailbox(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    email: &str,
    provider: &str,
) -> Result<(MailboxId, Option<DomainId>), sqlx::Error> {
    sqlx::query_as(
        "insert into mailbox (workspace_id, id, email, provider)
         values ($1, $2, $3, $4) returning id, domain_id",
    )
    .bind(workspace)
    .bind(MailboxId::new())
    .bind(email)
    .bind(provider)
    .fetch_one(conn)
    .await
}

async fn linked(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Option<DomainId>, sqlx::Error> {
    sqlx::query_scalar("select domain_id from mailbox where workspace_id = $1 and id = $2")
        .bind(workspace)
        .bind(mailbox)
        .fetch_one(conn)
        .await
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn both_creation_orders_respect_the_exact_host_and_workspace()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let workspace = common::register_owner(&ctx, "domain-link")
        .await
        .workspace_id;
    let other = common::register_owner(&ctx, "domain-second")
        .await
        .workspace_id;
    let scope = WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(ctx.pool()).await?;
    let (mailbox, before) =
        add_mailbox(&mut tx, workspace, "first@MAIL.Example.Org.", "imap_smtp").await?;
    assert_eq!(before, None);
    add_domain(&mut tx, workspace, "example.org", "sending").await?;
    add_domain(&mut tx, workspace, "mail.example.org", "tracking").await?;
    assert_eq!(linked(&mut tx, workspace, mailbox).await?, None);
    WorkspaceScope::system_for(other)
        .apply(&mut tx, true)
        .await?;
    let foreign = add_domain(&mut tx, other, "mail.example.org", "sending").await?;
    let (_, selected) =
        add_mailbox(&mut tx, other, "test@mail.example.org", "google_oauth").await?;
    assert_eq!(selected, Some(foreign));
    scope.apply(&mut tx, true).await?;
    assert_eq!(linked(&mut tx, workspace, mailbox).await?, None);
    sqlx::query(
        "update domain set deleted_at = now() where workspace_id = $1 and purpose = 'tracking'",
    )
    .bind(workspace)
    .execute(&mut *tx)
    .await?;
    let domain = add_domain(&mut tx, workspace, "mail.example.org", "sending").await?;
    assert_eq!(linked(&mut tx, workspace, mailbox).await?, Some(domain));
    let (_, microsoft) = add_mailbox(
        &mut tx,
        workspace,
        "second@mail.example.org",
        "microsoft_oauth",
    )
    .await?;
    assert_eq!(microsoft, Some(domain));
    let (_, subdomain) =
        add_mailbox(&mut tx, workspace, "third@x.mail.example.org", "imap_smtp").await?;
    assert_eq!(subdomain, None);
    let bulk = sqlx::query_scalar::<_, Option<DomainId>>(
        "insert into mailbox (workspace_id, id, email, provider)
         values ($1, $2, 'fourth@mail.example.org', 'imap_smtp'),
                ($1, $3, 'fifth@MAIL.EXAMPLE.ORG', 'imap_smtp') returning domain_id",
    )
    .bind(workspace)
    .bind(MailboxId::new())
    .bind(MailboxId::new())
    .fetch_all(&mut *tx)
    .await?;
    assert_eq!(bulk, [Some(domain), Some(domain)]);
    sqlx::query("update domain set deleted_at = now() where workspace_id = $1 and id = $2")
        .bind(workspace)
        .bind(domain)
        .execute(&mut *tx)
        .await?;
    assert_eq!(linked(&mut tx, workspace, mailbox).await?, None);
    let replacement = add_domain(&mut tx, workspace, "mail.example.org", "sending").await?;
    assert_eq!(
        linked(&mut tx, workspace, mailbox).await?,
        Some(replacement)
    );
    tx.rollback().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn imap_rejects_an_explicit_domain_from_another_workspace()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let workspace = common::register_owner(&ctx, "imap-domain")
        .await
        .workspace_id;
    let other = common::register_owner(&ctx, "imap-second")
        .await
        .workspace_id;
    let mut foreign = WorkspaceScope::system_for(other)
        .acquire(ctx.pool())
        .await?;
    let wrong = add_domain(&mut foreign, other, "example.org", "sending").await?;
    drop(foreign);
    let scope = WorkspaceScope::system_for(workspace);
    let mut conn = scope.acquire(ctx.pool()).await?;
    let expected = add_domain(&mut conn, workspace, "example.org", "sending").await?;
    drop(conn);
    let mut input = ConnectRequest {
        email: "example@example.org".to_owned(),
        domain_id: Some(wrong),
        sender_first_name: None,
        sender_last_name: None,
        imap_host: "imap.example.org".to_owned(),
        imap_port: 993,
        imap_security: "tls".to_owned(),
        imap_username: None,
        imap_password: "fixture-only".to_owned(),
        smtp_host: "smtp.example.org".to_owned(),
        smtp_port: 587,
        smtp_security: "starttls".to_owned(),
        smtp_username: None,
        smtp_password: "fixture-only".to_owned(),
        allow_insecure: false,
        daily_campaign_limit: None,
        tags: vec![],
        discovery_method: None,
    };
    let service = MailboxService::new(ctx);
    let Err(error) = service.connect_imap(&scope, workspace, &input, None).await else {
        return Err("mismatched domain was accepted".into());
    };
    assert!(
        error
            .field_errors()
            .iter()
            .any(|item| item.code == "domain_mismatch")
    );
    input.domain_id = None;
    let row = service
        .connect_imap(&scope, workspace, &input, None)
        .await?;
    assert_eq!(row.domain_id, Some(expected));
    Ok(())
}
