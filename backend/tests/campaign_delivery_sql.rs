//! A migrated database enforces both the partial unique index and the immediate
//! foreign key on a variant assignment. No worker or SMTP connection runs here.

mod common;

use chrono::Utc;
use sqlx::{PgConnection, Postgres, Transaction};
use tp_db::repo::{campaign, scheduled_send, sequence};
use tp_domain::ids::{
    CampaignId, LeadId, SequenceStepId, SequenceVariantId, SequenceVersionId, TrackId, UserId,
    VariantAssignmentId, WorkspaceId,
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    tx: Transaction<'static, Postgres>,
    workspace: WorkspaceId,
    campaign: CampaignId,
    owner: UserId,
}

async fn fixture() -> Result<Fixture> {
    let ctx = common::ctx_with_database(common::require_database_url());
    let mut tx = ctx.pool().begin().await?;
    let owner = UserId::new();
    let workspace = WorkspaceId::new();
    let campaign = CampaignId::new();
    sqlx::query("insert into app_user (id, email, name) values ($1,$2,'Campaign test')")
        .bind(owner.as_uuid())
        .bind(format!("campaign-{}@example.test", owner.as_uuid()))
        .execute(&mut *tx)
        .await?;
    sqlx::query("insert into workspace (id, name, slug, owner_user_id) values ($1,$2,$2,$3)")
        .bind(workspace.as_uuid())
        .bind(format!("campaign-{}", workspace.as_uuid()))
        .bind(owner.as_uuid())
        .execute(&mut *tx)
        .await?;
    sqlx::query("select set_config('app.workspace_id',$1,true)")
        .bind(workspace.as_uuid().to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "insert into campaign (id, workspace_id, name, status, pause_mode)
                 values ($1,$2,'Pause test','paused','new_leads_only')",
    )
    .bind(campaign.as_uuid())
    .bind(workspace.as_uuid())
    .execute(&mut *tx)
    .await?;
    Ok(Fixture {
        tx,
        workspace,
        campaign,
        owner,
    })
}

async fn lead(conn: &mut PgConnection, workspace: WorkspaceId) -> Result<LeadId> {
    let id = LeadId::new();
    sqlx::query(
        "insert into lead (id,workspace_id,email,email_normalized,email_sha256)
                 values ($1,$2,$3,$3,digest($3::text,'sha256'))",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(format!("{}@example.test", id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(id)
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn partial_pause_plans_only_ready_followups_before_applying_the_page_limit() -> Result<()> {
    let Fixture {
        mut tx,
        workspace,
        campaign,
        ..
    } = fixture().await?;
    let pending = lead(&mut tx, workspace).await?;
    let waiting = lead(&mut tx, workspace).await?;
    let ready = lead(&mut tx, workspace).await?;
    sqlx::query(
        "insert into campaign_lead (id,workspace_id,campaign_id,lead_id,state,entered_at)
          values ($1,$2,$3,$4,'pending',now()-interval '3 min'),
                 ($5,$2,$3,$6,'in_sequence',now()-interval '2 min'),
                 ($7,$2,$3,$8,'in_sequence',now()-interval '1 min')",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(pending.as_uuid())
    .bind(Uuid::now_v7())
    .bind(waiting.as_uuid())
    .bind(Uuid::now_v7())
    .bind(ready.as_uuid())
    .execute(&mut *tx)
    .await?;
    let mailbox = Uuid::now_v7();
    sqlx::query(
        "insert into mailbox (id,workspace_id,email,provider)
                 values ($1,$2,$3,'imap_smtp')",
    )
    .bind(mailbox)
    .bind(workspace.as_uuid())
    .bind(format!("{mailbox}@example.test"))
    .execute(&mut *tx)
    .await?;
    sqlx::query("insert into scheduled_send
          (id,workspace_id,kind,mailbox_id,scheduled_for,campaign_id,lead_id,step_index,status,deferred_until)
          values ($1,$2,'campaign_step',$3,now(),$4,$5,1,'deferred',now()+interval '20 min')")
        .bind(Uuid::now_v7()).bind(workspace.as_uuid()).bind(mailbox)
        .bind(campaign.as_uuid()).bind(waiting.as_uuid()).execute(&mut *tx).await?;
    let now = Utc::now();
    for (status, mode, expected) in [
        ("paused", Some("new_leads_only"), Some(ready)),
        ("paused", Some("all"), None),
        ("active", None, Some(pending)),
    ] {
        sqlx::query(
            "update campaign set status=$3::campaign_status,pause_mode=$4
                     where workspace_id=$1 and id=$2",
        )
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .bind(status)
        .bind(mode)
        .execute(&mut *tx)
        .await?;
        let found = campaign::active_ids(&mut tx, workspace, 1).await?;
        assert_eq!(found.contains(&(workspace, campaign)), expected.is_some());
        let row = campaign::require(&mut tx, workspace, campaign).await?;
        assert_eq!(row.continues_sequences(), expected.is_some());
        let page = scheduled_send::due_leads(&mut tx, workspace, campaign, now, 1).await?;
        assert_eq!(page.first().map(|row| row.lead_id), expected);
    }
    tx.rollback().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn replacing_a_draw_keeps_the_previous_assignment_linked() -> Result<()> {
    let Fixture {
        mut tx,
        workspace,
        campaign,
        owner,
    } = fixture().await?;
    let lead_id = lead(&mut tx, workspace).await?;
    let version = SequenceVersionId::new();
    let track = TrackId::new();
    let step = SequenceStepId::new();
    sqlx::query(
        "insert into sequence_version (id,workspace_id,campaign_id,version_no)
                 values ($1,$2,$3,1)",
    )
    .bind(version.as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "insert into sequence_track (id,workspace_id,sequence_version_id,kind,name,on_complete)
                 values ($1,$2,$3,'main','Main','terminate')",
    )
    .bind(track.as_uuid())
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "insert into sequence_step (id,workspace_id,sequence_version_id,track_id,position)
                 values ($1,$2,$3,$4,1)",
    )
    .bind(step.as_uuid())
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .bind(track.as_uuid())
    .execute(&mut *tx)
    .await?;
    let now = Utc::now();
    let first = VariantAssignmentId::new();
    let second = VariantAssignmentId::new();
    for (label, id) in [("A", first), ("B", second)] {
        let variant = SequenceVariantId::new();
        sqlx::query(
            "insert into sequence_variant (id,workspace_id,sequence_step_id,label,body_text)
                     values ($1,$2,$3,$4,'Body')",
        )
        .bind(variant.as_uuid())
        .bind(workspace.as_uuid())
        .bind(step.as_uuid())
        .bind(label)
        .execute(&mut *tx)
        .await?;
        let draw = sequence::VariantAssignmentRow {
            id,
            sequence_step_id: step,
            sequence_variant_id: variant,
            lead_id,
            variant_label: label.to_owned(),
            method: "manual_override".to_owned(),
            assignment_salt: "test".to_owned(),
            assignment_hash: vec![1; 32],
            bucket: 1,
            assigned_at: now,
        };
        sequence::record_variant_assignment(
            &mut tx,
            workspace,
            campaign,
            version,
            &draw,
            Some(owner),
            now,
        )
        .await?;
    }
    let previous = sqlx::query_scalar::<_, Uuid>(
        "select superseded_by_id from variant_assignment where workspace_id=$1 and id=$2
          and superseded_at is not null",
    )
    .bind(workspace.as_uuid())
    .bind(first.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(previous, second.as_uuid());
    let current =
        sequence::find_variant_assignment(&mut tx, workspace, campaign, step, lead_id).await?;
    assert_eq!(current.map(|row| row.id), Some(second));
    tx.rollback().await?;
    Ok(())
}
