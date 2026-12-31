//! Manual CRM links are scoped to a workspace and an exact provider origin.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;
use tp_domain::ids::WorkspaceId;
use uuid::Uuid;

use crate::DbError;

/// A selected provider and its active organization.
#[derive(Debug, Clone, Copy)]
pub struct Account<'a> {
    pub workspace: WorkspaceId,
    pub provider: Uuid,
    pub instance: &'a str,
    pub kind: &'a str,
}

#[derive(Debug, sqlx::FromRow)]
pub struct Candidate {
    pub id: Uuid,
    pub label: String,
    pub external_id: Option<String>,
    pub synced_at: Option<DateTime<Utc>>,
}

impl Account<'_> {
    /// Keep the authenticated destination fixed until the transfer is complete.
    pub async fn current(&self, conn: &mut PgConnection, version: i32) -> Result<bool, DbError> {
        let id:Option<Uuid>=sqlx::query_scalar("select id from provider where workspace_id=$1 and id=$2 and base_url=$3 and config_version=$4 and deleted_at is null and enabled for share")
            .bind(self.workspace.as_uuid()).bind(self.provider).bind(self.instance).bind(version)
            .fetch_optional(conn).await?;
        Ok(id.is_some())
    }

    /// Exclude suppressed contacts and their deals from searches and writes.
    pub async fn candidates(
        &self,
        conn: &mut PgConnection,
        query: &str,
    ) -> Result<Vec<Candidate>, DbError> {
        sqlx::query_as(
            "with choices as (
              select id, email as label from lead where workspace_id=$1 and $4='contact'
                and email is not null and deleted_at is null and suppressed_at is null
              union all
              select d.id,d.title from deal d left join lead l on l.id=d.lead_id and l.workspace_id=d.workspace_id
                where d.workspace_id=$1 and $4='deal'
                and (d.lead_id is null or (l.id is not null and l.deleted_at is null and l.suppressed_at is null))
            )
            select c.id,c.label,m.external_id,m.synced_at from choices c left join crm_record_link m
              on m.workspace_id=$1 and m.provider_id=$2 and m.instance=$3 and m.kind=$4 and m.local_id=c.id
            where strpos(lower(c.label),lower($5))>0 or c.id::text=$5 or m.external_id=$5
            order by c.label,c.id limit 50",
        ).bind(self.workspace.as_uuid()).bind(self.provider).bind(self.instance).bind(self.kind)
        .bind(query).fetch_all(conn).await.map_err(DbError::from)
    }

    pub async fn record(&self, conn: &mut PgConnection, id: Uuid) -> Result<Value, DbError> {
        let sql = if self.kind == "contact" {
            "select jsonb_strip_nulls(jsonb_build_object(
                'email',email_normalized,'first_name',first_name,'last_name',last_name,'full_name',full_name,'title',title,'phone',phone))
             from lead where workspace_id=$1 and id=$2 and email_normalized is not null and deleted_at is null and suppressed_at is null
             for update"
        } else {
            "select jsonb_strip_nulls(jsonb_build_object(
                'title',d.title,'amount',d.value_amount,'currency',d.value_currency,'close_date',d.expected_close_on))
             from deal d where d.workspace_id=$1 and d.id=$2 and (d.lead_id is null or exists (
                select 1 from lead l where l.workspace_id=d.workspace_id and l.id=d.lead_id and l.deleted_at is null and l.suppressed_at is null))
             for update"
        };
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(self.workspace.as_uuid())
            .bind(id)
            .fetch_optional(conn)
            .await?
            .ok_or(DbError::NotFound { entity: "record" })
    }

    /// Reserve both IDs before an external write. Conflicting pairs never overwrite a link.
    pub async fn link(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        external: &str,
        direction: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbError> {
        let saved=sqlx::query(
            "insert into crm_record_link (workspace_id,provider_id,instance,kind,lead_id,deal_id,external_id,direction,synced_at)
             values ($1,$2,$3,$4,case when $4='contact' then $5::uuid end,case when $4='deal' then $5::uuid end,$6,$7,$8)
             on conflict (workspace_id,provider_id,instance,kind,local_id) do update set direction=excluded.direction,synced_at=excluded.synced_at
             where crm_record_link.external_id=excluded.external_id",
        ).bind(self.workspace.as_uuid()).bind(self.provider).bind(self.instance).bind(self.kind)
        .bind(id).bind(external).bind(direction).bind(now).execute(conn).await?;
        Ok(saved.rows_affected() == 1)
    }

    /// Removing a link never deletes either record.
    pub async fn unlink(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        external: &str,
    ) -> Result<(), DbError> {
        sqlx::query(
            "delete from crm_record_link where workspace_id=$1 and provider_id=$2 and instance=$3
          and kind=$4 and local_id=$5 and external_id=$6",
        )
        .bind(self.workspace.as_uuid())
        .bind(self.provider)
        .bind(self.instance)
        .bind(self.kind)
        .bind(id)
        .bind(external)
        .execute(conn)
        .await?;
        Ok(())
    }

    pub async fn pull(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        patch: &Value,
        now: DateTime<Utc>,
    ) -> Result<(), DbError> {
        let sql = if self.kind == "contact" {
            "update lead set first_name=coalesce($3::jsonb->>'first_name',first_name), last_name=coalesce($3->>'last_name',last_name),
             full_name=coalesce($3->>'full_name',full_name),title=coalesce($3->>'title',title),phone=coalesce($3->>'phone',phone),
             updated_at=$4 where id=$2 and workspace_id=$1 and deleted_at is null and suppressed_at is null"
        } else {
            "update deal set title=coalesce($3::jsonb->>'title',title),expected_close_on=coalesce(($3->>'close_date')::date,expected_close_on),
             value_amount=coalesce(($3->>'amount')::bigint,value_amount),updated_at=$4 where id=$2 and workspace_id=$1"
        };
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(self.workspace.as_uuid())
            .bind(id)
            .bind(patch)
            .bind(now)
            .execute(conn)
            .await?;
        Ok(())
    }
}
