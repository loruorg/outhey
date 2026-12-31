-- The application role: DML on everything in this slice, DDL on nothing.
grant select, insert, update, delete on
    job, job_artifact, job_archive, queue_lock, worker_instance, scheduler_tick,
    send_counter, mailbox_daily, rate_bucket, idempotency_key,
    event, fact_daily, fact_daily_campaign, fact_daily_mailbox,
    fact_daily_mailbox_campaign, fact_daily_workspace,
    analytics_watermark, rollup_dirty_day, analytics_view,
    usage_bucket, usage_period, usage_daily_level,
    credit_balance, credit_ledger, credit_reservation,
    workspace_subscription, entitlement, stripe_object_map, stripe_event,
    invoice_snapshot, stripe_meter_outbox, billing_reconciliation_run,
    webhook, webhook_subscription, webhook_secret, webhook_delivery, webhook_dead_letter,
    webhook_event_type, protection_rule, protection_rule_state, incident,
    notification_channel, notification_policy, notification_delivery,
    scheduled_report, scheduled_report_run, report_share_link, report_share_access,
    retention_policy, retention_run, partition_registry
to outhey_app;

-- Read-only on the catalogues the application must not rewrite at runtime.
grant select on plan, plan_price, usage_metric, retention_class, metric
to outhey_app;
-- …except the boot-time catalogue refresh, which runs as the migrator, not the app role.

grant execute on function tp_maintain_partitions(timestamptz) to outhey_app;

-- The read-only analytics role (research C3): an operator can point Metabase or
-- Grafana at their own data without going through the API.
grant select on
    fact_daily, fact_daily_campaign, fact_daily_mailbox,
    fact_daily_mailbox_campaign, fact_daily_workspace,
    metric, usage_period, usage_daily_level, usage_metric,
    mailbox_daily, incident, protection_rule
to outhey_analytics_ro;

-- RLS applies to this role too (it holds no BYPASSRLS), so a workspace context must
-- be established. For the common single-workspace self-host that is a role default:
--     ALTER ROLE outhey_analytics_ro SET app.workspace_id = '<workspace-uuid>';
-- and for an agency instance the operator sets it per session. With no context set
-- the role sees zero rows — which is the correct failure direction.

revoke all on schema public from public;
grant usage on schema public to outhey_app, outhey_analytics_ro;
