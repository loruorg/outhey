-- A sent event means a transmission reached the wire. Later delivery notices,
-- bounces and deferrals cannot prove that the receiver accepted that attempt.
create function tp_analytics_transmission(
    ws uuid, attempt uuid, planned uuid, event_at timestamptz, event_id uuid
) returns text language sql stable security invoker as $$
    select case
        when attempt is not null and exists (
            select 1 from message_event prior
             where prior.workspace_id = ws and prior.kind = 'sent'
               and prior.scheduled_send_id = planned and prior.send_attempt_id = attempt
               and (prior.occurred_at, prior.id) < (event_at, event_id)
        ) then 'duplicate'
        when exists (
            select 1 from send_attempt a
             where a.workspace_id = ws and a.id = attempt
               and (a.scheduled_send_id is null or a.scheduled_send_id = planned)
               and not a.definitely_not_delivered
               and (
                   (a.outcome = 'accepted' and (a.smtp_code is null or a.smtp_code between 200 and 299))
                   -- The send and event commit together. Attempt diagnostics close later.
                   or (a.outcome is null and exists (
                       select 1 from scheduled_send s
                        where s.workspace_id = ws and s.id = planned
                          and s.claim_token = a.claim_token and s.status = 'sent'
                          and s.sent_at = event_at and s.last_smtp_code between 200 and 299
                   ))
               )
        ) then 'accepted'
        else 'attempted'
    end
$$;

revoke execute on function tp_analytics_transmission(uuid,uuid,uuid,timestamptz,uuid) from public;
grant execute on function tp_analytics_transmission(uuid,uuid,uuid,timestamptz,uuid) to outhey_app;

-- Repair only events the UTC scheduler has already consumed. A retained
-- portion of a day cannot replace totals for a day whose evidence aged out.
do $$
declare
    tenant uuid;
    previous_actor text := current_setting('app.actor_kind', true);
    previous_workspace text := current_setting('app.workspace_id', true);
begin
    perform set_config('app.actor_kind', 'system', true);
    for tenant in select id from workspace loop
        perform set_config('app.workspace_id', tenant::text, true);
        if not exists (select 1 from fact_daily_workspace where workspace_id = tenant and attempted > 0) then
            continue;
        end if;
        perform pg_advisory_xact_lock(hashtext('tp_analytics_rollup'), hashtext(tenant::text));
        with evidence as materialized (
            select (e.occurred_at at time zone 'UTC')::date as day, e.occurred_at, e.lead_id,
                   coalesce(e.campaign_id, '00000000-0000-0000-0000-000000000000'::uuid) as campaign_id,
                   coalesce(e.step_index, -1) as step_index,
                   coalesce(e.variant_id, '00000000-0000-0000-0000-000000000000'::uuid) as variant_id,
                   coalesce(e.mailbox_id, '00000000-0000-0000-0000-000000000000'::uuid) as mailbox_id,
                   e.provider_bucket,
                   tp_analytics_transmission(tenant, e.send_attempt_id, e.scheduled_send_id,
                                             e.occurred_at, e.id) as outcome
              from message_event e
              join analytics_watermark w on w.workspace_id = e.workspace_id and w.source = 'message_event'
             where e.workspace_id = tenant and e.kind = 'sent'
               and (e.occurred_at,e.id) <= (w.last_source_occurred_at,w.last_source_id)
        ),
        totals as (
            select day, campaign_id, step_index, variant_id, mailbox_id, provider_bucket,
                   count(*) as prior, count(*) filter (where outcome <> 'duplicate') as attempted,
                   count(*) filter (where outcome = 'accepted') as accepted
              from evidence
             group by day, grouping sets (
                 (campaign_id,step_index,variant_id,provider_bucket),
                 (campaign_id), (mailbox_id), (mailbox_id,campaign_id,provider_bucket), ()
             )
        ),
        fine as (
            update fact_daily f set attempted = t.attempted, accepted = t.accepted, updated_at = now()
              from totals t
             where f.workspace_id = tenant and f.day = t.day and f.campaign_id = t.campaign_id
               and f.step_index = t.step_index and f.variant_id = t.variant_id
               and f.provider_bucket = t.provider_bucket
               and f.attempted = t.prior and (f.accepted,f.attempted) <> (t.accepted,t.attempted)
        ),
        campaigns as (
            update fact_daily_campaign f set attempted = t.attempted, accepted = t.accepted, updated_at = now()
              from totals t
             where f.workspace_id = tenant and f.day = t.day and f.campaign_id = t.campaign_id
               and t.mailbox_id is null and t.step_index is null
               and f.attempted = t.prior and (f.accepted,f.attempted) <> (t.accepted,t.attempted)
        ),
        mailboxes as (
            update fact_daily_mailbox f set attempted = t.attempted, accepted = t.accepted, updated_at = now()
              from totals t
             where f.workspace_id = tenant and f.day = t.day and f.mailbox_id = t.mailbox_id
               and t.campaign_id is null
               and f.attempted = t.prior and (f.accepted,f.attempted) <> (t.accepted,t.attempted)
        ),
        mailbox_campaigns as (
            update fact_daily_mailbox_campaign f set attempted = t.attempted, accepted = t.accepted, updated_at = now()
              from totals t
             where f.workspace_id = tenant and f.day = t.day and f.mailbox_id = t.mailbox_id
               and f.campaign_id = t.campaign_id and f.provider_bucket = t.provider_bucket
               and f.attempted = t.prior and (f.accepted,f.attempted) <> (t.accepted,t.attempted)
        ),
        workspaces as (
            update fact_daily_workspace f set attempted = t.attempted, accepted = t.accepted, updated_at = now()
              from totals t
             where f.workspace_id = tenant and f.day = t.day
               and t.campaign_id is null and t.mailbox_id is null
               and f.attempted = t.prior and (f.accepted,f.attempted) <> (t.accepted,t.attempted)
        ),
        contacts as (
            update campaign_lead cl set first_contacted_at = sent.first_at
              from (select campaign_id, lead_id, min(occurred_at) as first_at
                      from evidence where outcome = 'accepted' and lead_id is not null
                     group by campaign_id,lead_id) sent
             where cl.workspace_id = tenant and cl.campaign_id = sent.campaign_id
               and cl.lead_id = sent.lead_id and cl.first_contacted_at is null
            returning cl.first_contacted_at
        )
        insert into rollup_dirty_day (workspace_id,day,marked_at,reason)
        select distinct tenant, (first_contacted_at at time zone 'UTC')::date, now(), 'repair'
          from contacts
        on conflict (workspace_id,day) do update set processed_at = null, marked_at = now();
    end loop;
    perform set_config('app.workspace_id', coalesce(previous_workspace, ''), true);
    perform set_config('app.actor_kind', coalesce(previous_actor, ''), true);
end
$$;
