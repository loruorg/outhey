-- Give each lead its sends, bounces, opens, clicks and replies, and each campaign lead its
-- positive reply. Events after the watermark stay out: the rollup adds them itself.
do $$
declare
    tenant uuid;
    previous_actor text := current_setting('app.actor_kind', true);
    previous_workspace text := current_setting('app.workspace_id', true);
begin
    perform set_config('app.actor_kind', 'system', true);
    for tenant in select id from workspace loop
        perform set_config('app.workspace_id', tenant::text, true);
        perform pg_advisory_xact_lock(hashtext('tp_analytics_rollup'), hashtext(tenant::text));

        with seen as (
            select e.lead_id, e.kind, e.occurred_at,
                   e.classified_as is null or e.classified_as in ('human','unknown') as person,
                   case when e.kind = 'sent' then tp_analytics_transmission(
                       tenant, e.send_attempt_id, e.scheduled_send_id, e.occurred_at, e.id
                   ) end as transmission
              from message_event e
              join analytics_watermark w on w.workspace_id = e.workspace_id and w.source = 'message_event'
             where e.workspace_id = tenant and e.lead_id is not null
               and (e.occurred_at, e.id) <= (w.last_source_occurred_at, w.last_source_id)
        ),
        activity as (
            select lead_id,
                   count(*) filter (where transmission = 'accepted') as sent,
                   count(*) filter (where kind = 'bounced')          as bounced,
                   count(*) filter (where kind = 'opened' and person)  as opened,
                   count(*) filter (where kind = 'clicked' and person) as clicked,
                   min(occurred_at) filter (where transmission = 'accepted') as first_sent,
                   max(occurred_at) filter (where transmission = 'accepted') as last_sent,
                   max(occurred_at) filter (where kind in ('opened','clicked') and person) as last_seen
              from seen group by lead_id
        ),
        replies as (
            select t.lead_id, count(*) as replied, max(m.occurred_at) as last_reply
              from message m
              join thread t on t.workspace_id = m.workspace_id and t.id = m.thread_id
              join lead l on l.workspace_id = t.workspace_id and l.id = t.lead_id
             where m.workspace_id = tenant and m.direction = 'inbound'
               and not m.is_auto_reply and not m.is_dsn and not m.is_arf
               and lower(m.from_email) = l.email_normalized
             group by t.lead_id
        ),
        totals as (
            select coalesce(a.lead_id, r.lead_id) as lead_id,
                   coalesce(a.sent, 0) as sent, coalesce(a.bounced, 0) as bounced,
                   coalesce(a.opened, 0) as opened, coalesce(a.clicked, 0) as clicked,
                   coalesce(r.replied, 0) as replied, a.first_sent, a.last_sent,
                   greatest(a.last_seen, r.last_reply) as last_engaged
              from activity a full join replies r on r.lead_id = a.lead_id
        )
        update lead l
           set sent_count = t.sent, bounce_count = t.bounced, open_count = t.opened,
               click_count = t.clicked, reply_count = t.replied,
               first_contacted_at = t.first_sent, last_contacted_at = t.last_sent,
               last_engaged_at = t.last_engaged
          from totals t
         where l.workspace_id = tenant and l.id = t.lead_id;

        update campaign_lead cl
           set first_positive_at = coalesce(cl.first_replied_at, now())
          from thread t
          join lead_label l on l.workspace_id = t.workspace_id and l.id = t.label_id
         where cl.workspace_id = tenant and cl.first_positive_at is null
           and t.workspace_id = tenant and t.deleted_at is null and l.polarity = 'positive'
           and t.campaign_id = cl.campaign_id and t.lead_id = cl.lead_id;

        insert into rollup_dirty_day (workspace_id, day, marked_at, reason)
        select tenant, day, now(), 'repair'
          from (
              select (first_replied_at at time zone 'UTC')::date as day
                from campaign_lead where workspace_id = tenant and first_replied_at is not null
              union
              select (first_positive_at at time zone 'UTC')::date
                from campaign_lead where workspace_id = tenant and first_positive_at is not null
              union
              select (created_at at time zone 'UTC')::date from deal where workspace_id = tenant
          ) days
        on conflict (workspace_id, day) do update
           set processed_at = null, marked_at = excluded.marked_at;
    end loop;
    perform set_config('app.workspace_id', coalesce(previous_workspace, ''), true);
    perform set_config('app.actor_kind', coalesce(previous_actor, ''), true);
end
$$;
