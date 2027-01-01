-- The rollup reads this queue. A position in (occurred_at, id) loses each event whose
-- transaction commits after the position has passed it. A queued row appears with its event.
create table rollup_pending_event (
    workspace_id uuid        not null references workspace (id) on delete cascade,
    occurred_at  timestamptz not null,
    event_id     uuid        not null,
    queued_at    timestamptz not null default now(),
    -- The lead already counts this event. Only the daily numbers need it again.
    days_only    boolean     not null default false,
    primary key (workspace_id, occurred_at, event_id)
);

alter table rollup_pending_event
    set (fillfactor = 90, autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 2000);

alter table rollup_pending_event enable row level security;
alter table rollup_pending_event force  row level security;
create policy rollup_pending_event_tenant on rollup_pending_event
    using      (workspace_id = tp_current_workspace())
    with check (workspace_id = tp_current_workspace());
grant select, insert, update, delete on rollup_pending_event to outhey_app;

create function tp_queue_rollup_event() returns trigger language plpgsql as $$
begin
    insert into rollup_pending_event (workspace_id, occurred_at, event_id)
    select workspace_id, occurred_at, id from added;
    return null;
end
$$;

create trigger message_event_rollup
    after insert on message_event
    referencing new table as added
    for each statement execute function tp_queue_rollup_event();

-- Queue what the rollup has not read, and give each lead the events that the old position
-- lost. Those counts can only be too low, so the larger value is the correct one.
do $$
declare
    tenant uuid;
    zones text[] := array(
        select name from pg_timezone_names
         where name !~ '^(posix|right)/' and name not in ('Factory', 'localtime', 'posixrules')
    );
    previous_actor text := current_setting('app.actor_kind', true);
    previous_workspace text := current_setting('app.workspace_id', true);
begin
    perform set_config('app.actor_kind', 'system', true);
    for tenant in select id from workspace loop
        perform set_config('app.workspace_id', tenant::text, true);
        perform pg_advisory_xact_lock(hashtext('tp_analytics_rollup'), hashtext(tenant::text));

        insert into rollup_pending_event (workspace_id, occurred_at, event_id)
        select tenant, e.occurred_at, e.id
          from message_event e
          left join analytics_watermark w on w.workspace_id = tenant and w.source = 'message_event'
         where e.workspace_id = tenant
           and (w.last_source_id is null
                or (e.occurred_at, e.id) > (w.last_source_occurred_at, w.last_source_id));

        with seen as (
            select e.lead_id, e.kind, e.occurred_at,
                   e.classified_as is null or e.classified_as in ('human','unknown') as person,
                   case when e.kind = 'sent' then tp_analytics_transmission(
                       tenant, e.send_attempt_id, e.scheduled_send_id, e.occurred_at, e.id
                   ) end as transmission
              from message_event e
             where e.workspace_id = tenant and e.lead_id is not null
               and not exists (select 1 from rollup_pending_event p
                                where p.workspace_id = tenant
                                  and p.occurred_at = e.occurred_at and p.event_id = e.id)
        ),
        activity as (
            select lead_id,
                   count(*) filter (where transmission = 'accepted')::int   as sent,
                   count(*) filter (where kind = 'bounced')::int            as bounced,
                   count(*) filter (where kind = 'opened' and person)::int  as opened,
                   count(*) filter (where kind = 'clicked' and person)::int as clicked,
                   min(occurred_at) filter (where transmission = 'accepted') as first_sent,
                   max(occurred_at) filter (where transmission = 'accepted') as last_sent,
                   max(occurred_at) filter (where kind in ('opened','clicked') and person) as last_seen
              from seen group by lead_id
        )
        update lead l
           set sent_count         = greatest(l.sent_count, a.sent),
               bounce_count       = greatest(l.bounce_count, a.bounced),
               open_count         = greatest(l.open_count, a.opened),
               click_count        = greatest(l.click_count, a.clicked),
               first_contacted_at = least(l.first_contacted_at, a.first_sent),
               last_contacted_at  = greatest(l.last_contacted_at, a.last_sent),
               last_engaged_at    = greatest(l.last_engaged_at, a.last_seen)
          from activity a
         where l.workspace_id = tenant and l.id = a.lead_id
           and (a.sent > l.sent_count or a.bounced > l.bounce_count
                or a.opened > l.open_count or a.clicked > l.click_count);

        update workspace set timezone = 'UTC'
         where id = tenant and not (timezone = any (zones));
    end loop;
    perform set_config('app.workspace_id', coalesce(previous_workspace, ''), true);
    perform set_config('app.actor_kind', coalesce(previous_actor, ''), true);
end
$$;

-- The state row keeps the health of the rollup and the time zone of its days. The rollup
-- builds the days again when the zone here is not the zone of the workspace, which is so for
-- every workspace at first.
alter table analytics_watermark rename to analytics_rollup_state;
alter table analytics_rollup_state
    drop column last_source_occurred_at,
    drop column last_source_id,
    add column timezone text check (length(timezone) between 1 and 64);
