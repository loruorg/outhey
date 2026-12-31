-- The last two stages require an optional test message. A mailbox can
-- authenticate on both protocols without sending that message.
create function refresh_mailbox_auth_readiness(ws uuid, mb uuid) returns text
language sql as $$
    with latest as (
        select p.id, p.started_at, p.outcome
          from mailbox_probe p
         where p.workspace_id = ws and p.mailbox_id = mb
           and p.finished_at is not null and p.outcome <> 'running'
         order by p.started_at desc, p.id desc limit 1
    ), measured as (
        select p.id, p.started_at, count(s.id) as samples,
               case
                 when exists (
                     select 1 from mailbox_credential c
                      where c.workspace_id = ws and c.mailbox_id = mb
                        and c.status = 'active' and c.created_at > p.started_at
                 ) then 'unverified'
                 when bool_or(not s.ok and s.detail->'ran' = 'true'::jsonb) then 'fail'
                 when p.outcome in ('ok','partial') and count(s.id) = 6
                      and bool_and(s.ok and s.detail->'ran' is distinct from 'false'::jsonb)
                      and count(*) filter (where s.stage_no in (4,6)
                                           and s.detail->'ran' = 'true'::jsonb) = 2 then 'pass'
                 else 'unverified'
               end as verdict
          from latest p
          left join mailbox_probe_stage s on s.workspace_id = ws and s.probe_id = p.id
           and (s.stage_no, s.stage_key) in (
               (1,'dns_resolve'), (2,'tcp_connect'), (3,'tls_handshake'),
               (4,'imap_auth'), (5,'imap_capability'), (6,'smtp_auth'))
         group by p.id, p.started_at, p.outcome
    ), policy as (
        select g.key, coalesce(w.hardness_override,g.hardness) as hardness
          from readiness_gate g
          left join workspace_readiness_gate_policy w on w.workspace_id = ws and w.gate_key = g.key
         where g.key = 'imap_smtp_authenticate'
    )
    insert into mailbox_readiness_state as previous (
        id, workspace_id, mailbox_id, gate_key, outcome, hardness, blocking,
        value, evidence, evidence_count, evaluated_at, last_pass_at, last_fail_at
    )
    select gen_random_uuid(), ws, mb, policy.key, verdict, policy.hardness,
           verdict = 'fail' and policy.hardness in ('hard','conditional'),
           case verdict when 'pass' then 'true'::jsonb when 'fail' then 'false'::jsonb else 'null'::jsonb end,
           jsonb_build_object('probe_id', measured.id), samples, started_at,
           case when verdict = 'pass' then started_at end,
           case when verdict = 'fail' then started_at end
      from measured cross join policy
    on conflict (mailbox_id, gate_key) do update
       set outcome = excluded.outcome, hardness = excluded.hardness, blocking = excluded.blocking,
           value = excluded.value, evidence = excluded.evidence, evidence_count = excluded.evidence_count,
           evaluated_at = excluded.evaluated_at,
           last_pass_at = coalesce(excluded.last_pass_at, previous.last_pass_at),
           last_fail_at = coalesce(excluded.last_fail_at, previous.last_fail_at)
     where previous.workspace_id = ws and previous.evaluated_at <= excluded.evaluated_at
    returning outcome
$$;

revoke execute on function refresh_mailbox_auth_readiness(uuid, uuid) from public;
grant execute on function refresh_mailbox_auth_readiness(uuid, uuid) to outhey_app;

-- Older active mailboxes can have probe history without a gate. Status
-- alone never establishes that a server accepted a credential.
do $$
declare
    tenant uuid;
    previous_actor text := current_setting('app.actor_kind', true);
    previous_workspace text := current_setting('app.workspace_id', true);
begin
    perform set_config('app.actor_kind', 'system', true);
    for tenant in select id from workspace loop
        perform set_config('app.workspace_id', tenant::text, true);
        perform refresh_mailbox_auth_readiness(m.workspace_id, m.id)
          from mailbox m
         where m.workspace_id = tenant and m.status = 'active'
           and m.deleted_at is null and m.retired_at is null
           and not exists (
               select 1 from mailbox_readiness_state r
                where r.workspace_id = tenant and r.mailbox_id = m.id
                  and r.gate_key = 'imap_smtp_authenticate'
           );
    end loop;
    perform set_config('app.workspace_id', coalesce(previous_workspace, ''), true);
    perform set_config('app.actor_kind', coalesce(previous_actor, ''), true);
end
$$;
