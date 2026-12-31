-- 0011_audit_log.sql
create extension if not exists pgcrypto;

create table audit_log_entry (
    id              uuid        not null,
    -- NULL means an instance-level operator action (CLI, key rotation, instance
    -- settings). Tenants never see those rows; the operator reads them via the
    -- analytics role or `outhey audit export`.
    workspace_id    uuid        references workspace(id) on delete cascade,
    occurred_at     timestamptz not null default now(),
    -- Per-chain, gapless ordinal. See §10.2.
    seq             bigint      not null,

    actor_kind      text        not null
        check (actor_kind in ('user', 'api_key', 'system', 'cli', 'oidc')),
    actor_id        uuid,
    actor_label     text,
    api_key_public_id text,

    action          text        not null check (action ~ '^[a-z_]+\.[a-z_]+$'),
    target_kind     text,
    target_id       uuid,
    target_label    text,

    ip              inet,
    user_agent      text,
    request_id      text,

    -- Changed fields only, secret-bearing values already redacted to "[redacted]"
    -- by the writer. `before`/`after` are SQL keywords-adjacent and read poorly as
    -- bare column names; the API serialises these as `before` and `after` (§14).
    before_state    jsonb,
    after_state     jsonb,
    -- SHA-256 over the canonical form of before_state||after_state at write time.
    -- Included in the chain hash so a GDPR redaction of the payload is detectable
    -- without invalidating the chain (§10.4).
    payload_sha256  bytea       check (payload_sha256 is null or octet_length(payload_sha256) = 32),

    result          text        not null default 'ok' check (result in ('ok', 'denied', 'error')),
    reason          text,

    prev_hash       bytea       check (prev_hash is null or octet_length(prev_hash) = 32),
    hash            bytea       not null check (octet_length(hash) = 32),

    redacted_at     timestamptz,
    redaction_request_id uuid,

    primary key (id, occurred_at)
) partition by range (occurred_at);

-- A default partition so an insert for an unprovisioned range is never an error.
-- Losing an audit row because a maintenance tick was late is not acceptable.
create table audit_log_entry_default partition of audit_log_entry default;

-- RLS is NOT inherited by a partition. Without this the default partition is a
-- readable copy of the audit log sitting under a parent that looks protected.
-- Enabled with no policy of its own: rows routed in through the parent are
-- checked against the parent's policies, while a query naming the partition
-- directly matches no policy and returns nothing. Verified on PostgreSQL 17.
-- tp_maintain_partitions calls this on every partition it creates.
select tp_harden_partition('audit_log_entry_default');

insert into partition_registry
    (table_name, key_column, key_type, interval_kind, create_ahead, retain_intervals, notes)
values
    ('audit_log_entry', 'occurred_at', 'timestamptz', 'month', 3, 14,
     'TP_AUDIT_RETENTION_DAYS default 400 ≈ 14 months. Export runs before the drop; '
     'operators who need longer set retain_intervals higher and are warned about disk.')
on conflict (table_name) do nothing;

-- GET /audit_logs: newest first within a workspace, keyset-paginated on
-- (occurred_at, id). Partition pruning handles the date range.
create index audit_log_entry_workspace_time_idx
    on audit_log_entry (workspace_id, occurred_at desc, id desc);
-- The documented filters: actor, action, target, ip.
create index audit_log_entry_actor_idx
    on audit_log_entry (workspace_id, actor_id, occurred_at desc) where actor_id is not null;
create index audit_log_entry_action_idx
    on audit_log_entry (workspace_id, action, occurred_at desc);
create index audit_log_entry_target_idx
    on audit_log_entry (workspace_id, target_kind, target_id, occurred_at desc)
    where target_id is not null;
create index audit_log_entry_ip_idx
    on audit_log_entry (workspace_id, ip, occurred_at desc) where ip is not null;
-- Chain verification walks a workspace in seq order.
create unique index audit_log_entry_chain_idx on audit_log_entry (workspace_id, seq, occurred_at);

create table audit_chain_head (
    -- The workspace, or the all-zero uuid for the instance-level chain.
    chain_key   uuid        primary key,
    last_hash   bytea       not null check (octet_length(last_hash) = 32),
    next_seq    bigint      not null default 1 check (next_seq >= 1),
    updated_at  timestamptz not null default now()
);

alter table audit_chain_head enable row level security;
alter table audit_chain_head force row level security;
create policy audit_chain_head_writable on audit_chain_head for all to public
    using (true) with check (true);

insert into rls_exempt_table (table_name, reason) values
    ('audit_chain_head', 'One row per chain including the instance chain; written by the append '
                         'trigger inside the same transaction as the entry it seals.');

grant select, insert, update on audit_chain_head to outhey_app;

grant select, insert on audit_log_entry to outhey_app;
revoke update, delete on audit_log_entry from outhey_app;
grant select on audit_log_entry to outhey_analytics_ro;

alter table audit_log_entry enable row level security;
alter table audit_log_entry force  row level security;

create policy audit_log_entry_read on audit_log_entry for select to public
    using (workspace_id = tp_current_workspace() or (workspace_id is null and tp_is_system()));

create policy audit_log_entry_append on audit_log_entry for insert to public
    with check (workspace_id = tp_current_workspace()
                or (workspace_id is null and tp_actor_kind() in ('system', 'cli')));

create or replace function tp_audit_log_guard() returns trigger
    language plpgsql
as $$
begin
    if tg_op = 'DELETE' then
        raise exception 'audit_log_entry is append-only: DELETE is not permitted'
            using errcode = '42501';
    end if;

    -- The only legal mutation is a GDPR erasure redacting personal data, and it
    -- must announce itself. See §10.4 for why this exists and what it costs.
    if coalesce(nullif(current_setting('app.erasure', true), ''), 'off') <> 'on' then
        raise exception 'audit_log_entry is append-only: UPDATE is not permitted'
            using errcode = '42501';
    end if;

    if (new.id, new.workspace_id, new.occurred_at, new.seq, new.actor_kind, new.actor_id,
        new.action, new.target_kind, new.target_id, new.result, new.reason,
        new.request_id, new.payload_sha256, new.prev_hash, new.hash)
       is distinct from
       (old.id, old.workspace_id, old.occurred_at, old.seq, old.actor_kind, old.actor_id,
        old.action, old.target_kind, old.target_id, old.result, old.reason,
        old.request_id, old.payload_sha256, old.prev_hash, old.hash)
    then
        raise exception 'audit redaction may only clear actor_label, target_label, '
                        'before_state, after_state, ip and user_agent'
            using errcode = '42501';
    end if;

    new.redacted_at := now();
    return new;
end
$$;

create trigger audit_log_entry_append_only
    before update or delete on audit_log_entry
    for each row execute function tp_audit_log_guard();

create or replace function tp_audit_log_append() returns trigger
    language plpgsql
as $$
declare
    k    uuid := coalesce(new.workspace_id, '00000000-0000-0000-0000-000000000000'::uuid);
    head audit_chain_head%rowtype;
begin
    -- Genesis hash for a new chain: 32 zero bytes.
    insert into audit_chain_head (chain_key, last_hash, next_seq)
    values (k, decode(repeat('00', 32), 'hex'), 1)
    on conflict (chain_key) do nothing;

    select * into head from audit_chain_head where chain_key = k for update;

    new.seq       := head.next_seq;
    new.prev_hash := head.last_hash;
    new.hash := digest(
          coalesce(encode(head.last_hash, 'hex'), '')          || e'\x1f'
       || new.id::text                                          || e'\x1f'
       || coalesce(new.workspace_id::text, '')                  || e'\x1f'
       || to_char(new.occurred_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || e'\x1f'
       || new.seq::text                                         || e'\x1f'
       || new.actor_kind                                        || e'\x1f'
       || coalesce(new.actor_id::text, '')                      || e'\x1f'
       || new.action                                            || e'\x1f'
       || coalesce(new.target_kind, '')                         || e'\x1f'
       || coalesce(new.target_id::text, '')                     || e'\x1f'
       || new.result                                            || e'\x1f'
       || coalesce(new.reason, '')                              || e'\x1f'
       || coalesce(new.request_id, '')                          || e'\x1f'
       || coalesce(encode(new.payload_sha256, 'hex'), ''),
       'sha256');

    update audit_chain_head
       set last_hash = new.hash, next_seq = head.next_seq + 1, updated_at = now()
     where chain_key = k;

    return new;
end
$$;

create trigger audit_log_entry_chain
    before insert on audit_log_entry
    for each row execute function tp_audit_log_append();

-- Harden the partitions this migration created (see 0001).
select tp_harden_all_partitions();
