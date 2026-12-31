-- 0197_audit_chain_wait_budget.sql
-- ---------------------------------------------------------------------------
-- Give the audit chain head its own lock-wait budget, and one definition of the
-- chain hash that both the writer and a verifier can use.
--
-- # What is wrong
--
-- 0011_audit_log.sql keys the chain on
-- `coalesce(new.workspace_id, '00000000-0000-0000-0000-000000000000')`, so every
-- *instance-level* audit event in the product — every login, every failed
-- login, every registration, every password change, every session mint —
-- serialises on one row of `audit_chain_head`, taken `for update` inside
-- `tp_audit_log_append()` and held until the enclosing transaction commits.
--
-- That serialisation is not a mistake. A hash chain is a total order; the head
-- row IS the order. It cannot be sharded without giving up the property the
-- chain exists for. So the contention is the design, and the only real question
-- is what happens to the writer that arrives second.
--
-- Measured with pgbench against PostgreSQL 17.10 on this schema, every writer
-- carrying the three session settings `crates/tp-db/src/pool.rs` sets
-- (`statement_timeout`, `idle_in_transaction_session_timeout`,
-- `lock_timeout = '5s'`):
--
--   * 16 concurrent writers, 15 s — a plain single-row insert and the same
--     insert through `audit_log_entry` finished within noise of each other,
--     **both with zero failures**. At this width the chain costs nothing
--     measurable and nothing dies. The serialisation point is not, on its own,
--     a throughput problem.
--   * 64 concurrent writers, 20 s — **63 of the 64 clients were killed outright**
--     by `55P03 canceling statement due to lock timeout`. Row-lock waiting is
--     not a fair queue: when the holder commits, every waiter wakes and races,
--     and an unlucky one can lose that race for the whole five seconds.
--   * a *deterministic* version of the same thing: one transaction holds the
--     head for 6 s (a slow commit, a checkpoint, a starved CPU on a loaded box —
--     the shape the original bug report caught), with 8 writers behind it.
--     **7 of the 8 died** at the five-second mark; the eighth got through after
--     the holder let go.
--
-- The wait that killed them was `lock_timeout = '5s'`, set once per connection
-- in `crates/tp-db/src/pool.rs` for a completely different purpose: to stop a
-- runaway transaction sitting on a *tenant* row lock. On a tenant row a
-- five-second wait means a bug. On this row it means a queue doing exactly what
-- it was built to do.
--
-- # What this migration changes
--
-- `tp_audit_log_append()` is recreated with `SET lock_timeout` in its **function
-- SET clause**. PostgreSQL applies that value for the duration of the call and
-- restores the previous one when the function exits — on the error path too,
-- because the restore is driven by the GUC nesting level rather than by any
-- statement we would have to remember to write. So:
--
--   * the head-lock wait is a number chosen for the head lock, not one
--     inherited from the pool's tenant-row setting;
--   * the caller's `lock_timeout` is untouched for every other statement in its
--     transaction, including the ones after the audit append;
--   * it costs no extra round trip, which matters because the round trip would
--     happen *while holding the very lock we are trying to hold for less time*.
--
-- **This half is worthless on its own, and the measurement says so.** Re-run
-- with only the change below — 2 s instead of 5 s, no client retry — the same
-- 64 writers still lost 63 clients; they simply lost them sooner. What the
-- shorter budget buys is the room to take *another* turn: the client retries the
-- append up to four times with jitter (`crates/tp-db/src/repo/audit.rs`), so the
-- tolerated stall rises from one 5 s wait to about four 2 s waits while the herd
-- stops waking in lockstep. With both halves in place the same 64-writer run
-- lost **zero** clients, and the deterministic 6 s stall above went from 7 of 8
-- writers dead to 8 of 8 landing, on their first to third turn.
--
-- Two seconds is a queue as deep as two seconds of chain links, which on an
-- unloaded instance is several hundred writers and on a loaded one is fewer;
-- there is no single true number to quote, and the host these figures were taken
-- on was busy enough that its absolute latencies varied by three orders of
-- magnitude between runs. The failure *counts* above are what the comparison
-- rests on, because the stall that produces them is a fixed six seconds either
-- way.
--
-- When that budget is spent the write still fails — an audit entry is never
-- silently dropped — but it fails as a *named, retryable* error the edge can
-- answer `503` to, instead of the opaque `500` it produces today.
--
-- # The hash, once
--
-- The chain hash expression is lifted out of the trigger into
-- `tp_audit_entry_hash`, unchanged byte for byte, and `tp_audit_chain_defects`
-- re-derives it to verify a stored chain. Before this, verifying meant writing
-- the expression a second time somewhere else and hoping the two stayed equal;
-- the copy that drifts is the one that reports a clean chain over a forged row.
--
-- No table is altered and no row is rewritten: every hash already in
-- `audit_log_entry` was produced by this exact expression, so an existing chain
-- verifies unchanged.

-- ── the chain hash, in one place ────────────────────────────────────────────

-- Lifted verbatim from tp_audit_log_append() in 0011_audit_log.sql. The field
-- order, the 0x1f separators and the `coalesce(..., '')` for every nullable
-- column are all load-bearing: change any of them and every hash already
-- written stops verifying.
--
-- STABLE rather than IMMUTABLE because `to_char` is stable by declaration. The
-- format string names no month or day, so nothing in it is locale-sensitive,
-- but the label follows PostgreSQL's rather than our own opinion.
create or replace function tp_audit_entry_hash(
    p_prev_hash      bytea,
    p_id             uuid,
    p_workspace_id   uuid,
    p_occurred_at    timestamptz,
    p_seq            bigint,
    p_actor_kind     text,
    p_actor_id       uuid,
    p_action         text,
    p_target_kind    text,
    p_target_id      uuid,
    p_result         text,
    p_reason         text,
    p_request_id     text,
    p_payload_sha256 bytea
) returns bytea
    language sql
    stable
    parallel safe
as $$
    select digest(
          coalesce(encode(p_prev_hash, 'hex'), '')          || e'\x1f'
       || p_id::text                                        || e'\x1f'
       || coalesce(p_workspace_id::text, '')                || e'\x1f'
       || to_char(p_occurred_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || e'\x1f'
       || p_seq::text                                       || e'\x1f'
       || p_actor_kind                                      || e'\x1f'
       || coalesce(p_actor_id::text, '')                    || e'\x1f'
       || p_action                                          || e'\x1f'
       || coalesce(p_target_kind, '')                       || e'\x1f'
       || coalesce(p_target_id::text, '')                   || e'\x1f'
       || p_result                                          || e'\x1f'
       || coalesce(p_reason, '')                            || e'\x1f'
       || coalesce(p_request_id, '')                        || e'\x1f'
       || coalesce(encode(p_payload_sha256, 'hex'), ''),
       'sha256')
$$;

-- ── the append, with its own wait budget ────────────────────────────────────

create or replace function tp_audit_log_append() returns trigger
    language plpgsql
    -- The whole point of this migration. Applies for this call only; PostgreSQL
    -- restores the caller's value when the function returns *or raises*.
    set lock_timeout = '2s'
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
    new.hash      := tp_audit_entry_hash(
        head.last_hash, new.id, new.workspace_id, new.occurred_at, new.seq,
        new.actor_kind, new.actor_id, new.action, new.target_kind, new.target_id,
        new.result, new.reason, new.request_id, new.payload_sha256);

    update audit_chain_head
       set last_hash = new.hash, next_seq = head.next_seq + 1, updated_at = now()
     where chain_key = k;

    return new;
end
$$;

-- ── verification ────────────────────────────────────────────────────────────

-- Walk one chain and return a row per defect. Empty result means intact.
--
-- Three properties, and each one catches a different attack on an append-only
-- table that somebody has superuser access to:
--
--   * `gap` — `seq` skipped a number, so a row was deleted;
--   * `link` — `prev_hash` does not equal the predecessor's `hash`, so a row
--     was inserted, reordered or replaced;
--   * `hash` — the row's own `hash` is not what its contents produce, so a
--     column was edited in place.
--
-- SECURITY INVOKER (the default, stated because it is the point): the caller
-- sees exactly the chain RLS lets them read, so a tenant cannot verify — or
-- enumerate — the instance chain. `p_chain_key` is the workspace id, or the
-- all-zero uuid for the instance chain, matching `audit_chain_head.chain_key`.
--
-- `p_from_seq`/`p_limit` bound the scan: verifying fourteen months of audit log
-- is a table scan, and an operator checking that today's writes are intact
-- should not have to pay for one.
create or replace function tp_audit_chain_defects(
    p_chain_key uuid,
    p_from_seq  bigint default 1,
    p_limit     bigint default 1000
) returns table (defect_seq bigint, defect_kind text, detail text)
    language sql
    stable
as $$
    with window_rows as (
        select id, workspace_id, occurred_at, seq, actor_kind, actor_id, action,
               target_kind, target_id, result, reason, request_id, payload_sha256,
               prev_hash, hash
          from audit_log_entry
         where workspace_id is not distinct from
               nullif(p_chain_key, '00000000-0000-0000-0000-000000000000'::uuid)
           and seq >= p_from_seq
         order by seq
         limit p_limit
    ),
    linked as (
        select w.*,
               lag(w.seq)  over (order by w.seq) as prior_seq,
               lag(w.hash) over (order by w.seq) as prior_hash
          from window_rows w
    )
    select seq,
           'gap'::text,
           format('seq jumped from %s to %s', prior_seq, seq)
      from linked
     where prior_seq is not null and seq <> prior_seq + 1
    union all
    select seq,
           'link'::text,
           format('prev_hash %s does not match the previous entry hash %s',
                  encode(prev_hash, 'hex'), encode(prior_hash, 'hex'))
      from linked
     where prior_hash is not null and prev_hash is distinct from prior_hash
    union all
    select seq,
           'hash'::text,
           format('stored hash %s is not what this row hashes to', encode(hash, 'hex'))
      from linked
     where hash is distinct from tp_audit_entry_hash(
               prev_hash, id, workspace_id, occurred_at, seq, actor_kind, actor_id,
               action, target_kind, target_id, result, reason, request_id, payload_sha256)
    order by 1, 2
$$;

grant execute on function tp_audit_entry_hash(
    bytea, uuid, uuid, timestamptz, bigint, text, uuid, text, text, uuid, text, text, text, bytea
) to outhey_app;
grant execute on function tp_audit_chain_defects(uuid, bigint, bigint) to outhey_app;
