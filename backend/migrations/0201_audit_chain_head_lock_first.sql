-- 0201_audit_chain_head_lock_first.sql
-- ---------------------------------------------------------------------------
-- Stop making every audit append queue twice.
--
-- # What is wrong
--
-- `tp_audit_log_append()` has, since `0011_audit_log.sql`, opened with a lazy
-- creation of the chain head:
--
--     insert into audit_chain_head (chain_key, last_hash, next_seq)
--     values (k, decode(repeat('00', 32), 'hex'), 1)
--     on conflict (chain_key) do nothing;
--
--     select * into head from audit_chain_head where chain_key = k for update;
--
-- The `insert` exists so that the first entry on a chain creates that chain. It
-- succeeds exactly once per chain and does nothing on every append after it —
-- but it *runs* on every append, and "does nothing" is not the same as "waits
-- for nothing".
--
-- `insert … on conflict do nothing` performs a **speculative insertion** into
-- the `chain_key` primary-key index. When a concurrent writer holds the head
-- and has updated it, the update's new row version may carry a new index tuple
-- (a non-HOT update, which is what a single row updated thousands of times
-- produces as soon as its page fills). That index tuple is uncommitted, so the
-- speculative insertion must wait for the writer's transaction — and that wait
-- is charged to `lock_timeout` before the appender has reached the row lock it
-- is actually queueing for.
--
-- Measured on PostgreSQL 17.10 against a clean 96-migration database. One
-- session holds the instance head inside an open transaction; a second session
-- appends with `lock_timeout = 800ms`. Run twice per arm, identical both times:
--
--   * with the `insert` first (today):
--       ERROR:  canceling statement due to lock timeout
--       CONTEXT:  while inserting index tuple (31,39) in relation "audit_chain_head"
--       SQL statement "insert into audit_chain_head (chain_key, last_hash, next_seq)
--       PL/pgSQL function tp_audit_log_append() line 6 at SQL statement
--   * with the lock first (this migration):
--       ERROR:  canceling statement due to lock timeout
--       CONTEXT:  while locking tuple (31,40) in relation "audit_chain_head"
--       SQL statement "select *           from audit_chain_head where chain_key = k for update"
--       PL/pgSQL function tp_audit_log_append() line 6 at SQL statement
--
-- Same outcome, different queue, and the difference matters because the two
-- waits are different primitives:
--
--   * `select … for update` enqueues on the **tuple lock**, a FIFO wait queue in
--     the lock manager. Waiters are served in arrival order.
--   * a speculative index insertion waits on the holder's **transaction id**.
--     When that transaction commits, every waiter wakes at once with no queue
--     between them; each re-probes the index, and any that now finds a *new*
--     uncommitted head version waits again, on the new holder. Under continuous
--     traffic a writer can cycle through wake-and-lose without ever reaching the
--     row-lock queue at all.
--
-- That is the shape `0197_audit_chain_wait_budget.sql` recorded as inherent —
-- *"row-lock waiting is not a fair queue: when the holder commits, every waiter
-- wakes and races, and an unlucky one can lose that race for the whole five
-- seconds"* — and it is not inherent. It is what the lazy-creation `insert`
-- puts in front of the row lock. A `select … for update` on its own does queue.
--
-- Under load the second wait also shows up in the mix. `pgbench`, 128 clients,
-- one instance-level append per transaction, on a box other work had driven to
-- load average ~100: 127 of 6,740 transactions refused — 109 on the
-- `for update`, **17 on this `insert`**, 1 on `locking updated version`.
--
-- # What this migration changes, and what it does not
--
-- The lazy creation is kept — a chain still comes into existence on its first
-- entry, with no separate provisioning step — but it is reached only when the
-- head is genuinely absent. On every append after a chain's first, the function
-- now takes the row lock as its first act and queues exactly once.
--
-- **Nothing about the chain changes.** Not the hash (definition 2 from `0198`,
-- called with the same arguments in the same order), not `seq`, not
-- `prev_hash`, not `hash_version`, not the `set lock_timeout = '2s'` clause that
-- `0197` put on this function and that `create or replace` would silently drop
-- if it were omitted here. No row is read or rewritten by this migration. An
-- existing chain verifies before and after, because the bytes it is made of are
-- produced by the same expression.
--
-- **What it is not.** This does not make the instance chain parallel, and it is
-- not meant to. Every instance-level entry still serialises on the single row
-- whose `chain_key` is the all-zero uuid, because a hash chain is a total order
-- and the head row is that order. See `docs/self-host/scaling.md` for the
-- measured ceiling that serialisation implies and for why sharding the instance
-- chain is refused rather than merely unimplemented.
--
-- **What was NOT demonstrated, stated because the absence is easy to miss.** No
-- throughput difference between the two arms could be measured on the host this
-- was developed on. Five alternating rounds of 64 clients under a controlled CPU
-- load gave medians of 126 tps (today) against 141 tps (this migration), with
-- single-round collapses to 21 tps and 12 tps appearing on *both* arms — the
-- same load-dependent bimodality that made task #55's verdict flip between
-- rounds. The justification for this change is the mechanism above and the
-- removal of a second charge against the same 2 s budget, both of which are
-- deterministic and reproduced. It is not a benchmark win, and quoting one
-- would be quoting noise.
--
-- # What was checked before this shipped
--
-- Against PostgreSQL 17.10 on a clean 97-migration database, as the
-- **non-superuser** `outhey_app` role wherever RLS is in play, because the
-- test suite connects as the superuser and would not have exercised it:
--
--   * **genesis still works.** First entry on an empty instance chain: `seq` 1,
--     `prev_hash` 32 zero bytes, `hash_version` 2.
--   * **the genesis race is safe.** 64 pgbench clients arriving at once at a
--     chain that does not exist: 320 entries, `seq` 1..320, all distinct, zero
--     refusals, `tp_audit_chain_defects` zero.
--   * **concurrency is unchanged.** 32 concurrent writers for 10 s: 9,622
--     entries, `seq` 1..9,622 gapless, `tp_audit_chain_defects` zero, 961 tps
--     against 959 tps for the same point measured at 0198.
--   * **the hash is byte-identical.** 200 entries written with 0198's function
--     body, then 200 with this one, on one chain: 10,022 rows,
--     `tp_audit_chain_defects` **zero across the boundary**. Two bodies that
--     disagreed by a byte would show as `link` and `hash` defects at the join.
--   * **RLS.** `set local role outhey_app` plus the four `app.*` settings
--     `WorkspaceScope::system()` writes, then an instance-level insert: `seq` 1,
--     `hash_version` 2, zero defects. The reordering needs the same privileges
--     the old order did, but that is now checked rather than reasoned.
--   * **the suite.** `tests/audit_chain_concurrency.rs` 4/4, and a full
--     `cargo test --workspace -- --include-ignored` against a live database on a
--     loaded box: 4,513 passed, 3 failed, none of them audit-chain.

create or replace function tp_audit_log_append() returns trigger
    language plpgsql
    -- 0197's, and load-bearing: `create or replace function` replaces the SET
    -- clause too, so omitting it here would silently revert that migration.
    set lock_timeout = '2s'
as $$
declare
    k    uuid := coalesce(new.workspace_id, '00000000-0000-0000-0000-000000000000'::uuid);
    head audit_chain_head%rowtype;
begin
    -- The queue, entered once. `for update` on a chain_key with no row locks
    -- nothing and reports not found, which is the genesis case below.
    select * into head from audit_chain_head where chain_key = k for update;

    if not found then
        -- First entry on this chain. Genesis hash: 32 zero bytes. `on conflict
        -- do nothing` because a concurrent first entry on the same chain is a
        -- race we are happy to lose — the winner's row is the one we then lock.
        insert into audit_chain_head (chain_key, last_hash, next_seq)
        values (k, decode(repeat('00', 32), 'hex'), 1)
        on conflict (chain_key) do nothing;

        select * into head from audit_chain_head where chain_key = k for update;

        if not found then
            -- Unreachable by construction under READ COMMITTED, which is what
            -- `crates/tp-db/src/pool.rs` leaves the server default at: the
            -- statement above takes a fresh snapshot, so it sees either our own
            -- insert or the committed row that displaced it. Stated as an error
            -- anyway, because the alternative is `head` staying all-NULL and the
            -- append failing as `23502 null value in column "seq"` — the right
            -- refusal wearing a message that sends the reader to the wrong table.
            raise exception 'audit chain head % could not be created or locked', k
                using errcode = '55006';
        end if;
    end if;

    new.seq          := head.next_seq;
    new.prev_hash    := head.last_hash;
    -- Set here rather than trusted from the caller: an inserter that could
    -- choose its own hash_version could choose 1 and opt its row out of
    -- credential coverage. (0198.)
    new.hash_version := 2;
    new.hash         := tp_audit_entry_hash_v2(
        head.last_hash, new.id, new.workspace_id, new.occurred_at, new.seq,
        new.actor_kind, new.actor_id, new.api_key_public_id, new.action,
        new.target_kind, new.target_id, new.result, new.reason, new.request_id,
        new.payload_sha256);

    update audit_chain_head
       set last_hash = new.hash, next_seq = head.next_seq + 1, updated_at = now()
     where chain_key = k;

    return new;
end
$$;
