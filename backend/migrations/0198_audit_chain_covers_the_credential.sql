-- 0198_audit_chain_covers_the_credential.sql
-- ---------------------------------------------------------------------------
-- Bring `api_key_public_id` inside the audit chain hash, and inside the
-- append-only guard.
--
-- # What is wrong
--
-- `audit_log_entry` has 24 columns. `tp_audit_entry_hash` (0197, lifted
-- verbatim from 0011) covers 14 of them. Nine are excluded, and eight of those
-- nine have a reason:
--
--   * `actor_label`, `target_label`, `ip`, `user_agent`, `before_state`,
--     `after_state` — the six an Article 17 erasure is allowed to clear. They
--     are outside the hash *so that* clearing them leaves the chain intact,
--     which is the whole design of `tp_audit_log_guard`;
--   * `redacted_at`, `redaction_request_id` — the bookkeeping that records such
--     an erasure happened. Written by the same operation; hashing them would
--     have the same problem.
--
-- The ninth is `api_key_public_id`, and it has no such story. It is not
-- personal data, no erasure clears it, and nothing writes it after the insert.
-- It was simply left out.
--
-- That matters far more than one missing column normally would, because of how
-- attribution works here. `Principal::user_id()` records an API key's
-- **minter**, not the actor. For any key-driven action `actor_id` names the
-- human who created the key — often years earlier, possibly someone who has
-- since left — and `api_key_public_id` is the *only* record of which credential
-- was actually used. The one column outside the hash is the one answering
-- "which credential did this".
--
-- Measured against a real database before this migration, with the append-only
-- guard disabled so only the hash is under test:
--
--   * tampering a hashed column —
--     `update audit_log_entry_p202608 set result = 'denied' where seq = 20` —
--     is caught:
--       20 | hash | stored hash 4cdcb774…88be2 is not what this row hashes to
--   * tampering the credential —
--     `update audit_log_entry_p202608 set api_key_public_id = 'tp_pk_forged'
--      where seq = 20` — returns **zero rows** from
--     `tp_audit_chain_defects(null::uuid, 0, 1000)`. The chain still verifies.
--
-- So an attacker whose key A has been revoked can move A's actions onto key B,
-- or onto a key that never existed, and every tamper check still passes. The
-- forensic question a key compromise turns on — *which credential did this* —
-- is the one question the chain does not answer.
--
-- **The guard has the same hole, and it is worse**, because it needs no
-- superuser. `tp_audit_log_guard` refuses any UPDATE unless `app.erasure` is
-- `on`, and then compares a 15-column tuple to reject anything but a redaction.
-- `api_key_public_id` is not in that tuple. Its own error message says a
-- redaction "may only clear actor_label, target_label, before_state,
-- after_state, ip and user_agent" — six columns — but what it *enforces* is
-- "the 15 listed columns did not change", and the credential is not among them.
-- On the real database, with the guard fully active and only `app.erasure` set:
--
--     set local app.erasure = 'on';
--     update audit_log_entry_p202608 set api_key_public_id = 'tp_pk_forged'
--      where seq = 20;                          -- UPDATE 1
--     select count(*) from tp_audit_chain_defects(null::uuid, 0, 1000);  -- 0
--
-- The GDPR erasure path is a legitimate, application-reachable code path. It
-- could rewrite the credential on every audit row in the instance and leave a
-- chain that verifies clean.
--
-- # What this migration does, and why not simply `create or replace`
--
-- Adding a field to the hash changes the hash of every row, so every hash
-- already written stops verifying. A bare `create or replace` of
-- `tp_audit_entry_hash` would therefore turn the entire existing audit log into
-- one long list of `hash` defects — a verifier that cries wolf over history is
-- a verifier operators learn to ignore, which costs more than the hole it
-- closed.
--
-- So the hash is **versioned**, not replaced:
--
--   * `audit_log_entry.hash_version` records which definition sealed the row —
--     1 for everything written before this migration, 2 from here on;
--   * `tp_audit_entry_hash` (14 args) is left byte-for-byte alone. It is
--     definition 1 and it still verifies definition-1 rows exactly as before;
--   * `tp_audit_entry_hash_v2` adds `api_key_public_id` and a leading `v2`
--     domain separator;
--   * `tp_audit_chain_defects` dispatches per row on `hash_version`, so a
--     database spanning the boundary verifies clean on both sides of it.
--
-- A `hash_version` swapped by an attacker does not help them: a v2 row rehashed
-- under definition 1 does not match its stored hash, and a v1 row rehashed
-- under definition 2 does not either — the `v2` prefix and the extra field
-- guarantee the two definitions disagree on every input. The column is added to
-- the guard's immutable tuple regardless.
--
-- # Why history is NOT rehashed
--
-- The obvious completion is to recompute every existing hash under definition 2
-- and relink the chains. This migration deliberately does not, and the reason
-- is not effort:
--
--   1. **A rehash tool is a forgery tool.** Relinking a chain after changing a
--      row is precisely the capability the chain exists to deny. Shipping a
--      function that rebuilds `prev_hash`/`hash` in seq order hands an attacker
--      the one piece of work they would otherwise have to write themselves,
--      and it would have to be run under the same privileges they would need.
--   2. **A rehash destroys the property the chain has.** Today's hashes were
--      computed at write time and never since. That is what makes them evidence.
--      A hash recomputed in 2026 over a row written in 2025 proves only that the
--      row and the hash agree *now* — it cannot distinguish an honest migration
--      from a laundered edit, including one made before the migration ran.
--   3. **It would silently invalidate any external anchor.** An operator who
--      exported `audit_chain_head.last_hash` to off-box storage — the one
--      control that makes this chain meaningful against an attacker who can
--      write the whole table — would find every recorded value wrong, with no
--      way to tell a rehash from tampering.
--
-- The honest position is that definition-1 rows have a weaker guarantee than
-- definition-2 rows, that the boundary is explicit and queryable, and that
-- pretending otherwise by rewriting history would be worse. The guard change
-- below does protect the credential on **existing** rows, because the guard is
-- checked at UPDATE time rather than baked into the row.
--
-- What is on each side of the boundary:
--
--     select hash_version, count(*), min(occurred_at), max(occurred_at)
--       from audit_log_entry group by 1 order by 1;
--
-- # Cost
--
-- `add column ... default 1` on a partitioned table stores the default in the
-- catalogue rather than rewriting any heap (PostgreSQL 11+), so this is
-- metadata-only regardless of how large the audit log is. No row is rewritten
-- by this migration — see above for why that is the point.

-- ── the epoch marker ────────────────────────────────────────────────────────

-- Which definition of the chain hash sealed this row. Set by
-- `tp_audit_log_append()` on insert; immutable thereafter (see the guard).
alter table audit_log_entry
    add column hash_version smallint not null default 1;

alter table audit_log_entry
    add constraint audit_log_entry_hash_version_check
    check (hash_version in (1, 2));

comment on column audit_log_entry.hash_version is
    'Which tp_audit_entry_hash definition sealed this row: 1 = the 14-column '
    'form from 0011/0197, 2 = that form plus api_key_public_id. See 0198.';

-- ── definition 2 of the chain hash ──────────────────────────────────────────

-- Definition 1 is `tp_audit_entry_hash` and is NOT touched by this migration.
--
-- Two differences from it, both deliberate:
--
--   * a leading `v2` field, so the two definitions cannot agree on any input
--     even if the remaining fields were somehow identical. This is what makes
--     swapping `hash_version` detectable rather than a downgrade;
--   * `api_key_public_id`, placed immediately after `actor_id` because that is
--     where a reader looks for it — it completes the actor, it does not append
--     to the row. The position is arbitrary but now fixed: moving it later
--     breaks every definition-2 hash, exactly as reordering definition 1 would.
--
-- Everything else — the 0x1f separators, the `coalesce(..., '')` for every
-- nullable field, the `to_char` timestamp format — is copied unchanged, because
-- the two definitions should differ in exactly the ways listed above and in no
-- others.
--
-- STABLE rather than IMMUTABLE for the same reason as definition 1: `to_char`
-- is stable by declaration.
create or replace function tp_audit_entry_hash_v2(
    p_prev_hash         bytea,
    p_id                uuid,
    p_workspace_id      uuid,
    p_occurred_at       timestamptz,
    p_seq               bigint,
    p_actor_kind        text,
    p_actor_id          uuid,
    p_api_key_public_id text,
    p_action            text,
    p_target_kind       text,
    p_target_id         uuid,
    p_result            text,
    p_reason            text,
    p_request_id        text,
    p_payload_sha256    bytea
) returns bytea
    language sql
    stable
    parallel safe
as $$
    select digest(
          'v2'                                              || e'\x1f'
       || coalesce(encode(p_prev_hash, 'hex'), '')          || e'\x1f'
       || p_id::text                                        || e'\x1f'
       || coalesce(p_workspace_id::text, '')                || e'\x1f'
       || to_char(p_occurred_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || e'\x1f'
       || p_seq::text                                       || e'\x1f'
       || p_actor_kind                                      || e'\x1f'
       || coalesce(p_actor_id::text, '')                    || e'\x1f'
       || coalesce(p_api_key_public_id, '')                 || e'\x1f'
       || p_action                                          || e'\x1f'
       || coalesce(p_target_kind, '')                       || e'\x1f'
       || coalesce(p_target_id::text, '')                   || e'\x1f'
       || p_result                                          || e'\x1f'
       || coalesce(p_reason, '')                            || e'\x1f'
       || coalesce(p_request_id, '')                        || e'\x1f'
       || coalesce(encode(p_payload_sha256, 'hex'), ''),
       'sha256')
$$;

-- ── the append, now sealing the credential ──────────────────────────────────

-- Identical to 0197's except for the hash call and the epoch marker. The
-- `set lock_timeout = '2s'` clause is 0197's and is load-bearing: dropping it
-- here would silently undo that migration, because `create or replace function`
-- replaces the SET clause too.
create or replace function tp_audit_log_append() returns trigger
    language plpgsql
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

    new.seq          := head.next_seq;
    new.prev_hash    := head.last_hash;
    -- Set here rather than trusted from the caller: an inserter that could
    -- choose its own hash_version could choose 1 and opt its row out of
    -- credential coverage.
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

-- ── the append-only guard, closing the same hole ────────────────────────────

-- Two columns added to the immutable tuple: `api_key_public_id`, which no
-- erasure clears and which the error message never claimed was mutable, and
-- `hash_version`, so the epoch marker cannot be moved to make a row verify
-- under the weaker definition.
--
-- This half is what protects rows written *before* this migration. Their hashes
-- are definition 1 and cannot be strengthened retroactively, but the guard
-- refuses the UPDATE regardless of when the row was written — so the
-- application-reachable erasure path can no longer touch the credential on any
-- row, historical ones included.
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
        new.api_key_public_id, new.action, new.target_kind, new.target_id, new.result,
        new.reason, new.request_id, new.payload_sha256, new.prev_hash, new.hash,
        new.hash_version)
       is distinct from
       (old.id, old.workspace_id, old.occurred_at, old.seq, old.actor_kind, old.actor_id,
        old.api_key_public_id, old.action, old.target_kind, old.target_id, old.result,
        old.reason, old.request_id, old.payload_sha256, old.prev_hash, old.hash,
        old.hash_version)
    then
        raise exception 'audit redaction may only clear actor_label, target_label, '
                        'before_state, after_state, ip and user_agent'
            using errcode = '42501';
    end if;

    new.redacted_at := now();
    return new;
end
$$;

-- ── verification across the epoch boundary ──────────────────────────────────

-- As 0197's, with one change: the `hash` check re-derives each row under the
-- definition that row records, so a database written on both sides of this
-- migration verifies clean throughout.
--
-- A fourth defect kind, `version`, reports a `hash_version` this function does
-- not know how to verify. Without it an unrecognised value would fall through
-- the CASE to NULL, `hash is distinct from null` would be true, and the row
-- would be reported as a hash defect — the right alarm for the wrong reason,
-- which is how an operator ends up chasing a forgery that is really a failed
-- upgrade. The CHECK constraint above should make it unreachable; it is here
-- because "unreachable" and "unchecked" are the same thing to a verifier.
create or replace function tp_audit_chain_defects(
    p_chain_key uuid,
    p_from_seq  bigint default 1,
    p_limit     bigint default 1000
) returns table (defect_seq bigint, defect_kind text, detail text)
    language sql
    stable
as $$
    with window_rows as (
        select id, workspace_id, occurred_at, seq, actor_kind, actor_id,
               api_key_public_id, action, target_kind, target_id, result, reason,
               request_id, payload_sha256, prev_hash, hash, hash_version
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
               lag(w.hash) over (order by w.seq) as prior_hash,
               case w.hash_version
                   when 1 then tp_audit_entry_hash(
                       w.prev_hash, w.id, w.workspace_id, w.occurred_at, w.seq,
                       w.actor_kind, w.actor_id, w.action, w.target_kind, w.target_id,
                       w.result, w.reason, w.request_id, w.payload_sha256)
                   when 2 then tp_audit_entry_hash_v2(
                       w.prev_hash, w.id, w.workspace_id, w.occurred_at, w.seq,
                       w.actor_kind, w.actor_id, w.api_key_public_id, w.action,
                       w.target_kind, w.target_id, w.result, w.reason, w.request_id,
                       w.payload_sha256)
               end as recomputed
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
           'version'::text,
           format('hash_version %s is not a definition this verifier knows', hash_version)
      from linked
     where recomputed is null
    union all
    select seq,
           'hash'::text,
           format('stored hash %s is not what this row hashes to under definition %s',
                  encode(hash, 'hex'), hash_version)
      from linked
     where recomputed is not null and hash is distinct from recomputed
    order by 1, 2
$$;

grant execute on function tp_audit_entry_hash_v2(
    bytea, uuid, uuid, timestamptz, bigint, text, uuid, text, text, text, uuid, text,
    text, text, bytea
) to outhey_app;
