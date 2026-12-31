-- ---------------------------------------------------------------------------
-- 0208_warmup_pool_roster_definer.sql
-- The instance-scoped warmup pool roster, read through the database rather than
-- around it.
-- ---------------------------------------------------------------------------
--
-- # The defect this closes (task #69, blocker 10)
--
-- `repo::warmup::pool_members` reads a pool's roster keyed on the POOL, not on
-- a workspace, because that is the feature: an instance-scoped pool pairs
-- mailboxes from different tenants so they exchange real mail (0089's own
-- words: "an agency warming a client estate"). As `outhey_app` — a
-- non-superuser, `nobypassrls` role — that read comes back short, measured on a
-- migrator-built database (103 migrations, schema 207) with one instance pool
-- holding one member from workspace A and one from workspace B:
--
--                                     roster / composition
--   owner (superuser, BYPASSRLS)          2 / 2     <- positive control
--   app role as the pool's owner (A)      1 / 2
--   app role as a participant (B)         1 / 1
--   app role, A's own workspace pool      1         <- negative control
--
-- Two independent causes:
--
--   1. `warmup_pool_member_tenant` (0089) widens on the pool's OWNER, while
--      `warmup_pool_tenant` nine lines earlier widens on `scope = 'instance'`.
--      The participant therefore sees only its own membership row.
--   2. `pool_members`' own `join mailbox` re-filters the roster to the caller's
--      workspace whatever the member policy admits, which is why even the pool
--      OWNER reads 1 of 2 while `pool_composition` — the same predicate without
--      the join — reads 2.
--
-- The caller renders the short roster as `Outcome::NoOp("no_eligible_partners")`
-- — "the pool was too small today". It is not too small; the role cannot read
-- it.
--
-- # Why a definer function and not a policy arm
--
-- The obvious repair is a wider policy on `warmup_pool_member`. Both shapes of
-- that were measured on 2026-08-12 before this file was written, and both are
-- worse:
--
--   * A `tp_is_system()` arm does not fix either caller. Measured by adding the
--     arm and re-reading as the probe role: the planner path (`system_for(A)`)
--     still returns 1 of 2, because `join mailbox` is what removes the row and
--     `mailbox` has no such arm; and the API path runs with
--     `actor_kind = 'user'`, where `tp_is_system()` is false, so it changes
--     nothing there at all. What it *does* change: a bare system scope goes
--     from 0 to every membership row on the instance. It buys the exact
--     cross-tenant grant this effort exists to prevent and does not repair the
--     defect.
--   * A `scope = 'instance'` arm mirroring `warmup_pool` would fix the
--     participant's composition, but the roster still needs `mailbox` widened
--     for a foreign row to survive the join — and widening `mailbox` for every
--     tenant on the instance to serve warmup is not a trade worth making.
--
-- The read the callers need is genuinely cross-tenant. So it happens inside the
-- database, in functions that take the caller's workspace as an argument and
-- decide what that workspace may see BEFORE the rows reach application code.
-- `v1/warmup.rs` used to fetch the whole roster and then hide another tenant's
-- address in the view layer (`email: same_workspace.then(…)`). That is
-- "read broadly, redact narrowly", and it is a promise application code makes
-- about itself. After this migration the promise is the database's: for a row
-- belonging to another workspace, `tp_warmup_pool_roster` does not return the
-- address or the sending domain at all.
--
-- # Three functions, because there are three different needs
--
-- One function returning a superset would put the pairing planner's columns
-- into the API's hands again, which is the thing being removed. So the column
-- set is the boundary, and each caller gets exactly its own:
--
--   * `tp_warmup_pool_roster` — what `GET /warmup/pools/{id}/members` may show.
--     `same_workspace` instead of `workspace_id` (which tenant a foreign
--     mailbox belongs to is not the caller's business either), and `email` and
--     `sending_domain` NULL for foreign rows.
--   * `tp_warmup_pool_pairing_candidates` — what the planner needs, and no
--     more. It returns a foreign member's sending domain, because the
--     never-pair-inside-one-domain rule is a comparison against that value and
--     a NULL there would silently disable the rule for exactly the
--     cross-tenant pairs the pool exists to make. It never returns an address:
--     the fallback the planner used to do in Rust (`email.split_once('@')`) is
--     done here instead, so the domain leaves the database and the mailbox
--     does not. `warmup_pairing.recipient_domain` already persists that domain
--     on the sender's own row, and `v1/warmup_messages.rs` already renders it
--     as `partner_domain: null` for a foreign partner, so this discloses to
--     application code nothing the pairing table does not already hold.
--   * `tp_warmup_pool_composition` — three counts for the honesty widget
--     ("N mailboxes · M providers · K domains"). Counts, not values.
--
-- # Who may call them, and for whom
--
-- Every function takes `p_workspace` and refuses to act for anybody else:
-- `p_workspace` must equal `tp_current_workspace()`, so a caller cannot ask for
-- another tenant's view by passing another tenant's id. That check is the
-- reason taking the workspace as an argument is safe; without it the argument
-- would be an escalation primitive rather than a boundary.
--
-- Visibility of the pool itself mirrors `warmup_pool_tenant` exactly — the
-- caller owns the pool, or the pool is instance-scoped and not archived — plus
-- an arm for a workspace that is a live member of the pool, which keeps a
-- participant's own roster readable after the pool is archived. A pool the
-- caller may not see yields **no rows**, which is what the RLS-filtered read it
-- replaces did, so a nonexistent or foreign pool id stays a quiet empty answer
-- rather than becoming an error.
--
-- # SECURITY DEFINER hygiene
--
-- `search_path` is pinned and every object is schema-qualified, because a
-- definer function that resolves names through the caller's `search_path` is a
-- privilege-escalation primitive. EXECUTE is revoked from PUBLIC and granted to
-- `outhey_app` only; `outhey_analytics_ro` does not get it.
--
-- One property this file cannot grant itself: SECURITY DEFINER runs as the
-- function's OWNER, and these tables carry FORCE ROW LEVEL SECURITY, which
-- applies policies to the owner too. The definer read is therefore unfiltered
-- only when the owner is a superuser or holds BYPASSRLS. That is true of the
-- role every shipped deployment migrates as (`POSTGRES_USER`), and the guard
-- below says so out loud when it is not, rather than leaving an operator with a
-- roster that is still short and no explanation.
-- `tests/rls_warmup_pool_roster.rs` asserts the owner's bypass as a precondition
-- of its measurement, so this is checked and not assumed.
-- ---------------------------------------------------------------------------

do $$
declare
    ok boolean;
begin
    select rolsuper or rolbypassrls into ok from pg_roles where rolname = current_user;
    if not coalesce(ok, false) then
        raise warning 'outhey: % owns the warmup roster functions but neither bypasses '
                      'row-level security nor is a superuser. These tables FORCE row-level '
                      'security, which applies to their owner, so an instance-scoped pool''s '
                      'roster will still be filtered to one workspace and warmup pairing will '
                      'report "no_eligible_partners". See docs/self-host/roles.md.',
                      current_user;
    end if;
end
$$;

-- --- the roster a pool participant may see ----------------------------------

create or replace function tp_warmup_pool_roster(p_pool uuid, p_workspace uuid)
returns table (
    id                  uuid,
    mailbox_id          uuid,
    same_workspace      boolean,
    state               text,
    receive_cap_per_day integer,
    received_today      integer,
    esp                 text,
    email               text,
    sending_domain      text
)
language plpgsql
stable
security definer
set search_path = pg_catalog, public
as $$
begin
    if p_workspace is null or p_workspace is distinct from tp_current_workspace() then
        raise exception 'tp_warmup_pool_roster: p_workspace (%) must be the connection''s '
                        'own workspace (%)', p_workspace, tp_current_workspace()
            using errcode = 'insufficient_privilege';
    end if;

    -- A pool this workspace may not see reads as an empty roster, which is
    -- exactly what the RLS-filtered statement this replaces returned for one.
    if not tp_warmup_pool_visible(p_pool, p_workspace) then
        return;
    end if;

    return query
    select m.id,
           m.mailbox_id,
           m.workspace_id = p_workspace as same_workspace,
           m.state,
           m.receive_cap_per_day,
           m.received_today,
           m.esp,
           case when m.workspace_id = p_workspace then mb.email end,
           case when m.workspace_id = p_workspace then m.sending_domain end
      from public.warmup_pool_member m
      join public.mailbox mb on mb.id = m.mailbox_id
     where m.pool_id = p_pool
       and m.left_at is null
       and m.state = 'active'
       and mb.deleted_at is null
       and mb.status = 'active'
     order by m.mailbox_id;
end
$$;

-- --- the facts the pairing planner needs, and nothing else ------------------

create or replace function tp_warmup_pool_pairing_candidates(p_pool uuid, p_workspace uuid)
returns table (
    mailbox_id       uuid,
    workspace_id     uuid,
    esp              text,
    sending_domain   text,
    receive_headroom integer
)
language plpgsql
stable
security definer
set search_path = pg_catalog, public
as $$
begin
    if p_workspace is null or p_workspace is distinct from tp_current_workspace() then
        raise exception 'tp_warmup_pool_pairing_candidates: p_workspace (%) must be the '
                        'connection''s own workspace (%)', p_workspace, tp_current_workspace()
            using errcode = 'insufficient_privilege';
    end if;

    if not tp_warmup_pool_visible(p_pool, p_workspace) then
        return;
    end if;

    return query
    select m.mailbox_id,
           m.workspace_id,
           m.esp,
           coalesce(m.sending_domain, split_part(mb.email, '@', 2)),
           greatest(m.receive_cap_per_day - m.received_today, 0)
      from public.warmup_pool_member m
      join public.mailbox mb on mb.id = m.mailbox_id
     where m.pool_id = p_pool
       and m.left_at is null
       and m.state = 'active'
       and mb.deleted_at is null
       and mb.status = 'active'
     order by m.mailbox_id;
end
$$;

-- --- the composition widget's three counts ----------------------------------

create or replace function tp_warmup_pool_composition(p_pool uuid, p_workspace uuid)
returns table (
    participants bigint,
    providers    bigint,
    domains      bigint
)
language plpgsql
stable
security definer
set search_path = pg_catalog, public
as $$
begin
    if p_workspace is null or p_workspace is distinct from tp_current_workspace() then
        raise exception 'tp_warmup_pool_composition: p_workspace (%) must be the '
                        'connection''s own workspace (%)', p_workspace, tp_current_workspace()
            using errcode = 'insufficient_privilege';
    end if;

    -- One row of zeros rather than no row: `count(*)` over an unreadable pool
    -- has always answered 0, and the caller reads exactly one row.
    if not tp_warmup_pool_visible(p_pool, p_workspace) then
        return query select 0::bigint, 0::bigint, 0::bigint;
        return;
    end if;

    return query
    select count(*),
           count(distinct m.esp),
           count(distinct m.sending_domain)
      from public.warmup_pool_member m
     where m.pool_id = p_pool
       and m.left_at is null
       and m.state = 'active';
end
$$;

-- --- who may see a pool at all ----------------------------------------------
-- Declared last, defined first in reading order only because the three above
-- are the point. `create or replace function` does not resolve bodies at
-- creation time, so the order of these statements does not matter to
-- PostgreSQL; it matters to a reviewer, who should read the three column sets
-- before the predicate they share.

create or replace function tp_warmup_pool_visible(p_pool uuid, p_workspace uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
    select exists (
        select 1
          from public.warmup_pool p
         where p.id = p_pool
           and (
                p.workspace_id = p_workspace
             or (p.scope = 'instance' and p.archived_at is null)
             or exists (
                    select 1
                      from public.warmup_pool_member m
                     where m.pool_id = p.id
                       and m.workspace_id = p_workspace
                       and m.left_at is null
                )
           )
    )
$$;

revoke execute on function
    tp_warmup_pool_roster(uuid, uuid),
    tp_warmup_pool_pairing_candidates(uuid, uuid),
    tp_warmup_pool_composition(uuid, uuid),
    tp_warmup_pool_visible(uuid, uuid)
    from public;

-- `tp_warmup_pool_visible` is deliberately NOT granted. The three functions
-- above call it while already running as their owner, so the grant would only
-- widen what application code can ask directly.
grant execute on function
    tp_warmup_pool_roster(uuid, uuid),
    tp_warmup_pool_pairing_candidates(uuid, uuid),
    tp_warmup_pool_composition(uuid, uuid)
    to outhey_app;

comment on function tp_warmup_pool_roster(uuid, uuid) is
    'The roster of a warmup pool as one workspace may see it: another tenant''s member row '
    'is present (the pool composition is the feature) but carries no address and no sending '
    'domain. Cross-tenant by construction; the redaction is here rather than in the caller.';
comment on function tp_warmup_pool_pairing_candidates(uuid, uuid) is
    'The pairing planner''s view of a warmup pool: mailbox, workspace, ESP, sending domain '
    'and receive headroom. Never an address — the domain fallback that used to split the '
    'address in Rust is done here instead.';
comment on function tp_warmup_pool_composition(uuid, uuid) is
    'Participants, distinct ESPs and distinct sending domains in a warmup pool, for the '
    'composition widget. Counts, not values.';
comment on function tp_warmup_pool_visible(uuid, uuid) is
    'Whether a workspace may see a warmup pool at all: it owns it, the pool is '
    'instance-scoped and not archived, or it is a live member. Mirrors warmup_pool_tenant '
    'plus the participant arm, for the definer functions that cannot rely on that policy.';
