-- `lead_label.tier` — the column two live call sites already read, and no migration ever created.
--
-- `classification_tier_guard()` (0121_classification.sql:76) runs
-- `select tier into lbl_tier from lead_label where id = new.label_id;` and
-- `tp-app/src/jobs/inbox_classify.rs:211` selects the classifier's candidate set with
-- `select id from lead_label where workspace_id = $1 and tier = 1`. Neither could ever have
-- worked: 0093_lead_label_custom_field.sql created `lead_label` with twelve columns and no
-- `tier`, and the only later statements touching the table are the RLS `alter`s in 0099.
--
-- Nothing caught it because a PL/pgSQL body is parsed but **not name-resolved** at `CREATE`, so
-- 0121 applies cleanly on an empty database and the guard fails on *first fire* with
-- `column "tier" does not exist` (SQLSTATE 42703) — aborting the very classification write it
-- was written to police. The classifier query fails the same way, on the first classified reply
-- in any workspace.
--
-- The concept is load-bearing, not vestigial: `'tier_two_label'` is an `abstain_reason` in
-- 0121:25, the two-tier split is specified in docs/spec/design-ux-flows.md §2.9.7 and
-- docs/spec/ux/flow-inbox.md §3.1, and docs/spec/schema/50-messaging.md:1353 names
-- `lead_label.tier` explicitly as "cross-slice" — an owner boundary that dropped the column on
-- the floor. So the column is added rather than the guard deleted.
--
-- **Why generated rather than a plain column with a default and a backfill.** Tier is not an
-- independent fact; it is a function of which built-in a label is. Tier 2 is exactly the four
-- world-facts of §2.9.7 — `Meeting booked`, `Meeting held`, `Won`, `Lost` — which are
-- `system_key in ('meeting_booked','meeting_completed','won','lost')`. The other five built-ins
-- and every workspace custom label (`system_key is null`) are tier 1 and classifiable, which is
-- what §2.9.7's "plus workspace custom labels with descriptions the classifier reads" says.
--
-- A plain `smallint not null default 1` would need a backfill for today's rows *and* would
-- silently re-break tomorrow's: `repo::lead_label::create` inserts an explicit column list that
-- does not mention `tier`, so the first code that seeds the nine built-ins would file
-- `meeting_booked` as tier 1 and the guard would wave through the exact write it exists to
-- refuse — a silent failure, and worse than the loud one being fixed here. Deriving the value
-- makes that unrepresentable and needs no change to any insert. It also makes the backfill
-- automatic and exact: `stored` rewrites the table, so every existing row, built-in or custom,
-- is classified by the same expression that will classify every future one.
--
-- The cost, stated plainly: a workspace cannot mark one of *its own* custom labels tier 2. That
-- is the specified behaviour today (tier 2 is a closed set of four; §2.9.7 and flow-inbox.md
-- §3.1 both enumerate it), and if a later work package wants operator-defined world-facts it
-- becomes a plain column plus a `check` and a backfill from this same expression.
--
-- No `check (tier in (1,2))` and no index: `generated always` already makes 1 and 2 the only
-- reachable values, and a workspace holds tens of labels, so `lead_label_workspace_idx` covers
-- the classifier's read.
alter table lead_label
    add column tier smallint not null
        generated always as (
            -- `system_key is null` (every custom label) makes the `in` null, so the `else` arm
            -- takes it: custom labels are tier 1 and classifiable, per §2.9.7. The casts are
            -- explicit because a generated expression must be assignment-castable to the
            -- column type, and this migration cannot be rehearsed against a database here.
            case
                when system_key in ('meeting_booked', 'meeting_completed', 'won', 'lost')
                    then 2::smallint
                else 1::smallint
            end
        ) stored;

comment on column lead_label.tier is
    'Tier 1 = the classifier may set it. Tier 2 = a fact about the world (Meeting booked, '
    'Meeting held, Won, Lost) that only a human or a calendar integration sets; '
    'classification_tier_guard() refuses a model or deterministic write of one.';
