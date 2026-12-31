-- `scheduled_send.defer_reason = 'admission_held'` — the term the send path had
-- no word for.
--
-- `tp_app::services::sending::admit` is the per-lead admission ladder. Three of
-- its `held` rungs — `risky_unverified`, `no_timezone` and
-- `company_cap_reached` — are recoverable by definition: re-verification, an
-- enrichment write, or simply tomorrow turns each of them back into a send.
-- A held lead's outbox row therefore has to survive as `deferred`, because
-- `skipped` is terminal and the lead's step pointer has already advanced past
-- that step; skipping would drop the message for good.
--
-- Deferring needs a reason, and every value 0111 permitted names a *limit*:
-- a mailbox's day, a campaign's day, a window, a gap, a provider's backoff.
-- Admission is not a limit. Recording a company cap as 'campaign_daily_limit'
-- — the closest existing term — would answer "which limit held this send" with
-- a ceiling that is not the one that held it, and the sends list is exactly
-- where an operator goes to find out.
--
-- One value rather than four, because the reason vocabulary that distinguishes
-- them already exists: `campaign_lead_admission.reason` is a closed catalogue
-- (0108) and the Audience screen's held bucket is grouped by it. The send path
-- writes both, so the row says "admission held this" and the admission row says
-- which rung. Adding `risky_unverified`, `no_timezone` and `company_cap_reached`
-- here as well would be the same catalogue in two tables, free to disagree.
--
-- 0111's check is an unnamed inline constraint, so it is dropped by looking it
-- up rather than by guessing PostgreSQL's generated name — the same shape
-- 0183 used on `bounce`. Widening a check accepts every row already stored, so
-- nothing is rewritten and no backfill is needed.
--
-- The cost, stated plainly: `add constraint … check` validates existing rows
-- under ACCESS EXCLUSIVE, and `scheduled_send` is the highest-churn table in
-- its slice. On a large outbox this migration blocks writes for the length of
-- one sequential scan. `not valid` plus a later `validate constraint` is the
-- usual way to avoid that, and it would buy nothing here: the `drop` above
-- already takes the same lock, and sqlx runs a migration inside one
-- transaction, so both statements hold it until commit either way.

do $$
declare
    c record;
begin
    for c in
        select conname
          from pg_constraint
         where conrelid = 'scheduled_send'::regclass
           and contype = 'c'
           and pg_get_constraintdef(oid) like '%defer_reason%'
    loop
        execute format('alter table scheduled_send drop constraint %I', c.conname);
    end loop;
end
$$;

alter table scheduled_send add constraint scheduled_send_defer_reason_chk check (
    defer_reason is null or defer_reason in
        ('mailbox_unavailable','mailbox_daily_limit','campaign_daily_limit',
         'workspace_daily_limit','send_window','provider_backoff','warmup_reserve',
         'thread_continuity','out_of_office','domain_circuit_breaker','rate_gap',
         'admission_held'));

comment on column scheduled_send.defer_reason is
    'Which term pushed this send out. Every value but ''admission_held'' names a limit; '
    '''admission_held'' means the per-lead admission ladder held the lead, and '
    'campaign_lead_admission.reason for (campaign_id, lead_id, step) says which rung.';
