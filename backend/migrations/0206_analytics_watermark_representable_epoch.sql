-- `analytics_watermark.last_source_occurred_at` must hold a value Rust can read.
--
-- # The panic, measured
--
-- `0142_analytics_state.sql` created the column as
-- `timestamptz not null default '-infinity'`, and `repo::analytics::watermark`
-- is `insert … on conflict do update … returning last_source_occurred_at`. So
-- the *first* thing the rollup does for a workspace that has never been rolled
-- up is read `-infinity` back into a `chrono::DateTime<Utc>`.
--
-- PostgreSQL encodes `-infinity` in the binary timestamptz format as
-- `i64::MIN` microseconds. sqlx decodes a timestamptz as
-- `postgres_epoch_datetime() + Duration::microseconds(us)`, and chrono's
-- `NaiveDateTime + TimeDelta` **panics** on overflow rather than returning an
-- error. The whole stack, from a real run on a purpose-built PostgreSQL 17.10:
--
--     jobs/analytics_rollup.rs:317  the tick's per-workspace loop
--     jobs/analytics_rollup.rs:214  repo::watermark(&mut tx, workspace)
--     repo/analytics.rs:587         the `insert … returning`
--     repo/analytics.rs:487         <Watermark as FromRow>::from_row
--     sqlx-postgres/types/chrono/datetime.rs:56
--     chrono/naive/datetime/mod.rs:1636   `NaiveDateTime + TimeDelta` overflowed
--
-- That is not a scale failure and not an RLS failure. It is the ordinary path:
-- every workspace starts with no events, `AnalyticsRollupTick` is registered in
-- `backend/src/cli/worker.rs`, and the tick panics the first time it reaches a
-- workspace whose watermark is still at the default. A panic inside a tick is
-- worse than an error — `scheduler_tick.last_error` never gets written, because
-- nothing returns.
--
-- It was found while proving task #77 (every sweep visited a fixed prefix of the
-- estate) and it is a different defect: #77 is why nobody had run this tick's
-- body against a real database with a workspace in it.
--
-- # The fix, and why this value
--
-- `-infinity` is a fine SQL value and an unrepresentable Rust one. Nothing in
-- `tp-app` or `tp-api` reads this column: it is bound straight back into
-- `e.occurred_at >= $2` and `(e.occurred_at, e.id) > ($2, …)`, so any timestamp
-- older than every real event behaves identically. `0001-01-01T00:00:00Z` is
-- such a timestamp, and it is comfortably inside `chrono::DateTime<Utc>`'s
-- range (which reaches year -262143).
--
-- The `CHECK` is the part that matters. Changing the default fixes today's rows;
-- refusing the value is what stops the next person reintroducing a column the
-- application cannot decode. It is written as a strict inequality against
-- `-infinity` so it names exactly the value that panics and nothing else.

alter table analytics_watermark
    alter column last_source_occurred_at set default '0001-01-01 00:00:00+00';

update analytics_watermark
   set last_source_occurred_at = '0001-01-01 00:00:00+00'
 where last_source_occurred_at = '-infinity';

alter table analytics_watermark
    add constraint analytics_watermark_occurred_at_is_representable
    check (last_source_occurred_at > '-infinity'::timestamptz);
