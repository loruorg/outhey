-- Retention deletes events and keeps their daily numbers. `kept_through` is the last day that
-- holds such numbers, and `counted_from` is the first moment whose events can be counted
-- again. Both are necessary, because a day starts at another moment in each time zone.
alter table analytics_rollup_state
    add column kept_through date,
    add column counted_from timestamptz;
