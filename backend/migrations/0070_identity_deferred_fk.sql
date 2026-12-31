-- ---------------------------------------------------------------------------
-- WP-04's range carries the identity constraints that could not be written in
-- WP-02's range because their target lives in WP-03's (`job`).
-- ---------------------------------------------------------------------------
alter table resource_transfer add constraint resource_transfer_job_fkey
    foreign key (job_id) references job(id) on delete set null;

-- Slice 40 and slice 30 declared these as "the queue slice adds them" (40 §14.2,
-- 30 §9). `job` exists as of 0060, so they are added here rather than left open.
