//! One stuck row must never stop the queue.
//!
//! A worker that dies leaves its job `running`, and the scheduler enqueues the
//! same work again in the meantime. Two unique indexes then stand in the way:
//! `job_dedupe_idx` refuses a second queued row for one `dedupe_key`, and
//! `job_running_lock_idx` refuses a second running row for one `lock_key`. Each
//! test sets up one of these twins and checks that the rest of the queue moves.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use chrono::{DateTime, TimeDelta, Utc};
use tp_app::AppCtx;
use tp_db::queue::{Enqueue, Finalize, JobFailure, JobRow, WorkerId, claim, enqueue, finalize};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::JobId;

/// A job kind, lock and dedupe key that no other test in the database uses.
struct Subject {
    ctx: AppCtx,
    kind: String,
    key: String,
}

impl Subject {
    fn new() -> Self {
        let tag = uuid::Uuid::now_v7().simple().to_string();
        Self {
            ctx: common::TestCtx::on(common::require_database_url())
                .with_system_clock()
                .build(),
            kind: format!("recovery.t{tag}"),
            key: format!("recovery:{tag}"),
        }
    }

    /// Enqueue a job that shares this subject's lock and dedupe key.
    async fn put(&self, run_at: DateTime<Utc>) -> JobId {
        let job = Enqueue::new(&self.kind, run_at)
            .locked_on(&self.key)
            .deduped_on(&self.key);
        self.insert(&job).await
    }

    /// Enqueue a job of the same kind that shares no key with anything.
    async fn put_unrelated(&self, run_at: DateTime<Utc>) -> JobId {
        self.insert(&Enqueue::new(&self.kind, run_at)).await
    }

    async fn insert(&self, job: &Enqueue) -> JobId {
        let mut conn = WorkspaceScope::system()
            .acquire(self.ctx.pool())
            .await
            .expect("a connection");
        enqueue::enqueue(&mut *conn, job)
            .await
            .expect("the job is enqueued")
            .id
    }

    async fn claim(&self, worker: WorkerId, now: DateTime<Utc>) -> Vec<JobRow> {
        claim::claim(
            self.ctx.pool(),
            worker,
            10,
            std::slice::from_ref(&self.kind),
            now,
        )
        .await
        .expect("the claim succeeds")
    }

    /// Reap as a build that can requeue every kind in the table, so that this
    /// instance-wide pass never quarantines a row of another test.
    async fn reap(&self, now: DateTime<Utc>) -> tp_db::queue::ReaperReport {
        let mut conn = WorkspaceScope::system()
            .acquire(self.ctx.pool())
            .await
            .expect("a connection");
        let kinds: Vec<String> = sqlx::query_scalar("select distinct kind from job")
            .fetch_all(&mut *conn)
            .await
            .expect("the kinds are read");
        drop(conn);
        tp_db::queue::reap(self.ctx.pool(), now, &kinds)
            .await
            .expect("the reaper pass succeeds")
    }

    async fn status(&self, id: JobId) -> String {
        let mut conn = WorkspaceScope::system()
            .acquire(self.ctx.pool())
            .await
            .expect("a connection");
        sqlx::query_scalar("select status::text from job where id = $1")
            .bind(id.as_uuid())
            .fetch_one(&mut *conn)
            .await
            .expect("the job exists")
    }

    async fn run_at(&self, id: JobId) -> DateTime<Utc> {
        let mut conn = WorkspaceScope::system()
            .acquire(self.ctx.pool())
            .await
            .expect("a connection");
        sqlx::query_scalar("select run_at from job where id = $1")
            .bind(id.as_uuid())
            .fetch_one(&mut *conn)
            .await
            .expect("the job exists")
    }

    async fn clean_up(&self) {
        let mut conn = WorkspaceScope::system()
            .acquire(self.ctx.pool())
            .await
            .expect("a connection");
        sqlx::query("delete from queue_lock where lock_key = $1")
            .bind(&self.key)
            .execute(&mut *conn)
            .await
            .expect("the lock is removed");
        sqlx::query("delete from job where kind = $1")
            .bind(&self.kind)
            .execute(&mut *conn)
            .await
            .expect("the jobs are removed");
    }
}

/// An hour ago, so every lease the test takes at this instant has expired.
fn long_ago() -> DateTime<Utc> {
    Utc::now() - TimeDelta::hours(1)
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn a_dead_holder_does_not_stop_the_claim_of_other_jobs() {
    let subject = Subject::new();
    let dead = subject.put(long_ago()).await;
    assert_eq!(subject.claim(WorkerId::new(), long_ago()).await.len(), 1);

    let twin = subject.put(long_ago()).await;
    let other = subject.put_unrelated(long_ago()).await;

    let claimed = subject.claim(WorkerId::new(), Utc::now()).await;
    let ids: Vec<JobId> = claimed.iter().map(|job| job.id).collect();
    assert_eq!(ids, vec![other], "only the unrelated job can run");
    assert_eq!(subject.status(dead).await, "running");
    assert_eq!(subject.status(twin).await, "queued");

    subject.clean_up().await;
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn the_reaper_hands_a_dead_job_to_its_queued_twin() {
    let subject = Subject::new();
    let dead = subject.put(long_ago()).await;
    assert_eq!(subject.claim(WorkerId::new(), long_ago()).await.len(), 1);
    let now = Utc::now();
    let twin = subject.put(now + TimeDelta::hours(2)).await;

    subject.reap(now).await;

    assert_eq!(subject.status(dead).await, "cancelled");
    assert_eq!(subject.status(twin).await, "queued");
    assert!(
        subject.run_at(twin).await <= now + TimeDelta::seconds(1),
        "the twin takes over the work that is already due"
    );
    let claimed = subject.claim(WorkerId::new(), Utc::now()).await;
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, twin);

    subject.clean_up().await;
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn the_reaper_requeues_a_dead_job_without_a_twin() {
    let subject = Subject::new();
    let dead = subject.put(long_ago()).await;
    assert_eq!(subject.claim(WorkerId::new(), long_ago()).await.len(), 1);

    subject.reap(Utc::now()).await;

    assert_eq!(subject.status(dead).await, "queued");
    subject.clean_up().await;
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn a_failed_attempt_yields_to_its_queued_twin() {
    let subject = Subject::new();
    let worker = WorkerId::new();
    let now = Utc::now();
    let first = subject.put(now).await;
    let claimed = subject.claim(worker, now).await;
    assert_eq!(claimed.len(), 1);
    let twin = subject.put(now + TimeDelta::hours(2)).await;

    let retry_at = now + TimeDelta::minutes(5);
    let written = finalize(
        subject.ctx.pool(),
        &claimed[0],
        worker,
        &Finalize::Retry {
            run_at: retry_at,
            error: JobFailure::retryable("imap_timeout", "the server did not answer"),
        },
        now,
    )
    .await
    .expect("the retry is recorded");

    assert!(written, "the worker still holds the lease");
    assert_eq!(subject.status(first).await, "cancelled");
    assert_eq!(subject.status(twin).await, "queued");
    assert_eq!(
        subject.run_at(twin).await.timestamp_millis(),
        retry_at.timestamp_millis()
    );
    subject.clean_up().await;
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn a_snooze_without_a_twin_gives_the_attempt_back() {
    let subject = Subject::new();
    let worker = WorkerId::new();
    let now = Utc::now();
    let id = subject.put(now).await;
    let claimed = subject.claim(worker, now).await;
    assert_eq!(claimed[0].attempts, 1);

    let snooze = |job: JobRow, run_at| {
        let pool = subject.ctx.pool().clone();
        async move {
            finalize(
                &pool,
                &job,
                worker,
                &Finalize::Snooze {
                    run_at,
                    reason: JobFailure::retryable("quiet_hours", "outside the window"),
                },
                now,
            )
            .await
            .expect("the snooze is recorded")
        }
    };
    assert!(snooze(claimed[0].clone(), now).await);
    assert_eq!(subject.status(id).await, "queued");

    let again = subject.claim(worker, now).await;
    assert_eq!(again[0].attempts, 1, "a snooze costs no attempt");
    assert_eq!(again[0].snoozes, 1);
    subject.clean_up().await;
}
