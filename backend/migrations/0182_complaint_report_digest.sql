-- Complaint ingestion idempotency, and the unattributed complaint.
--
-- `complaint_dedupe_uidx` (0114) is `(send_attempt_id, feedback_type) where send_attempt_id is
-- not null`. It covers the attributed case and nothing else. But most feedback loops redact the
-- recipient and the original headers, so the *majority* of real complaints arrive with no
-- send_attempt to key on — and those are exactly the rows a retried job would duplicate.
--
-- An unattributable complaint still counts toward the rate that gets a domain blocked, so
-- dropping it is not an option. What it needs is an identity of its own, and the only thing a
-- redacted report reliably carries is its own bytes. `report_sha256` is the sha256 of the
-- verbatim `message/feedback-report` part; two deliveries of one report share it, two genuinely
-- distinct reports do not.
--
-- Nullable, because rows written before this migration have no digest and backfilling one would
-- be inventing evidence.

alter table complaint
    add column if not exists report_sha256 bytea
        check (report_sha256 is null or octet_length(report_sha256) = 32);

-- The idempotency key for the unattributed path. Partial on `send_attempt_id is null` so it
-- never fights `complaint_dedupe_uidx`: an attributed report is deduplicated by its attempt,
-- an unattributed one by its bytes, and neither index can refuse a row the other owns.
create unique index if not exists complaint_report_digest_uidx
    on complaint (workspace_id, report_sha256)
    where report_sha256 is not null and send_attempt_id is null;

-- `Incidents:` (RFC 5965 §3.1). A batched feedback loop reports 40 complaints as one message,
-- and counting that as one understates the rate by a factor of 40 — on the one signal where
-- understating the rate means the domain is already burnt by the time the rule fires.
--
-- Default 1 so every existing row keeps meaning exactly what it meant.
alter table complaint
    add column if not exists incidents int not null default 1
        check (incidents >= 1);

comment on column complaint.report_sha256 is
    'sha256 of the verbatim message/feedback-report part; the idempotency key for a redacted report that has no send_attempt to key on.';
comment on column complaint.incidents is
    'RFC 5965 Incidents: how many complaints this one report stands for. Always >= 1.';
