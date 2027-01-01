//! Newtype identifiers.
//!
//! Every id in this product is a UUIDv7 **generated in Rust**, never by a
//! Postgres `default` (SPEC.md §7.26). Two reasons, both load-bearing:
//!
//! 1. An id must exist *before* the insert, so a row and the queue job that
//!    references it can be written in one transaction (design-backend.md §8.4,
//!    transactional enqueue-on-write).
//! 2. UUIDv7 sorts by creation time, so keyset pagination on `id` alone is
//!    chronological and no separate sort column is needed (design-api.md §1.3).
//!
//! Each concept gets its own type. `fn get(ws: WorkspaceId, id: LeadId)` cannot
//! be called with the arguments swapped; `fn get(ws: Uuid, id: Uuid)` can, and
//! in a multi-tenant product that particular slip leaks another workspace's
//! data. The compiler is a cheaper reviewer than a person.

use core::fmt;
use core::str::FromStr;

use uuid::Uuid;

/// A malformed identifier in text form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{value}` is not a valid {type_name}: expected a UUID")]
pub struct IdParseError {
    /// The name of the id type that rejected the value.
    pub type_name: &'static str,
    /// What was supplied. Ids are not secrets, so echoing this is safe.
    pub value: String,
}

macro_rules! define_id {
    (
        $(#[$meta:meta])*
        $name:ident, $object:literal
    ) => {
        $(#[$meta])*
        ///
        #[doc = concat!("Serialises as a bare lowercase hyphenated UUID string. The API's `object`")]
        #[doc = concat!(" discriminator for the resource this identifies is `\"", $object, "\"`.")]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
        #[serde(transparent)]
        #[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
        #[cfg_attr(feature = "sqlx", sqlx(transparent))]
        pub struct $name(Uuid);

        impl $name {
            /// The API `object` discriminator for the resource this identifies.
            pub const OBJECT: &'static str = $object;

            /// Mint a fresh identifier.
            ///
            /// UUIDv7: the high 48 bits are a Unix millisecond timestamp, so
            /// ids minted later sort after ids minted earlier.
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            /// Wrap a UUID that came from a trusted source.
            ///
            /// "Trusted" means the database, or a value this process minted.
            /// A UUID that arrived in a request path or body is *not* trusted
            /// until an authorization check has run against it — for
            /// [`WorkspaceId`] specifically, that check is the
            /// `WorkspaceScope` guard in `tp-db`, which is the only place in
            /// the codebase permitted to turn a request-supplied workspace
            /// uuid into a `WorkspaceId`.
            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// The underlying UUID, for binding into a query.
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// The Unix-millisecond timestamp encoded in a v7 id.
            ///
            /// `None` for any id that is not version 7 — a v4 id from an older
            /// row, or a fabricated one. Callers that need creation time for a
            /// decision must read the row's `created_at`; this is for logs,
            /// debugging and cheap ordering assertions.
            #[must_use]
            pub fn timestamp_ms(&self) -> Option<u64> {
                let (secs, nanos) = self.0.get_timestamp()?.to_unix();
                // `checked_div` rather than `/`: the workspace denies bare
                // integer division, and the denial is worth keeping even where
                // the divisor is a literal.
                let millis = u64::from(nanos).checked_div(1_000_000)?;
                secs.checked_mul(1_000)?.checked_add(millis)
            }

            /// Parse a textual UUID.
            pub fn parse(value: &str) -> Result<Self, IdParseError> {
                Uuid::parse_str(value).map(Self).map_err(|_| IdParseError {
                    type_name: stringify!($name),
                    value: value.to_owned(),
                })
            }
        }

        impl Default for $name {
            /// Mints a fresh id. Deliberately not the nil UUID: a "default" id
            /// that is all zeroes ends up in a database as a real row.
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                // `Uuid`'s Display is already lowercase hyphenated.
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(id: $name) -> Self {
                id.0
            }
        }
    };
}

// ── Tenancy and identity (SPEC.md §3.2) ─────────────────────────────────────
define_id!(
    /// The isolation boundary for all data.
    ///
    /// Every workspace-scoped table carries `workspace_id` and an RLS policy
    /// keyed on `tp_current_workspace()`. This type is the in-process half of
    /// that boundary.
    WorkspaceId,
    "workspace"
);
define_id!(
    /// An agency's set of sub-workspaces under one admin workspace.
    WorkspaceGroupId,
    "workspace_group"
);
define_id!(
    /// A human with a login.
    UserId,
    "user"
);
define_id!(
    /// The (user, workspace, role) join row.
    MemberId,
    "member"
);
define_id!(
    /// An opaque server-side session token row. Never a JWT.
    SessionId,
    "session"
);
define_id!(
    /// A prefix-indexed, hashed, scoped, revocable credential.
    ApiKeyId,
    "api_key"
);
define_id!(
    /// A pending workspace invitation.
    InviteId,
    "invite"
);
define_id!(
    /// One immutable record of who did what, when, from where.
    AuditLogEntryId,
    "audit_log_entry"
);

// ── Sending infrastructure ──────────────────────────────────────────────────
define_id!(
    /// One Google Workspace or Microsoft 365 tenant.
    ProviderTenantId,
    "provider_tenant"
);
define_id!(
    /// A sending domain with its DNS state and DKIM keys.
    DomainId,
    "domain"
);
define_id!(
    /// One evaluation of one record type against one domain.
    DnsCheckId,
    "dns_check"
);
define_id!(
    /// A CNAME'd host used for open pixels and link rewrites.
    TrackingDomainId,
    "tracking_domain"
);
define_id!(
    /// One connected sending/receiving address.
    ///
    /// Never called an "account" (SPEC.md §7.13).
    MailboxId,
    "mailbox"
);
define_id!(
    /// An additional send-as identity on a mailbox.
    MailboxAliasId,
    "mailbox_alias"
);
define_id!(
    /// A set of mailboxes that exchange warmup mail.
    WarmupPoolId,
    "warmup_pool"
);
define_id!(
    /// One entry in the single protection registry.
    ProtectionRuleId,
    "protection_rule"
);
define_id!(
    /// One firing of a `protection_rule`, with its evidence snapshot.
    IncidentId,
    "incident"
);

// ── Leads and data ──────────────────────────────────────────────────────────
define_id!(
    /// A person, unique per workspace by normalised email.
    LeadId,
    "lead"
);
define_id!(
    /// Static, explicit membership of leads.
    LeadListId,
    "lead_list"
);
define_id!(
    /// A saved filter tree over leads or deals.
    SegmentId,
    "segment"
);
define_id!(
    /// A workspace-defined lead attribute.
    CustomFieldId,
    "custom_field"
);
define_id!(
    /// A status with fixed interest polarity.
    LeadLabelId,
    "lead_label"
);
define_id!(
    /// Free-form grouping label on mailboxes and campaigns.
    TagId,
    "tag"
);
define_id!(
    /// One import run with its mapping and reconciliation totals.
    ImportBatchId,
    "import_batch"
);
define_id!(
    /// A configured third-party service, always operator-keyed.
    ProviderId,
    "provider"
);
define_id!(
    /// One metered call to a `provider`.
    ProviderCallId,
    "provider_call"
);
define_id!(
    /// A never-contact record. Survives lead erasure as a hash.
    SuppressionEntryId,
    "suppression_entry"
);

// ── Campaigns and sending ───────────────────────────────────────────────────
define_id!(
    /// The unit of outreach.
    CampaignId,
    "campaign"
);
define_id!(
    /// One ordered step of a campaign.
    SequenceStepId,
    "sequence_step"
);
define_id!(
    /// One A/Z variant of a step: subject + body.
    SequenceVariantId,
    "sequence_variant"
);
define_id!(
    /// A named branch within a campaign's step graph.
    TrackId,
    "track"
);
define_id!(
    /// A separate step list attached to a launched campaign.
    SubsequenceId,
    "subsequence"
);
define_id!(
    /// One day-of-week + time-window + timezone rule.
    CampaignScheduleId,
    "campaign_schedule"
);
define_id!(
    /// This lead, in this campaign, at this step.
    CampaignLeadId,
    "campaign_lead"
);

// ── WP-07 additions (campaigns, sequences, schedules, sending pipeline) ─────
// Every one of these is the primary key of a table that already exists in
// `backend/migrations/`; none is a bare `Uuid` anywhere in the code.
define_id!(
    /// One immutable snapshot of a campaign's step graph.
    ///
    /// A campaign edits a `draft` version and publishes it; the published
    /// version is what `clearance_run` binds its `content_hash` to and what an
    /// enrolled lead walks. Editing never mutates a version a lead is inside.
    SequenceVersionId,
    "sequence_version"
);
define_id!(
    /// One entry in a campaign's append-only timeline.
    CampaignEventId,
    "campaign_event"
);
define_id!(
    /// One check inside one clearance run.
    ClearanceCheckId,
    "clearance_check"
);
define_id!(
    /// The per-lead, per-step enqueue decision and its reason.
    CampaignLeadAdmissionId,
    "campaign_lead_admission"
);
define_id!(
    /// The auditable record of which A/Z variant a lead drew, and why.
    VariantAssignmentId,
    "variant_assignment"
);
define_id!(
    /// A reusable sending-window preset.
    SchedulePresetId,
    "schedule_preset"
);
define_id!(
    /// A named set of non-sending dates.
    HolidayCalendarId,
    "holiday_calendar"
);
define_id!(
    /// One evergreen refill of a campaign's audience.
    CampaignRefillRunId,
    "campaign_refill_run"
);
define_id!(
    /// The outbox row: one planned transmission from one mailbox at one instant.
    ///
    /// Carries the state machine and the compare-and-swap column that make
    /// double-sending structurally impossible (design-backend.md §9).
    ScheduledSendId,
    "scheduled_send"
);
define_id!(
    /// The immutable record of why a `scheduled_send` looked the way it did.
    SendDecisionId,
    "send_decision"
);
define_id!(
    /// The verbatim SMTP conversation for one transmission attempt.
    SmtpTranscriptId,
    "smtp_transcript"
);
define_id!(
    /// A classified delivery failure with its verbatim evidence.
    BounceId,
    "bounce"
);
define_id!(
    /// One recipient's abuse report: a person pressed "spam".
    ///
    /// Separate from [`BounceId`] because a complaint is a different fact with
    /// a different consequence. A bounce says a mailbox did not accept the
    /// message; a complaint says a person told their provider we are a spammer,
    /// and a sustained rate around 0.3% is what gets a domain blocked. There is
    /// no soft complaint and there is no retry.
    ComplaintId,
    "complaint"
);
define_id!(
    /// The campaign-level pre-launch check.
    ClearanceId,
    "clearance"
);
define_id!(
    /// The reusable campaign-level artifact.
    SequenceTemplateId,
    "sequence_template"
);

// ── Inbox and follow-through ────────────────────────────────────────────────
define_id!(
    /// A reconstructed conversation across mailboxes.
    ThreadId,
    "thread"
);
define_id!(
    /// One stored MIME message, inbound or outbound.
    MessageId,
    "message"
);
define_id!(
    /// A composed reply queued to send at a chosen time.
    ScheduledMessageId,
    "scheduled_message"
);
define_id!(
    /// A saved snippet inserted by shortcut.
    ReplyMacroId,
    "reply_macro"
);
define_id!(
    /// The classifier's output on a thread.
    ClassificationId,
    "classification"
);
define_id!(
    /// A pipeline record with stage, value and campaign attribution.
    DealId,
    "deal"
);
define_id!(
    /// An ordered set of deal stages.
    PipelineId,
    "pipeline"
);
define_id!(
    /// A human action item with owner and due date.
    TaskId,
    "task"
);
define_id!(
    /// The reusable workspace knowledge object consumed by every AI feature.
    BriefId,
    "brief"
);
define_id!(
    /// A configured AI worker with mode, guardrails and budget.
    AgentId,
    "agent"
);

// ── Platform ────────────────────────────────────────────────────────────────
define_id!(
    /// One row in the Postgres queue.
    ///
    /// Every async unit of work is a `job`: imports, exports, verification,
    /// enrichment, DNS checks, webhook deliveries, and sends.
    JobId,
    "job"
);
define_id!(
    /// One execution of an `automation`.
    AutomationRunId,
    "automation_run"
);
define_id!(
    /// One immutable domain event in the append-only log.
    EventId,
    "event"
);
define_id!(
    /// A configured outbound endpoint.
    WebhookId,
    "webhook"
);
define_id!(
    /// One delivery attempt of one event to one webhook.
    WebhookDeliveryId,
    "webhook_delivery"
);
define_id!(
    /// A no-code trigger → condition → action workflow.
    AutomationId,
    "automation"
);
define_id!(
    /// A connected third-party app. Distinct from `provider`.
    IntegrationId,
    "integration"
);
define_id!(
    /// An externally ingested intent event.
    SignalId,
    "signal"
);
define_id!(
    /// The saved output of the capacity planner.
    CapacityPlanId,
    "capacity_plan"
);
define_id!(
    /// A billing tier from the editable plan catalogue.
    PlanId,
    "plan"
);
define_id!(
    /// An uploaded or generated file.
    FileId,
    "file"
);
define_id!(
    /// An in-app notification.
    NotificationId,
    "notification"
);
define_id!(
    /// One inbox-placement test run.
    PlacementTestId,
    "placement_test"
);
define_id!(
    /// A read-only shareable report link.
    ShareLinkId,
    "share_link"
);
define_id!(
    /// One saved or scheduled analytics report.
    ReportId,
    "report"
);

// ── Inbox, agents and pipeline (added by WP-09) ─────────────────────────────
//
// Appended as a block at the end of the list rather than merged into the
// sections above, so that two packages adding ids in parallel never touch the
// same lines. Every one of these names a table that already exists in the
// schema (`0120`–`0140`) and had no newtype.
define_id!(
    /// One reassignment of a thread from one operator to another.
    ThreadAssignmentId,
    "thread_assignment"
);
define_id!(
    /// An internal note on a thread. Never sent to anyone.
    ThreadNoteId,
    "thread_note"
);
define_id!(
    /// A human's correction of a classification, which is permanent.
    ClassificationCorrectionId,
    "classification_correction"
);
define_id!(
    /// A deterministic, operator-owned rule that outranks the model.
    ClassificationRuleId,
    "classification_rule"
);
define_id!(
    /// One detected out-of-office auto-reply and what was done about it.
    OutOfOfficeId,
    "out_of_office"
);
define_id!(
    /// One reply an agent generated, whether or not it was ever sent.
    AgentDraftId,
    "agent_draft"
);
define_id!(
    /// One post-generation validator run against one draft.
    AgentGuardrailCheckId,
    "agent_guardrail_check"
);
define_id!(
    /// One line of the agent's audit log.
    AgentActionId,
    "agent_action"
);
define_id!(
    /// A live stop on agent sending, per agent or workspace-wide.
    AgentKillSwitchId,
    "agent_kill_switch"
);
define_id!(
    /// Autonomy earned (or granted) for one agent on one label.
    AgentAutonomyGrantId,
    "agent_autonomy_grant"
);
define_id!(
    /// One column of a pipeline.
    PipelineStageId,
    "pipeline_stage"
);
define_id!(
    /// One interval a deal spent in one stage.
    DealStageHistoryId,
    "deal_stage_history"
);

// ── AI personalisation (WP-11) ──────────────────────────────────────────────
define_id!(
    /// A named per-lead generation prompt that writes one custom field.
    ///
    /// The prompt is the mutable head; its behaviour lives entirely in the
    /// immutable [`AiPromptVersionId`] it points at.
    AiPromptId,
    "ai_prompt"
);
define_id!(
    /// One immutable revision of a prompt: template, model, params, validators.
    ///
    /// Never updated after insert except `retired_at`. That is what makes a run
    /// that produced ten thousand lines recoverable exactly as it was.
    AiPromptVersionId,
    "ai_prompt_version"
);
define_id!(
    /// One prompt version applied to one lead, with its cost and review state.
    AiGenerationId,
    "ai_generation"
);

/// The id carried on every HTTP request and propagated into logs, the audit
/// log, and any job the request enqueues.
///
/// Separate from [`JobId`] and friends because it never becomes a primary key:
/// it is a correlation handle. It is the value echoed in the `X-Request-Id`
/// header and in the `request_id` member of every RFC 9457 problem document
/// (design-api.md §1.11), which is the one string an operator needs to find the
/// exact log line for a failure.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct RequestId(Uuid);

impl RequestId {
    /// Mint a fresh request id.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Wrap a UUID supplied by a client in `X-Request-Id`.
    ///
    /// Client-supplied ids are accepted (design-api.md §1.12) because a caller
    /// correlating its own logs with ours is worth more than a guaranteed-unique
    /// id. The value is a UUID or it is discarded, so it cannot be used to
    /// inject arbitrary text into a log line.
    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// The underlying UUID.
    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for RequestId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({})", self.0)
    }
}

impl FromStr for RequestId {
    type Err = IdParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value).map(Self).map_err(|_| IdParseError {
            type_name: "RequestId",
            value: value.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_version_7_and_sort_by_creation_order() {
        let first = LeadId::new();
        let second = LeadId::new();
        assert_eq!(first.as_uuid().get_version_num(), 7);
        // v7's timestamp is in the high bits, so byte order is time order.
        assert!(first < second || first.timestamp_ms() == second.timestamp_ms());
    }

    #[test]
    fn timestamp_is_recoverable_and_recent() {
        let id = CampaignId::new();
        let ms = id.timestamp_ms().expect("v7 ids carry a timestamp");
        // 2020-01-01 in ms. Any plausible clock is above this.
        assert!(ms > 1_577_836_800_000);
    }

    #[test]
    fn display_round_trips_through_parse() {
        let id = MailboxId::new();
        let text = id.to_string();
        assert_eq!(text.len(), 36);
        assert_eq!(text, text.to_lowercase());
        assert_eq!(MailboxId::parse(&text).expect("round trip"), id);
        assert_eq!(text.parse::<MailboxId>().expect("round trip"), id);
    }

    #[test]
    fn parse_rejects_junk_and_names_the_type() {
        let err = WorkspaceId::parse("not-a-uuid").expect_err("must reject");
        assert_eq!(err.type_name, "WorkspaceId");
        assert!(err.to_string().contains("WorkspaceId"));
    }

    #[test]
    fn serde_is_a_bare_string_not_a_wrapper_object() {
        let id = ThreadId::new();
        let json = serde_json::to_string(&id).expect("serialises");
        assert_eq!(json, format!("\"{id}\""));
        let back: ThreadId = serde_json::from_str(&json).expect("deserialises");
        assert_eq!(back, id);
    }

    #[test]
    fn distinct_types_do_not_interchange() {
        // This is the whole point of the newtypes. The assertion that matters
        // is the one the compiler makes: `let _: LeadId = CampaignId::new();`
        // does not compile. What we can check at runtime is that the object
        // discriminators differ, which is what the API returns.
        assert_eq!(LeadId::OBJECT, "lead");
        assert_eq!(CampaignId::OBJECT, "campaign");
        assert_ne!(LeadId::OBJECT, CampaignId::OBJECT);
    }

    #[test]
    fn debug_names_the_type() {
        let id = JobId::from_uuid(Uuid::nil());
        assert_eq!(
            format!("{id:?}"),
            "JobId(00000000-0000-0000-0000-000000000000)"
        );
    }

    #[test]
    fn a_non_v7_uuid_has_no_timestamp() {
        let id = JobId::from_uuid(Uuid::nil());
        assert_eq!(id.timestamp_ms(), None);
    }

    #[test]
    fn request_ids_round_trip() {
        let id = RequestId::new();
        assert_eq!(id.to_string().parse::<RequestId>().expect("round trip"), id);
        assert!("nope".parse::<RequestId>().is_err());
    }
}
