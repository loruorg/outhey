//! `ApiError` → RFC 9457 `application/problem+json`, and the code catalogue.
//!
//! # Why RFC 9457 and not a bespoke envelope
//!
//! It is the IETF standard that supersedes RFC 7807; generated clients and API
//! gateways already understand it; its `type` member gives each failure a
//! stable dereferenceable identity that survives copy changes; and its
//! extension mechanism carries machine-readable field errors without inventing
//! a parallel schema. A custom `{error: {...}}` envelope would have to reinvent
//! all four of `type`/`title`/`status`/`detail` and would still need
//! documenting (design-api.md §1.11).
//!
//! # The three extension members, and only these three
//!
//! | Member | Meaning |
//! |---|---|
//! | `code` | Stable `snake_case` identifier. **Never changes once shipped.** Clients branch on this, not on `title` or `status`. Always the last path segment of `type`. |
//! | `request_id` | Mirrors the `X-Request-Id` response header. On every response. |
//! | `errors` | Per-field detail, keyed by RFC 6901 JSON Pointer. Absent when the failure is not field-shaped. |
//!
//! `rate_limited` additionally carries `policy` and `scope`, which design-api.md
//! §3.2 permits on that one problem type.
//!
//! # `type` is a relative reference
//!
//! `/problems/validation_failed`, served by the instance itself. A self-hosted
//! install must not need to reach a vendor domain to explain an error, and no
//! product domain is committed. RFC 9457 §3.1 permits relative references
//! explicitly.
//!
//! # What never appears in `detail`
//!
//! A SQL error, a file path, a provider credential, a stack frame. `DbError`
//! maps to a fixed `"An internal error occurred."` and the real error is logged
//! against the request id. That is not politeness; a database error message
//! names columns and values.

use std::collections::BTreeMap;

use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use tp_domain::error::{DomainError, FieldError};

use crate::context;

/// Every error code this API can return.
///
/// Generated from one table so `code`, `status` and `title` cannot drift apart,
/// and so `cargo xtask errors` can emit `docs/api/errors.md` from the same
/// source — which is what keeps every `type` URI pointing at a page that exists.
macro_rules! error_catalogue {
    ($( $(#[$doc:meta])* $variant:ident => ($code:literal, $status:ident, $title:literal) ),+ $(,)?) => {
        /// A stable, machine-readable failure identifier.
        ///
        /// Codes never change once shipped. Adding one is additive; renaming
        /// one is a breaking change to every client that branches on it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum ErrorCode {
            $( $(#[$doc])* $variant, )+
        }

        impl ErrorCode {
            /// The whole catalogue, for the documentation generator and for the
            /// test that asserts the codes are unique.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];

            /// The `code` member, and the last segment of `type`.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $( Self::$variant => $code, )+ }
            }

            /// The HTTP status this code is always returned with.
            #[must_use]
            pub const fn status(self) -> StatusCode {
                match self { $( Self::$variant => StatusCode::$status, )+ }
            }

            /// A fixed human-readable summary. Safe to log; never interpolated
            /// with user data.
            #[must_use]
            pub const fn title(self) -> &'static str {
                match self { $( Self::$variant => $title, )+ }
            }

            /// Look a code up by name — how `/problems/{code}` resolves.
            #[must_use]
            pub fn parse(name: &str) -> Option<Self> {
                match name { $( $code => Some(Self::$variant), )+ _ => None }
            }
        }
    };
}

error_catalogue! {
    // ── 400 ─────────────────────────────────────────────────────────────────
    /// Body is not valid JSON.
    MalformedJson => ("malformed_json", BAD_REQUEST, "The request body is not valid JSON"),
    /// An unrecognised query parameter was supplied. A silently ignored
    /// `stauts=active` is a data-loss bug, so unknown parameters are rejected.
    UnknownQueryParameter => ("unknown_query_parameter", BAD_REQUEST, "Unknown query parameter"),
    /// Two parameters that mean the same thing were both supplied.
    ConflictingParameters => ("conflicting_parameters", BAD_REQUEST, "Conflicting parameters"),
    /// `limit` outside 1–200.
    LimitOutOfRange => ("limit_out_of_range", BAD_REQUEST, "The limit parameter is out of range"),
    /// The cursor's MAC did not verify.
    CursorInvalid => ("cursor_invalid", BAD_REQUEST, "The cursor is not valid"),
    /// Filters or ordering changed mid-pagination.
    CursorMismatch => ("cursor_mismatch", BAD_REQUEST, "The cursor does not match this query"),
    /// Unknown `expand` path.
    InvalidExpand => ("invalid_expand", BAD_REQUEST, "Unknown expand path"),
    /// Unknown value for a request enum. Permissive reads, strict writes.
    InvalidEnumValue => ("invalid_enum_value", BAD_REQUEST, "Unknown enum value"),
    /// Both a session cookie and a bearer token were sent.
    AmbiguousCredentials => ("ambiguous_credentials", BAD_REQUEST, "Two credentials were presented"),
    /// A group-scoped key was used without `X-Workspace-Id`.
    WorkspaceRequired => ("workspace_required", BAD_REQUEST, "A workspace must be selected"),
    /// A gzip-encoded request body expanded beyond 20× its compressed size.
    DecompressionBomb => ("decompression_bomb", BAD_REQUEST, "The compressed body expands too far"),
    /// A signed callback whose signature header was absent, malformed, or did
    /// not verify. **400, not 401** — the caller is a payment processor
    /// redelivering on a schedule, and 401 invites it to retry a body whose
    /// digest will never start matching. 400 says "do not send this again".
    SignatureInvalid => ("signature_invalid", BAD_REQUEST, "The signature did not verify"),
    /// A callback that verified, but whose body is not a delivery this
    /// instance can act on — a missing identifier, or a store this instance
    /// does not bill for. Also permanent, so also 400.
    WebhookPayloadInvalid => ("webhook_payload_invalid", BAD_REQUEST, "The webhook payload is not usable"),

    // ── 401 ─────────────────────────────────────────────────────────────────
    /// No credential presented.
    Unauthenticated => ("unauthenticated", UNAUTHORIZED, "Authentication is required"),
    /// Bad email or password. Identical for an unknown account, in the same
    /// time envelope — the response must not confirm that an account exists.
    InvalidCredentials => ("invalid_credentials", UNAUTHORIZED, "Those credentials are not valid"),
    /// Unknown, malformed, expired or revoked API key.
    InvalidApiKey => ("invalid_api_key", UNAUTHORIZED, "That API key is not valid"),
    /// A non-`Bearer` `Authorization` header.
    InvalidAuthScheme => ("invalid_auth_scheme", UNAUTHORIZED, "Unsupported authorization scheme"),
    /// Key presented from outside its IP allowlist.
    IpNotAllowed => ("ip_not_allowed", UNAUTHORIZED, "That key may not be used from this address"),
    /// The session has expired.
    SessionExpired => ("session_expired", UNAUTHORIZED, "The session has expired"),

    // ── 402 (billing-enabled instances only) ────────────────────────────────
    /// Plan capacity exhausted.
    QuotaExceeded => ("quota_exceeded", PAYMENT_REQUIRED, "Plan capacity is exhausted"),
    /// Read-only state after the grace period.
    SubscriptionInactive => ("subscription_inactive", PAYMENT_REQUIRED, "The subscription is not active"),
    /// The import would exceed the stored-contact ceiling.
    ContactLimitReached => ("contact_limit_reached", PAYMENT_REQUIRED, "The stored-contact limit is reached"),
    /// Zero balance for a credit-consuming call.
    CreditsExhausted => ("credits_exhausted", PAYMENT_REQUIRED, "No credits remain"),

    // ── 403 ─────────────────────────────────────────────────────────────────
    /// Session role too low. The body names the required role.
    InsufficientRole => ("insufficient_role", FORBIDDEN, "Your role does not permit this"),
    /// The key lacks a scope. The body names it.
    InsufficientScope => ("insufficient_scope", FORBIDDEN, "That key is missing a required scope"),
    /// An attempt to mint a key with a scope the caller does not hold.
    ScopeEscalation => ("scope_escalation", FORBIDDEN, "A key cannot be given a scope you do not hold"),
    /// CSRF token missing or wrong.
    CsrfFailed => ("csrf_failed", FORBIDDEN, "The CSRF check failed"),
    /// A sensitive action outside the re-authentication window.
    MfaReauthRequired => ("mfa_reauth_required", FORBIDDEN, "Re-authentication is required"),
    /// `X-Workspace-Id` disagrees with a workspace-bound key.
    WorkspaceMismatch => ("workspace_mismatch", FORBIDDEN, "That key belongs to a different workspace"),
    /// An attempt to remove a complaint or unsubscribe suppression.
    UnsuppressionForbidden => ("unsuppression_forbidden", FORBIDDEN, "This suppression cannot be removed"),
    /// Password login attempted where SSO is mandated.
    SsoRequired => ("sso_required", FORBIDDEN, "Single sign-on is required"),
    /// Pending accounts can request a verification link and sign out.
    EmailVerificationRequired => ("email_verification_required", FORBIDDEN, "Verify your email address to open the workspace"),

    // ── 404 / 405 ───────────────────────────────────────────────────────────
    /// Not found — **including** a resource in another workspace. Never a 403,
    /// because a 403 confirms the resource exists.
    NotFound => ("not_found", NOT_FOUND, "Not found"),
    /// Wrong method on a real path. The `Allow` header lists the right ones.
    MethodNotAllowed => ("method_not_allowed", METHOD_NOT_ALLOWED, "That method is not allowed here"),

    // ── 409 ─────────────────────────────────────────────────────────────────
    /// A campaign of that name already exists in this workspace.
    CampaignNameTaken => ("campaign_name_taken", CONFLICT, "That campaign name is taken"),
    /// That mailbox is already connected.
    MailboxExists => ("mailbox_exists", CONFLICT, "That mailbox is already connected"),
    /// That email address is already registered.
    EmailTaken => ("email_taken", CONFLICT, "That email address is already in use"),
    /// Already a member of this workspace.
    AlreadyMember => ("already_member", CONFLICT, "Already a member of this workspace"),
    /// An invitation is already outstanding.
    InvitePending => ("invite_pending", CONFLICT, "An invitation is already pending"),
    /// Same idempotency key, different payload.
    IdempotencyKeyReuse => ("idempotency_key_reuse", CONFLICT, "That idempotency key was used for a different request"),
    /// Same idempotency key, first request still running.
    IdempotencyKeyInFlight => ("idempotency_key_in_flight", CONFLICT, "That request is still in flight"),
    /// A state machine has no such transition.
    InvalidStateTransition => ("invalid_state_transition", CONFLICT, "That state change is not possible"),
    /// Delete blocked by a dependency. The body names it.
    ResourceInUse => ("resource_in_use", CONFLICT, "Something still depends on this"),
    /// Would leave the workspace with no owner.
    LastOwner => ("last_owner", CONFLICT, "A workspace must keep at least one owner"),
    /// Removal needs `reassign_to`.
    MemberHasOwnedResources => ("member_has_owned_resources", CONFLICT, "That member still owns resources"),
    /// A `config/apply` plan hash no longer matches.
    PlanDrift => ("plan_drift", CONFLICT, "The plan no longer matches the current state"),

    // ── 410 ─────────────────────────────────────────────────────────────────
    /// A revoked share link.
    ShareRevoked => ("share_revoked", GONE, "That share link was revoked"),
    /// The token has expired.
    TokenExpired => ("token_expired", GONE, "That link has expired"),
    /// SMTP transcripts are retained for a bounded window.
    TranscriptExpired => ("transcript_expired", GONE, "That transcript is no longer retained"),
    /// The signed export URL has expired.
    ExportExpired => ("export_expired", GONE, "That export has expired"),
    /// `/setup` after the first user exists. Permanent; no code path re-enables it.
    SetupComplete => ("setup_complete", GONE, "Setup is already complete"),

    // ── 412 / 413 / 415 ─────────────────────────────────────────────────────
    /// `If-Match` did not match.
    PreconditionFailed => ("precondition_failed", PRECONDITION_FAILED, "The resource has changed since you read it"),
    /// Body over the documented cap.
    PayloadTooLarge => ("payload_too_large", PAYLOAD_TOO_LARGE, "The request body is too large"),
    /// Wrong `Content-Type`.
    UnsupportedMediaType => ("unsupported_media_type", UNSUPPORTED_MEDIA_TYPE, "Unsupported content type"),

    // ── 422 ─────────────────────────────────────────────────────────────────
    /// Generic field validation. Always carries `errors[]`.
    ValidationFailed => ("validation_failed", UNPROCESSABLE_ENTITY, "One or more fields failed validation"),
    /// A template references a field that does not exist.
    UnknownVariable => ("unknown_variable", UNPROCESSABLE_ENTITY, "Unknown variable"),
    /// An unrecognised scope name.
    UnknownScope => ("unknown_scope", UNPROCESSABLE_ENTITY, "Unknown scope"),
    /// An unrecognised webhook event type.
    UnknownEventType => ("unknown_event_type", UNPROCESSABLE_ENTITY, "Unknown event type"),
    /// An unrecognised bulk action.
    UnknownBulkAction => ("unknown_bulk_action", UNPROCESSABLE_ENTITY, "Unknown bulk action"),
    /// Clearance failed. `errors[]` lists every blocking condition.
    CampaignNotLaunchable => ("campaign_not_launchable", UNPROCESSABLE_ENTITY, "This campaign cannot be launched yet"),
    /// `ignore_warnings` named an error-severity code.
    WarningNotOverridable => ("warning_not_overridable", UNPROCESSABLE_ENTITY, "That finding cannot be overridden"),
    /// The mailbox is SMTP-only and this operation needs IMAP.
    ImapRequired => ("imap_required", UNPROCESSABLE_ENTITY, "This mailbox has no IMAP connection"),
    /// The provider rejected the credentials. Carries the protocol message.
    CredentialsRejected => ("credentials_rejected", UNPROCESSABLE_ENTITY, "The mail server rejected those credentials"),
    /// Plaintext IMAP/SMTP to a public host.
    InsecureTransportRefused => ("insecure_transport_refused", UNPROCESSABLE_ENTITY, "An unencrypted connection to a public host is refused"),
    /// The tracking host is not a subdomain of the sending domain.
    TrackingDomainNotSubdomain => ("tracking_domain_not_subdomain", UNPROCESSABLE_ENTITY, "The tracking host must be a subdomain of the sending domain"),
    /// Tracking is on but the certificate is not issued.
    TrackingDomainNotReady => ("tracking_domain_not_ready", UNPROCESSABLE_ENTITY, "That tracking domain is not ready"),
    /// The bulk-sender threshold is reached with the unsubscribe header off.
    UnsubscribeHeaderRequired => ("unsubscribe_header_required", UNPROCESSABLE_ENTITY, "A List-Unsubscribe header is required at this volume"),
    /// The 27th variant on a step.
    VariantLimitReached => ("variant_limit_reached", UNPROCESSABLE_ENTITY, "A step may have at most 26 variants"),
    /// The filter tree exceeds its depth or condition bounds.
    FilterTooComplex => ("filter_too_complex", UNPROCESSABLE_ENTITY, "That filter is too complex"),
    /// A custom-field type change would lose values.
    TypeChangeUnsafe => ("type_change_unsafe", UNPROCESSABLE_ENTITY, "That type change would lose data"),
    /// The lead is on the suppression list.
    EmailSuppressed => ("email_suppressed", UNPROCESSABLE_ENTITY, "That address is suppressed"),
    /// A pluggable-provider surface with nothing plugged in.
    ProviderUnconfigured => ("provider_unconfigured", UNPROCESSABLE_ENTITY, "No provider is configured for this"),
    /// No model provider is configured.
    LlmUnconfigured => ("llm_unconfigured", UNPROCESSABLE_ENTITY, "No model provider is configured"),
    /// No identity provider is configured.
    IdentityProviderUnconfigured => ("identity_provider_unconfigured", UNPROCESSABLE_ENTITY, "No identity provider is configured"),
    /// Placement testing needs operator-supplied seed mailboxes.
    NoSeedMailboxes => ("no_seed_mailboxes", UNPROCESSABLE_ENTITY, "No seed mailboxes are configured"),
    /// A dangerous toggle without an explicit acknowledgement.
    RiskAcknowledgementRequired => ("risk_acknowledgement_required", UNPROCESSABLE_ENTITY, "This change must be acknowledged explicitly"),
    /// An AI auto-apply label needs a description the model can read.
    LabelDescriptionRequired => ("label_description_required", UNPROCESSABLE_ENTITY, "An auto-applied label needs a description"),
    /// A schedule window may not span midnight.
    WindowCrossesMidnight => ("window_crosses_midnight", UNPROCESSABLE_ENTITY, "A sending window may not cross midnight"),
    /// A redirect target that is not relative.
    InvalidRedirect => ("invalid_redirect", UNPROCESSABLE_ENTITY, "That redirect target is not allowed"),

    // ── 423 / 428 / 429 ─────────────────────────────────────────────────────
    /// The resource is mid-migration or mid-erasure.
    ResourceLocked => ("resource_locked", LOCKED, "That resource is temporarily locked"),
    /// Too many failed logins.
    AccountLocked => ("account_locked", LOCKED, "That account is locked"),
    /// `If-Match` is required and was absent.
    PreconditionRequired => ("precondition_required", PRECONDITION_REQUIRED, "This edit requires an If-Match header"),
    /// Rate limited. Carries `policy` and `scope`.
    RateLimited => ("rate_limited", TOO_MANY_REQUESTS, "Rate limit exceeded"),

    // ── 500 / 501 / 503 ─────────────────────────────────────────────────────
    /// Unhandled. Logged with the request id; `detail` is never derived from
    /// the internal error.
    InternalError => ("internal_error", INTERNAL_SERVER_ERROR, "An internal error occurred"),
    /// Billing is switched off. The `detail` names the flag.
    BillingDisabled => ("billing_disabled", NOT_IMPLEMENTED, "Billing is not enabled on this instance"),
    /// Public self-signup is closed. Invitations are unaffected.
    SignupDisabled => ("signup_disabled", NOT_IMPLEMENTED, "Registration is disabled on this instance"),
    /// The provider this endpoint needs is not configured.
    ProviderNotConfigured => ("provider_not_configured", NOT_IMPLEMENTED, "That provider is not configured"),
    /// Compiled out or switched off by configuration. The `detail` names it.
    FeatureDisabled => ("feature_disabled", NOT_IMPLEMENTED, "That feature is disabled on this instance"),
    /// A dependency is unavailable. `Retry-After` is set.
    ServiceUnavailable => ("service_unavailable", SERVICE_UNAVAILABLE, "The service is temporarily unavailable"),
    /// Postgres is unreachable.
    DatabaseUnavailable => ("database_unavailable", SERVICE_UNAVAILABLE, "The database is unavailable"),
    /// A migration is running.
    MigrationInProgress => ("migration_in_progress", SERVICE_UNAVAILABLE, "A database migration is in progress"),
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failure on its way to becoming a problem document.
///
/// One pointer wide. Every fallible function at the edge returns
/// `Result<T, ApiError>`, and the `Err` variant sets the size of every one of
/// those results — an inline payload of a hundred-odd bytes would be paid for
/// on the success path too.
#[derive(Debug)]
pub struct ApiError(Box<Detail>);

/// The payload, behind one allocation.
///
/// `detail` is the RFC 9457 member of that name, not a repetition of the type;
/// renaming it would break the correspondence with the wire format.
#[expect(
    clippy::struct_field_names,
    reason = "`detail` is the RFC 9457 member name"
)]
#[derive(Debug)]
struct Detail {
    code: ErrorCode,
    detail: Option<String>,
    field_errors: Vec<FieldError>,
    /// Extra members, permitted only where design-api.md names them
    /// (`policy` and `scope` on `rate_limited`).
    extensions: BTreeMap<&'static str, serde_json::Value>,
    /// Seconds for the `Retry-After` header.
    retry_after: Option<u64>,
    /// Extra response headers this failure requires — `Allow` on a 405,
    /// `WWW-Authenticate` on a 401 for key auth.
    headers: Vec<(header::HeaderName, HeaderValue)>,
    /// The internal cause, logged against the request id and never serialised.
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl ApiError {
    /// A failure with no extra detail. The `title` carries the meaning.
    #[must_use]
    pub fn new(code: ErrorCode) -> Self {
        Self(Box::new(Detail {
            code,
            detail: None,
            field_errors: Vec::new(),
            extensions: BTreeMap::new(),
            retry_after: None,
            headers: Vec::new(),
            source: None,
        }))
    }

    /// A failure with a human-readable explanation.
    ///
    /// `detail` may include user data. It must never include a credential, a
    /// SQL fragment, a file path or a stack frame.
    #[must_use]
    pub fn with_detail(code: ErrorCode, detail: impl Into<String>) -> Self {
        let mut error = Self::new(code);
        error.0.detail = Some(detail.into());
        error
    }

    /// `422 validation_failed` carrying JSON-Pointer field errors.
    #[must_use]
    pub fn validation(errors: Vec<FieldError>) -> Self {
        let mut error = Self::new(ErrorCode::ValidationFailed);
        error.0.field_errors = errors;
        error
    }

    /// A single-field validation failure.
    #[must_use]
    pub fn field(
        pointer: impl Into<String>,
        code: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self::validation(vec![FieldError::new(pointer, code, detail)])
    }

    /// Add a field error.
    #[must_use]
    pub fn with_field_error(mut self, error: FieldError) -> Self {
        self.0.field_errors.push(error);
        self
    }

    /// Add a permitted extension member.
    #[must_use]
    pub fn with_extension(
        mut self,
        key: &'static str,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        self.0.extensions.insert(key, value.into());
        self
    }

    /// Set `Retry-After`, in seconds.
    #[must_use]
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.0.retry_after = Some(seconds);
        self
    }

    /// Add a response header this failure requires.
    #[must_use]
    pub fn with_header(mut self, name: header::HeaderName, value: HeaderValue) -> Self {
        self.0.headers.push((name, value));
        self
    }

    /// Attach the internal cause. Logged, never serialised.
    #[must_use]
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.0.source = Some(Box::new(source));
        self
    }

    /// The code.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.0.code
    }

    /// The status this will be returned with.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.0.code.status()
    }

    /// The field errors, if any.
    #[must_use]
    pub fn field_errors(&self) -> &[FieldError] {
        &self.0.field_errors
    }

    /// Render the problem document body.
    ///
    /// Separated from [`IntoResponse`] so tests and `/problems/{code}` can
    /// build the same document without going through a `Response`.
    #[must_use]
    pub fn to_problem_json(&self) -> serde_json::Value {
        let status = self.status();
        let mut problem = serde_json::Map::new();
        problem.insert(
            "type".to_owned(),
            format!("/problems/{}", self.0.code.as_str()).into(),
        );
        problem.insert("title".to_owned(), self.0.code.title().into());
        problem.insert("status".to_owned(), status.as_u16().into());

        // A 5xx never carries a detail derived from an internal error string.
        // The real cause is in the log line for this request id.
        //
        // `501` is the exception, and deliberately so. It does not report a
        // failure — it states how this instance is configured: billing is off,
        // no SMTP relay, no model provider, that channel kind has no transport.
        // Every one of those details is authored at the call site from a fixed
        // string or an enum variant's own `Display`, never from a caught error,
        // and suppressing it leaves the caller a bare "not implemented" with no
        // way to learn which variable to set. That is the opposite of the rule
        // this product holds itself to: a refusal names what would fix it.
        //
        // If a `501` detail ever needs to carry a caught error's text, put the
        // text somewhere else — do not widen this.
        let detail_is_safe = !status.is_server_error() || status == StatusCode::NOT_IMPLEMENTED;
        if let Some(detail) = &self.0.detail
            && detail_is_safe
        {
            problem.insert("detail".to_owned(), detail.as_str().into());
        }

        if let Some(path) = context::current_path() {
            problem.insert("instance".to_owned(), path.as_ref().into());
        }

        problem.insert("code".to_owned(), self.0.code.as_str().into());
        problem.insert(
            "request_id".to_owned(),
            context::current_request_id().to_string().into(),
        );

        if !self.0.field_errors.is_empty()
            && let Ok(errors) = serde_json::to_value(&self.0.field_errors)
        {
            problem.insert("errors".to_owned(), errors);
        }

        for (key, value) in &self.0.extensions {
            problem.insert((*key).to_owned(), value.clone());
        }

        serde_json::Value::Object(problem)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0.detail {
            Some(detail) => write!(f, "{}: {detail}", self.0.code),
            None => write!(f, "{}", self.0.code),
        }
    }
}

impl std::error::Error for ApiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0
            .source
            .as_ref()
            .map(|source| source.as_ref() as &(dyn std::error::Error + 'static))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        let request_id = context::current_request_id();

        if status.is_server_error() {
            tracing::error!(
                code = self.0.code.as_str(),
                %request_id,
                error = ?self.0.source,
                detail = self.0.detail.as_deref().unwrap_or_default(),
                "request failed"
            );
        } else {
            tracing::info!(
                code = self.0.code.as_str(),
                %request_id,
                status = status.as_u16(),
                "request rejected"
            );
        }
        metrics::counter!(
            "outhey_http_error_total",
            "code" => self.0.code.as_str(),
            "status" => status.as_u16().to_string(),
        )
        .increment(1);

        let body = self.to_problem_json();

        let mut response = Response::builder().status(status);
        {
            // `headers_mut` is `None` only when the builder already holds an
            // error, which it cannot here: the status came from a `StatusCode`.
            if let Some(headers) = response.headers_mut() {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/problem+json; charset=utf-8"),
                );
                headers.insert(header::CONTENT_LANGUAGE, HeaderValue::from_static("en"));
                // An error response must never be cached: a 429 or a 503 that a
                // proxy remembers turns a transient failure into a lasting one.
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                if let Ok(value) = HeaderValue::from_str(&request_id.to_string()) {
                    headers.insert("x-request-id", value);
                }
                if let Some(seconds) = self.0.retry_after
                    && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
                {
                    headers.insert(header::RETRY_AFTER, value);
                }
                for (name, value) in self.0.headers {
                    headers.insert(name, value);
                }
            }
        }

        let serialised = serde_json::to_vec(&body).unwrap_or_else(|_| {
            // Cannot happen: `body` is a `serde_json::Value` built from owned
            // strings and numbers. A hand-written fallback rather than an
            // `expect`, because the lints forbid one and because a failure to
            // render an error must not become a panic inside a panic handler.
            br#"{"type":"/problems/internal_error","title":"An internal error occurred","status":500,"code":"internal_error"}"#
                .to_vec()
        });

        response
            .body(axum::body::Body::from(serialised))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl From<DomainError> for ApiError {
    fn from(error: DomainError) -> Self {
        // Some services wrap persistence faults in a field error. A client
        // cannot fix a failed write by changing a field.
        if error
            .field_errors()
            .iter()
            .any(|field| field.code == "storage_failed")
        {
            return Self::new(ErrorCode::InternalError);
        }
        match error {
            DomainError::Validation(errors) => Self::validation(errors.into_iter().collect()),
            DomainError::InvalidTransition { .. } => {
                Self::with_detail(ErrorCode::InvalidStateTransition, error.to_string())
            }
            // `Unsupported`, `Parse` and `Arithmetic` are all "the input was
            // well-formed but we cannot act on it", which is 422 — except that
            // an arithmetic failure is our bug, not the caller's, so it is
            // reported as internal and logged with its cause.
            DomainError::Arithmetic { .. } => {
                Self::new(ErrorCode::InternalError).with_source(error)
            }
            other => {
                Self::with_detail(ErrorCode::ValidationFailed, other.to_string()).with_field_error(
                    FieldError::whole_request("invalid", "the request could not be processed"),
                )
            }
        }
    }
}

impl From<tp_db::DbError> for ApiError {
    fn from(error: tp_db::DbError) -> Self {
        use tp_db::DbError;
        match &error {
            DbError::NotFound { .. } => Self::new(ErrorCode::NotFound),
            DbError::Conflict { .. } => Self::new(ErrorCode::ResourceInUse).with_source(error),
            DbError::Unreachable { .. } | DbError::PoolTimeout { .. } => {
                Self::new(ErrorCode::DatabaseUnavailable)
                    .with_retry_after(5)
                    .with_source(error)
            }
            DbError::Migration(_) => Self::new(ErrorCode::MigrationInProgress)
                .with_retry_after(10)
                .with_source(error),
            // A row was contended, not broken. The one that produces this in
            // practice is `audit_chain_head`, where every instance-level audit
            // write on the box queues by design — so under a signup burst the
            // truthful answer is "we could not get our turn, come back", and
            // the `500` this used to be told the caller their request was
            // malformed and the operator nothing at all. One second: the queue
            // it lost is a queue of single commits.
            DbError::LockTimeout => Self::new(ErrorCode::ServiceUnavailable)
                .with_retry_after(1)
                .with_source(error),
            // Everything else is ours to fix. Fixed public text; the real error
            // goes to the log.
            //
            // **This arm governs the problem document, and nothing else.** It
            // is not the reason a `DbError`'s message is safe, and reading it
            // as one is precisely how a hazard survived here for a while:
            // `job.last_error` is a second, tenant-visible sink that this arm
            // has no part in. `tp-app`'s job handlers map a `DbError` to
            // `JobError::…(code, inner.to_string())`, the queue stores that
            // string, and `v1/jobs.rs` (`JobView.error`, `job_history`) and
            // `v1/queue.rs` serialise it **verbatim** to any principal holding
            // `Permission::JobRead`. No `_` arm stands between those two.
            //
            // What makes both sinks safe is an invariant on the *type*, not on
            // this mapping: no `DbError` variant's `Display` carries text the
            // server wrote. `Sql` renders a SQLSTATE and never `db.message()`;
            // `Config`'s payload is authored in `tp-db`; the anonymous-
            // constraint detail and the 42501 message are log lines. Both are
            // asserted by `tp-db/src/error.rs`'s own tests. Weaken them there
            // and this arm will not save you.
            _ => Self::new(ErrorCode::InternalError).with_source(error),
        }
    }
}

/// The convenient result type for a handler.
pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{RequestContext, scope};
    use tp_domain::ids::RequestId;

    async fn in_request<F: Future>(future: F) -> F::Output {
        scope(
            RequestContext::new(RequestId::new(), "POST", "/api/v1/campaigns/0190f2a1"),
            future,
        )
        .await
    }

    #[test]
    fn every_code_string_is_unique() {
        let mut seen: Vec<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
        let total = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(
            seen.len(),
            total,
            "two ErrorCode variants share a code string"
        );
    }

    #[test]
    fn every_code_round_trips_through_parse() {
        // `/problems/{code}` resolves this way; a code that does not round-trip
        // is a `type` URI pointing at a 404.
        for code in ErrorCode::ALL {
            assert_eq!(ErrorCode::parse(code.as_str()), Some(*code));
        }
        assert_eq!(ErrorCode::parse("no_such_code"), None);
    }

    #[test]
    fn every_code_is_snake_case_and_carries_a_title() {
        for code in ErrorCode::ALL {
            let text = code.as_str();
            assert!(
                text.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "`{text}` is not snake_case"
            );
            assert!(!code.title().is_empty(), "`{text}` has no title");
            assert!(
                code.status().as_u16() >= 400,
                "`{text}` is not a failure status"
            );
        }
    }

    #[tokio::test]
    async fn a_storage_failure_does_not_expose_constraint_names() {
        let body = in_request(async {
            ApiError::from(DomainError::whole_request(
                "storage_failed",
                "check constraint mailbox_status_reason_check refused the write",
            ))
            .to_problem_json()
        })
        .await;
        assert_eq!(body["status"], 500);
        assert_eq!(body["code"], "internal_error");
        assert!(body.get("errors").is_none());
        assert!(!body.to_string().contains("mailbox_status_reason_check"));
    }

    #[tokio::test]
    async fn a_validation_failure_is_a_well_formed_rfc_9457_document() {
        let body = in_request(async {
            ApiError::validation(vec![
                FieldError::new("/daily_limit", "max_value", "must be <= 1000").with("max", 1000),
                FieldError::new(
                    "/schedule/days",
                    "required",
                    "at least one day must be selected",
                ),
            ])
            .to_problem_json()
        })
        .await;

        assert_eq!(body["type"], "/problems/validation_failed");
        assert_eq!(body["title"], "One or more fields failed validation");
        assert_eq!(body["status"], 422);
        assert_eq!(body["code"], "validation_failed");
        assert_eq!(body["instance"], "/api/v1/campaigns/0190f2a1");
        assert!(
            body["request_id"].as_str().is_some_and(|id| id.len() == 36),
            "request_id must be present on every problem document"
        );

        let errors = body["errors"].as_array().expect("errors[] is present");
        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0]["pointer"], "/daily_limit");
        assert_eq!(errors[0]["code"], "max_value");
        assert_eq!(errors[0]["max"], 1000);
        assert_eq!(errors[1]["pointer"], "/schedule/days");
    }

    #[tokio::test]
    async fn the_type_uri_is_relative_so_a_self_host_needs_no_vendor_domain() {
        let body = in_request(async { ApiError::new(ErrorCode::NotFound).to_problem_json() }).await;
        let type_uri = body["type"].as_str().expect("a type member");
        assert!(
            type_uri.starts_with('/'),
            "{type_uri} is not a relative reference"
        );
        assert!(!type_uri.contains("://"));
        assert!(
            type_uri.ends_with(body["code"].as_str().expect("a code member")),
            "code must be the last path segment of type"
        );
    }

    #[tokio::test]
    async fn a_failure_5xx_never_carries_a_detail() {
        // The detail on a 500 would be derived from an internal error, which
        // names columns, values and paths.
        let body = in_request(async {
            ApiError::with_detail(ErrorCode::InternalError, "relation \"lead\" does not exist")
                .to_problem_json()
        })
        .await;
        assert_eq!(body["status"], 500);
        assert!(body.get("detail").is_none());
        assert_eq!(body["code"], "internal_error");
        assert!(body.get("request_id").is_some());

        // 503 is a failure too: its detail could come from a driver error.
        let body = in_request(async {
            ApiError::with_detail(
                ErrorCode::DatabaseUnavailable,
                "connection refused on :5432",
            )
            .to_problem_json()
        })
        .await;
        assert_eq!(body["status"], 503);
        assert!(
            body.get("detail").is_none(),
            "503 is a failure, not a statement about configuration"
        );
    }

    #[tokio::test]
    async fn a_501_does_carry_its_detail_because_it_names_the_missing_setting() {
        // The one 5xx that reports configuration rather than failure. Suppressing
        // it leaves the caller a bare "not implemented" and no way to learn which
        // variable to set — and this instance is meant to be self-hosted by the
        // person who can set it.
        for (code, needle) in [
            (ErrorCode::ProviderNotConfigured, "TP_SMTP_HOST"),
            (ErrorCode::FeatureDisabled, "webhook"),
            (ErrorCode::BillingDisabled, "TP_BILLING_ENABLED"),
        ] {
            let body = in_request(async move {
                ApiError::with_detail(code, format!("set {needle} to use this")).to_problem_json()
            })
            .await;
            assert_eq!(body["status"], 501);
            assert_eq!(
                body["detail"].as_str().unwrap_or_default(),
                format!("set {needle} to use this"),
                "a 501 must name what would fix it"
            );
        }
    }

    #[tokio::test]
    async fn a_4xx_keeps_its_detail() {
        let body = in_request(async {
            ApiError::with_detail(
                ErrorCode::LimitOutOfRange,
                "limit must be between 1 and 200; 500 was supplied",
            )
            .to_problem_json()
        })
        .await;
        assert_eq!(
            body["detail"],
            "limit must be between 1 and 200; 500 was supplied"
        );
    }

    #[tokio::test]
    async fn rate_limited_may_carry_policy_and_scope() {
        let body = in_request(async {
            ApiError::with_detail(
                ErrorCode::RateLimited,
                "workspace limit for class \"read\" (1200/60s) exhausted",
            )
            .with_extension("policy", "read")
            .with_extension("scope", "workspace")
            .with_retry_after(37)
            .to_problem_json()
        })
        .await;
        assert_eq!(body["status"], 429);
        assert_eq!(body["policy"], "read");
        assert_eq!(body["scope"], "workspace");
    }

    #[tokio::test]
    async fn a_response_sets_problem_json_and_echoes_the_request_id() {
        use axum::body::to_bytes;

        let (parts, body) = in_request(async {
            ApiError::new(ErrorCode::NotFound)
                .into_response()
                .into_parts()
        })
        .await;

        assert_eq!(parts.status, StatusCode::NOT_FOUND);
        assert_eq!(
            parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json; charset=utf-8")
        );
        assert_eq!(
            parts
                .headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let header_id = parts
            .headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .expect("x-request-id is echoed");

        let bytes = to_bytes(body, 64 * 1024).await.expect("body reads");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(
            parsed["request_id"].as_str(),
            Some(header_id),
            "the header and the body must name the same request"
        );
    }

    #[tokio::test]
    async fn retry_after_is_set_on_a_429() {
        let response = in_request(async {
            ApiError::new(ErrorCode::RateLimited)
                .with_retry_after(37)
                .into_response()
        })
        .await;
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("37")
        );
    }

    #[tokio::test]
    async fn a_request_id_is_present_even_with_no_request_scope() {
        // A panic handler, or a response produced after the scope was torn
        // down. The member must still be there.
        let body = ApiError::new(ErrorCode::InternalError).to_problem_json();
        assert!(body["request_id"].as_str().is_some_and(|id| id.len() == 36));
        assert!(body.get("instance").is_none());
    }

    #[test]
    fn a_cross_workspace_read_is_a_404_and_never_a_403() {
        // A 403 confirms the resource exists, which is the leak
        // design-api.md §1.11 forbids.
        let error = ApiError::from(tp_db::DbError::not_found("lead"));
        assert_eq!(error.code(), ErrorCode::NotFound);
        assert_eq!(error.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn an_unreachable_database_is_a_503_with_a_retry_after() {
        let error = ApiError::from(tp_db::DbError::Unreachable {
            detail: "connection refused".to_owned(),
        });
        assert_eq!(error.code(), ErrorCode::DatabaseUnavailable);
        assert_eq!(error.0.retry_after, Some(5));
    }

    #[tokio::test]
    async fn an_opaque_sql_error_becomes_an_internal_error_with_no_detail() {
        let error = tp_db::DbError::Sql(sqlx::Error::WorkerCrashed);
        // `DbError::Sql`'s Display gained a discriminator so that an operator
        // reading `scheduler_tick.last_error` can tell a statement timeout from
        // a broken function. That string must not have become client-visible in
        // the process: this variant has no arm in `From<DbError>`, so it falls
        // to `_ => InternalError` and `.with_source`, and `with_source` is
        // logged rather than serialised.
        let rendered = error.to_string();
        assert!(
            rendered.contains("worker crashed"),
            "premise of this test: the Display now discriminates. Got {rendered}"
        );

        let mapped = ApiError::from(error);
        let (status, body) =
            in_request(async { (mapped.status(), mapped.to_problem_json()) }).await;

        assert_eq!(body["code"], "internal_error");
        assert!(body.get("detail").is_none());
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "and specifically not the 501 whose detail *is* serialised — see \
             the Config test below for the loaded gun this is pointed away from"
        );
        assert!(
            !body.to_string().contains(&rendered) && !body.to_string().contains("database error"),
            "no field of the problem document may carry this variant's Display. \
             `to_problem_json` never reads `source`, and that is the only place \
             the error was put. Body was {body}"
        );
    }

    /// `DbError`'s messages reach two sinks with different rules. This pins the
    /// one this file is responsible for.
    ///
    /// # Read this before trusting the `_` arm
    ///
    /// The 42501 arm in `tp-db/src/error.rs` **used to** build
    /// `Config(format!("… ({})", db.message()))`, and this comment used to say
    /// that the `_ => InternalError` mapping kept it "off the wire". That was
    /// true of the RFC 9457 problem document and **false of `job.last_error`**,
    /// which `v1/jobs.rs:191`, `v1/jobs.rs:592` and `v1/queue.rs:153` serialise
    /// verbatim to any principal with `Permission::JobRead` — so a
    /// permission-denied raised inside a job returned PostgreSQL's own words to
    /// a tenant, by a route no arm in this file touches. A claim that is true
    /// of half the sinks is how that lasted; it is now stated per-sink above
    /// `_ => InternalError`.
    ///
    /// The fix is at the source, where it covers both sinks at once:
    /// `log_insufficient_privilege` logs the server text and the variant now
    /// carries an authored constant. **`DbError` no longer has a variant whose
    /// `Display` embeds `db.message()`.**
    ///
    /// # Why this test is still worth having
    ///
    /// `Config` is now a `&'static str`, so `db.message()` — which borrows from
    /// a `PgDatabaseError` and is not `'static` — no longer type-checks into it,
    /// and neither does any `format!` or `.to_string()`. That closes the
    /// *construction* half, in `tp-db`, at compile time.
    ///
    /// This test guards the other half, which no type closes: what the **edge**
    /// does with whatever `Config` is holding. A `&'static str` is authored in
    /// this workspace but it is not automatically fit for a response body — the
    /// 42501 constant names an internal deployment fact, and
    /// `DB_SHAPE_UNCLASSIFIED` names an internal classification gap. If either
    /// is ever routed to a 501, that authored text ships. So: `From<DbError> for
    /// ApiError` does not match `Config`, it falls to `_ => InternalError`, and
    /// `detail_is_safe = !status.is_server_error() || status == NOT_IMPLEMENTED`
    /// suppresses `detail` on a 500. Safe by omission is one edit from unsafe:
    /// adding `DbError::Config(msg) => Self::with_detail(ErrorCode::…, msg)`
    /// for any of the four `NOT_IMPLEMENTED` codes puts that text straight into
    /// a response body, because 501 is the single status whose detail *is*
    /// serialised. This test is what that edit has to walk past.
    ///
    /// The `RAW` below is therefore deliberately shaped like a string `Config`
    /// can no longer be *built* with — it is a literal here, which is the only
    /// way to get such text into the variant now, and that is exactly the point:
    /// the test asks what the exit does with a hostile payload, not whether the
    /// entrance admits one. `tp-db` owns the entrance and pins it separately.
    #[tokio::test]
    async fn a_config_error_stays_a_500_because_501_would_serialise_its_postgres_text() {
        // Shaped like the real thing: a `db.message()` with a row value in it.
        const RAW: &str =
            "permission denied for table lead (occurred_at) = (2035-01-01 00:00:00+00)";

        // First, the rule itself, measured rather than described: `detail` is
        // suppressed on every server error *except* 501, where it is emitted
        // verbatim. This is the loaded gun the assertions below keep pointed
        // away from `Config`.
        let five_oh_one = in_request(async {
            ApiError::with_detail(ErrorCode::BillingDisabled, RAW).to_problem_json()
        })
        .await;
        assert_eq!(five_oh_one["status"], 501);
        assert_eq!(
            five_oh_one["detail"], RAW,
            "this test's premise is that a 501 serialises its detail verbatim. If \
             that stopped being true the assertions below are still correct but no \
             longer describe why, and this file needs rewriting rather than \
             deleting"
        );

        let (status, body) = in_request(async {
            let error = ApiError::from(tp_db::DbError::Config(RAW));
            (error.status(), error.to_problem_json())
        })
        .await;

        assert_ne!(
            status,
            StatusCode::NOT_IMPLEMENTED,
            "`DbError::Config` now maps to a 501. It is the `DbError` variant \
             whose Display is its whole payload (`#[error(\"{{0}}\")]`), it is the \
             one the 42501 arm in tp-db/src/error.rs builds, and 501 is the only \
             status whose `detail` is \
             serialised into the problem document — see `detail_is_safe` in \
             `to_problem_json`. Whatever GRANT is missing, telling the caller \
             about it in Postgres' own words ships server text, and server text \
             carries row values. If a caller genuinely needs to be told this \
             instance is misconfigured, map it to a 501 with a *fixed* string \
             authored here and log the `Config` payload — do not pass the \
             variant's message through as the detail."
        );
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "`DbError::Config` is expected to fall to the `_ => InternalError` arm. \
             A new arm has changed that; check it does not put `db.message()` on \
             the wire"
        );

        assert!(
            body.get("detail").is_none(),
            "a 500 must not carry a detail; the cause belongs in the log line for \
             this request id. Got {body}"
        );
        let wire = body.to_string();
        for needle in ["permission denied", "occurred_at", "2035-01-01", "lead"] {
            assert!(
                !wire.contains(needle),
                "`{needle}` from the Postgres message reached the response body: \
                 {wire}"
            );
        }
    }

    #[tokio::test]
    async fn a_domain_validation_error_keeps_its_json_pointer() {
        let body = in_request(async {
            ApiError::from(DomainError::field(
                "/schedule/days",
                "required",
                "at least one day must be selected",
            ))
            .to_problem_json()
        })
        .await;
        assert_eq!(body["code"], "validation_failed");
        assert_eq!(body["errors"][0]["pointer"], "/schedule/days");
    }
}
