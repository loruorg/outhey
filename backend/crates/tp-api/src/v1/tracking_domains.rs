//! `tracking_domains` endpoints: register a tracking host, show the exact
//! record, verify it, and report certificate status.
//!
//! # The three things this surface is careful about
//!
//! 1. **The record is returned ready to paste.** Type, host, value, and a `dig`
//!    command that checks it independently of us. A "verify" button that only
//!    says *no* is a support ticket; one that says *what was seen instead* is a
//!    fix.
//! 2. **A proxied CNAME is named as a proxied CNAME.** Cloudflare's orange
//!    cloud terminates the TLS handshake at the provider, so on-demand
//!    certificate issuance never runs here and TLS fails for reasons that look
//!    nothing like the cause. `verification_failure_reason` says so in words,
//!    `proxy_*` carries the evidence, and the confidence is `advisory` when the
//!    only evidence is the bundled address-range list.
//! 3. **Certificate status is separate from DNS status, and never implied.**
//!    A verified domain with no certificate serves nothing. `GET
//!    /tracking_domains/{id}/certificate` says which subsystem owns the
//!    certificate and whether this instance can see it — including the honest
//!    answer "TLS is terminated by a proxy in front of this process, so it
//!    cannot".
//!
//! # Tenancy
//!
//! Every route takes [`Scoped`] or [`ScopedGuarded`], so the workspace is
//! resolved and membership verified before the handler body runs.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::tracking_domain::{
    CertificateStatus, MultiResolverLookup, NewTrackingDomainRequest, TrackingDomainError,
    TrackingDomainService,
};
use tp_db::repo::tracking_domain as repo;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, FieldError, ValidationErrors};
use tp_domain::ids::{DomainId, MailboxId, TrackingDomainId, UserId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::rate_limit::enforce_for_principal;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_tracking_domains, create_tracking_domain))
        .routes(routes!(get_tracking_domain, delete_tracking_domain))
        .routes(routes!(verify_tracking_domain))
        .routes(routes!(get_tracking_domain_certificate))
        .routes(routes!(list_tracking_domain_checks))
}

// ═════════════════════════════════════════════════════════════════════════════
// Error mapping
// ═════════════════════════════════════════════════════════════════════════════

impl From<TrackingDomainError> for ApiError {
    fn from(error: TrackingDomainError) -> Self {
        match error {
            TrackingDomainError::Db(inner) => Self::from(inner),
            TrackingDomainError::NotFound => Self::new(ErrorCode::NotFound),
            // Instance-wide uniqueness, because one certificate exists per
            // hostname. The body must not disclose which workspace holds it.
            TrackingDomainError::HostnameTaken => Self::with_detail(
                ErrorCode::ResourceInUse,
                "That hostname is already registered on this instance. One certificate \
                 exists per hostname, so it can belong to only one workspace.",
            ),
            TrackingDomainError::NotSubdomain { .. } | TrackingDomainError::NoSendingDomain(_) => {
                Self::with_detail(
                    ErrorCode::TrackingDomainNotSubdomain,
                    format!(
                        "{error}. A tracking host must be a subdomain of a domain you send \
                         from: an unrelated tracking hostname is the shape of a phishing \
                         link, it cannot be aligned with the From: domain, and it moves \
                         link reputation off the domain that earns it. Add the sending \
                         domain first, then a host beneath it."
                    ),
                )
                .with_field_error(FieldError::new(
                    "/hostname",
                    "tracking_domain_not_subdomain",
                    "not a subdomain of a sending domain in this workspace",
                ))
            }
            TrackingDomainError::Invalid { field, ref message } => {
                Self::field(format!("/{field}"), "invalid", message.clone())
            }
            TrackingDomainError::InUse {
                mailboxes,
                campaigns,
            } => Self::with_detail(
                ErrorCode::ResourceInUse,
                format!(
                    "{mailboxes} mailbox(es) and {campaigns} campaign policy(ies) still \
                     route links through this host. Detaching it silently would turn \
                     tracking off underneath them; move them first."
                ),
            ),
            // An instance-wide capacity guardrail, not a plan limit: a 402
            // would tell a self-hoster to pay somebody.
            TrackingDomainError::LimitReached(limit) => Self::with_detail(
                ErrorCode::ValidationFailed,
                format!(
                    "This instance allows at most {limit} tracking domains per workspace \
                     (TP_TRACKING_MAX_DOMAINS)."
                ),
            )
            .with_field_error(FieldError::whole_request(
                "limit_reached",
                "the instance's tracking-domain ceiling is reached",
            )),
            TrackingDomainError::Offline => Self::with_detail(
                ErrorCode::FeatureDisabled,
                "TP_OFFLINE_MODE is on; DNS verification is disabled on this instance.",
            ),
            TrackingDomainError::ResolverUnavailable(ref detail) => Self::with_detail(
                ErrorCode::ServiceUnavailable,
                format!("No DNS resolver is reachable: {detail}"),
            )
            .with_retry_after(30),
            // `TrackingDomainError` is `#[non_exhaustive]`. A variant added
            // later must not silently become a 500 with a leaked message.
            ref other => Self::with_detail(ErrorCode::ValidationFailed, other.to_string()),
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Views
// ═════════════════════════════════════════════════════════════════════════════

/// The record the operator has to create, ready to paste.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TrackingRecordView {
    /// Always `"dns_record"`.
    pub object: &'static str,
    /// `CNAME`, or `A`/`AAAA` for a single-node self-host whose public URL is
    /// a bare address.
    pub dns_type: String,
    /// The fully-qualified host to create. **Never `@`** and never a bare
    /// label: half the failures in the catalogue come from a registrar field
    /// that appends the zone itself.
    pub host: String,
    /// The value to publish.
    pub value: String,
    /// Advisory TTL. Short while the record is being set up, so a mistake is
    /// cheap to correct.
    pub ttl_seconds: i32,
    /// A `dig` command that checks this record without trusting us.
    pub dig_command: String,
    /// The one thing that silently breaks this record.
    pub warning: &'static str,
}

impl TrackingRecordView {
    /// Render the record for a row.
    fn new(row: &repo::TrackingDomainRow) -> Self {
        Self {
            object: "dns_record",
            dig_command: format!("dig +short {} {}", row.record_type, row.hostname),
            dns_type: row.record_type.clone(),
            host: row.hostname.clone(),
            value: row.expected_target.clone(),
            ttl_seconds: 300,
            warning: "Create this record DNS-only. A proxied record (Cloudflare's orange \
                      cloud, and every equivalent) terminates the TLS handshake at the \
                      provider, so the certificate for this host is never issued and every \
                      tracked link fails with a TLS error that says nothing about DNS.",
        }
    }
}

/// What DNS verification last found.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VerificationView {
    /// When DNS last agreed with the expected target.
    pub dns_verified_at: Option<DateTime<Utc>>,
    /// When the well-known proof last succeeded.
    ///
    /// Always `null` in this build. Verification here is **DNS-only** by
    /// policy (design-ops-security.md §10.7.5): fetching a customer-supplied
    /// hostname is a server-side request forgery primitive, and not doing it is
    /// worth more than the extra signal.
    pub well_known_verified_at: Option<DateTime<Utc>>,
    /// When verification was last attempted at all.
    pub last_attempt_at: Option<DateTime<Utc>>,
    /// The failure, named, in words an operator can act on.
    pub failure_reason: Option<String>,
    /// The value served at `/.well-known/tp-tracking-verification` for this
    /// host. Not a credential: it is a public proof value.
    pub verification_token: String,
}

/// Whether the record looks like it terminates somewhere other than here.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ProxyView {
    /// Whether a proxy was detected.
    pub detected: bool,
    /// `definite` — the answer is a CNAME to a known proxy hostname — or
    /// `advisory`, where the only evidence is an address-range match against
    /// the bundled, versioned CDN list. A stale list must ask, not accuse.
    pub confidence: Option<String>,
    /// The proxy hostname or address actually seen.
    pub observed_value: Option<String>,
    /// Which bundled list version produced an advisory match.
    pub cdn_list_version: Option<String>,
}

/// A short certificate summary, carried on every tracking-domain object.
///
/// The long form, with the sentence explaining who owns issuance, is
/// `GET /tracking_domains/{id}/certificate`.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CertificateSummaryView {
    /// `none` | `issuing` | `issued` | `renewing` | `renewal_failing` |
    /// `expired` | `failed`.
    pub state: String,
    /// Whether a certificate this instance knows about is currently serving.
    /// **While this is false, links on this host do not work**, however good
    /// the DNS looks.
    pub serving: bool,
    /// When it expires, when one is known here.
    pub expires_at: Option<DateTime<Utc>>,
}

/// The `tracking_domain` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TrackingDomainView {
    /// Always `"tracking_domain"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: TrackingDomainId,
    /// The tracking host.
    pub hostname: String,
    /// The sending domain it hangs off.
    #[schema(value_type = String, format = Uuid)]
    pub domain_id: DomainId,
    /// `pending_dns` | `dns_ok` | `issuing_cert` | `active` | `renewing` |
    /// `renewal_failing` | `failed`.
    pub state: String,
    /// One sentence for the state chip.
    pub state_reason: Option<String>,
    /// Whether links on this host work right now. True only when the host is
    /// `active`, which requires both DNS and a certificate.
    pub serving_links: bool,
    /// The record to publish.
    pub record: TrackingRecordView,
    /// What verification last found.
    pub verification: VerificationView,
    /// Whether the record looks proxied.
    pub proxy: ProxyView,
    /// Certificate status, short form.
    pub certificate: CertificateSummaryView,
    /// Whether warmup mail carries this host so it gains reputation.
    pub warm_in_warmup: bool,
    /// When the automatic re-check next runs.
    pub next_check_at: DateTime<Utc>,
    /// Who registered it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub created_by: Option<UserId>,
    /// When it was registered.
    pub created_at: DateTime<Utc>,
    /// Last mutation.
    pub updated_at: DateTime<Utc>,
}

impl TrackingDomainView {
    /// Render a row.
    fn new(row: &repo::TrackingDomainRow) -> Self {
        Self {
            object: "tracking_domain",
            id: row.id,
            hostname: row.hostname.clone(),
            domain_id: row.domain_id,
            state: row.state.clone(),
            state_reason: row.state_reason.clone(),
            serving_links: row.state == "active",
            record: TrackingRecordView::new(row),
            verification: VerificationView {
                dns_verified_at: row.dns_verified_at,
                well_known_verified_at: row.well_known_verified_at,
                last_attempt_at: row.last_verify_attempt_at,
                failure_reason: row.verification_failure_reason.clone(),
                verification_token: row.verification_token.clone(),
            },
            proxy: ProxyView {
                detected: row.proxy_detected,
                confidence: row.proxy_confidence.clone(),
                observed_value: row.proxy_observed_value.clone(),
                cdn_list_version: row.cdn_list_version.clone(),
            },
            certificate: CertificateSummaryView {
                state: row.cert_state.clone(),
                serving: matches!(row.cert_state.as_str(), "issued" | "renewing"),
                expires_at: row.cert_expires_at,
            },
            warm_in_warmup: row.warm_in_warmup,
            next_check_at: row.next_check_at,
            created_by: row.created_by,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// List / create
// ═════════════════════════════════════════════════════════════════════════════

/// The only sort these listings accept.
///
/// Named `id` rather than `created_at` because that is literally what the
/// `ORDER BY` says. The ids are UUIDv7, so the two orders coincide — but a sort
/// key that names a column the query does not mention is a lie waiting for
/// somebody to add a second sort and discover the cursor was never anchored to
/// what it claimed.
const SORT: &str = "id";

/// `GET /tracking_domains` query.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListTrackingDomainsQuery {
    /// Restrict to one lifecycle state.
    pub state: Option<String>,
    /// Restrict to the hosts hanging off one sending domain.
    pub domain_id: Option<String>,
}

/// The tracking domains in this workspace, newest first.
///
/// Keyset on `id desc`, through the **signed** cursor helper every other
/// listing uses. It previously took a bare `?before=<uuid>`, which was keyset
/// and therefore fast, but unsigned and unbound: nothing stopped a client
/// changing `?state=` halfway through a walk and receiving a page stitched from
/// two different result sets, and nothing made a hand-edited anchor detectable.
/// `Pagination::cursor` binds the anchor to the sort key, the order and a
/// fingerprint of the filters, so that is now `400 cursor_mismatch`.
#[utoipa::path(
    get,
    path = "/tracking_domains",
    tag = "tracking_domains",
    params(ListTrackingDomainsQuery),
    responses(
        (status = 200, description = "Tracking domains"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_tracking_domains(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ListTrackingDomainsQuery>,
) -> Result<Json<ListResponse<TrackingDomainView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)?;

    let domain_id = match query.domain_id.as_deref() {
        None => None,
        Some(value) => {
            Some(DomainId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))?)
        }
    };

    let fingerprint = filter_fingerprint(&[
        ("state", query.state.as_deref().unwrap_or("")),
        ("domain_id", query.domain_id.as_deref().unwrap_or("")),
    ]);
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let before = pagination
        .cursor(sort, &fingerprint)?
        .map(|cursor| TrackingDomainId::from_uuid(cursor.id));

    // One more than asked for, so `has_more` is a fact rather than a guess.
    let rows = TrackingDomainService::new(state.ctx.clone())
        .list(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &repo::TrackingDomainFilter {
                state: query.state.clone(),
                domain_id,
                before_id: before,
                limit: pagination.fetch_limit(),
            },
        )
        .await?;

    let views: Vec<TrackingDomainView> = rows.iter().map(TrackingDomainView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT,
        &fingerprint,
        |view| (Vec::new(), view.id.as_uuid()),
    )?))
}

/// `POST /tracking_domains`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateTrackingDomainRequest {
    /// The tracking host, fully qualified. Must be a subdomain of a sending
    /// domain in this workspace.
    pub hostname: String,
    /// Mailboxes to route links through it immediately. Each must send from
    /// the same domain the host hangs off.
    #[schema(value_type = Option<Vec<String>>)]
    pub mailbox_ids: Option<Vec<MailboxId>>,
}

impl tp_domain::error::Validate for CreateTrackingDomainRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if self.hostname.trim().is_empty() {
            errors.push(FieldError::new(
                "/hostname",
                "required",
                "a tracking hostname is required",
            ));
        }
        if self
            .mailbox_ids
            .as_ref()
            .is_some_and(|ids| ids.len() > 1_000)
        {
            errors.push(FieldError::new(
                "/mailbox_ids",
                "length",
                "at most 1000 mailboxes may be attached in one call",
            ));
        }
        errors.into_result()
    }
}

/// Register a tracking host.
///
/// `201` carries the exact record to create, the value served at
/// `/.well-known/tp-tracking-verification`, and the one warning that matters:
/// the record must be DNS-only. The host starts on a two-minute re-check, so an
/// operator pasting the record into a registrar sees the state change while
/// they are still looking at it.
#[utoipa::path(
    post,
    path = "/tracking_domains",
    tag = "tracking_domains",
    request_body = CreateTrackingDomainRequest,
    responses(
        (status = 201, description = "Registered, with the record to publish", body = TrackingDomainView),
        (status = 409, description = "That hostname is already registered on this instance"),
        (status = 422, description = "Not a subdomain of a sending domain here"),
    ),
)]
async fn create_tracking_domain(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateTrackingDomainRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let request = NewTrackingDomainRequest {
        hostname: body.hostname,
        mailbox_ids: body.mailbox_ids.unwrap_or_default(),
        created_by: scoped.tenant.scope.actor().user_id(),
    };
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    // `WorkspaceScope` is `Copy`; the claim borrows one and the work owns the
    // other, so neither outlives the other's transaction.
    let work_scope = scope;

    // `Idem: yes` (design-api.md §4.8): the key is accepted, never demanded.
    // `run_optional` takes the claim on a short transaction and releases the
    // connection before the work runs, because the service opens its own.
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let registration = TrackingDomainService::new(ctx)
                .create(&work_scope, workspace, &request)
                .await?;
            serde_json::to_value(TrackingDomainView::new(&registration.row))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))
        },
    )
    .await
}

// ═════════════════════════════════════════════════════════════════════════════
// Read / verify / delete
// ═════════════════════════════════════════════════════════════════════════════

/// One tracking domain.
#[utoipa::path(
    get,
    path = "/tracking_domains/{tracking_domain_id}",
    tag = "tracking_domains",
    params(("tracking_domain_id" = String, Path, description = "The tracking domain")),
    responses(
        (status = 200, description = "The tracking domain", body = TrackingDomainView),
        (status = 404, description = "No such tracking domain here"),
    ),
)]
async fn get_tracking_domain(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(tracking_domain_id): Path<String>,
) -> Result<Json<TrackingDomainView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)?;
    let id = tracking_domain_id_of(&tracking_domain_id)?;
    let row = TrackingDomainService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(TrackingDomainView::new(&row)))
}

/// Verify a tracking domain now.
///
/// **DNS only.** This instance never fetches a customer's tracking host to
/// verify it (design-ops-security.md §10.7.5): a fetch of a caller-supplied
/// hostname is a server-side request forgery primitive, and the guarantee that
/// we do not make one is worth more than the extra signal.
///
/// The interesting outcome is not "no": it is **why**. A record that resolves
/// through a proxy comes back with `proxy.detected` and a failure reason naming
/// the mechanism — the TLS handshake stops at the provider, so the certificate
/// for this host is never issued — rather than "CNAME not found", which would
/// send the operator to re-type a record that is already correct.
#[utoipa::path(
    post,
    path = "/tracking_domains/{tracking_domain_id}/verify",
    tag = "tracking_domains",
    params(("tracking_domain_id" = String, Path, description = "The tracking domain")),
    responses(
        (status = 200, description = "The tracking domain, re-verified", body = TrackingDomainView),
        (status = 404, description = "No such tracking domain here"),
        (status = 409, description = "The `Idempotency-Key` was reused for a different request"),
        (status = 501, description = "TP_OFFLINE_MODE is on"),
        (status = 503, description = "No DNS resolver is reachable"),
    ),
)]
async fn verify_tracking_domain(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(tracking_domain_id): Path<String>,
    OptionalAction { plan }: OptionalAction,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainWrite)?;
    // Rate class `expensive` (design-api.md §4.8): every call is several live
    // DNS queries, and a verify button is the easiest thing in the product to
    // hold down.
    enforce_for_principal(
        &state.ctx,
        tp_db::counters::RateClass::Expensive,
        scoped.principal(),
    )
    .await?;
    let id = tracking_domain_id_of(&tracking_domain_id)?;
    let lookup = MultiResolverLookup::from_config(state.ctx.config())?;

    // `Idem: yes` (design-api.md §4.8.7). A retry is not free here: each call
    // fans out to several resolvers and appends a `tracking_domain_check` row,
    // so a client that retries on a timeout doubles the DNS traffic and writes
    // a second observation of the same instant into the history an operator
    // reads to tell an intermittent failure from a steady one.
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let row = TrackingDomainService::new(ctx)
                .verify(&scope, workspace, id, &lookup)
                .await?;
            serde_json::to_value(TrackingDomainView::new(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// A bodyless `Idem: yes` action.
///
/// [`crate::extract::idempotency::MaybeIdempotent`] is the `Idem: yes` shape but
/// reads a JSON body, and a verify has none. Four lines, kept local, as in
/// `v1/jobs.rs`.
#[derive(Debug, Clone)]
struct OptionalAction {
    plan: Option<Plan>,
}

impl axum::extract::FromRequestParts<AppState> for OptionalAction {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self {
            plan: Plan::optional(&parts.method, &parts.uri, &parts.headers, b"")?,
        })
    }
}

/// The full certificate status.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CertificateView {
    /// Always `"tracking_certificate"`.
    pub object: &'static str,
    /// `none` | `issuing` | `issued` | `renewing` | `renewal_failing` |
    /// `expired` | `failed`.
    pub state: String,
    /// `acme_http01` | `acme_dns01` | `operator_terminated`.
    pub mode: String,
    /// `app_acme` when this process is the TLS edge, `reverse_proxy` when
    /// something in front of it terminates TLS.
    pub managed_by: &'static str,
    /// Whether a certificate this instance knows about is currently serving.
    pub serving: bool,
    /// When it was issued.
    pub issued_at: Option<DateTime<Utc>>,
    /// When it expires.
    pub expires_at: Option<DateTime<Utc>>,
    /// Days remaining, when an expiry is known.
    pub days_remaining: Option<i64>,
    /// The serial.
    pub serial: Option<String>,
    /// The issuer.
    pub issuer: Option<String>,
    /// The last issuance or renewal error, structured.
    pub last_error: Option<serde_json::Value>,
    /// One sentence naming what is true — including, where it is the truth,
    /// that the certificate is owned by a proxy this process cannot inspect.
    pub detail: String,
}

impl CertificateView {
    /// Render the status.
    fn new(status: CertificateStatus) -> Self {
        Self {
            object: "tracking_certificate",
            managed_by: status.owner.as_str(),
            state: status.state,
            mode: status.mode,
            serving: status.serving,
            issued_at: status.issued_at,
            expires_at: status.expires_at,
            days_remaining: status.days_remaining,
            serial: status.serial,
            issuer: status.issuer,
            last_error: status.last_error,
            detail: status.detail,
        }
    }
}

/// Certificate status for one tracking domain.
///
/// Separate from the DNS state on purpose. A tracking domain whose CNAME is
/// perfect and whose certificate is missing serves nothing — every tracked link
/// in every message on that host fails — and a UI that shows one green tick for
/// both is how that ships unnoticed.
#[utoipa::path(
    get,
    path = "/tracking_domains/{tracking_domain_id}/certificate",
    tag = "tracking_domains",
    params(("tracking_domain_id" = String, Path, description = "The tracking domain")),
    responses(
        (status = 200, description = "Certificate status", body = CertificateView),
        (status = 404, description = "No such tracking domain here"),
    ),
)]
async fn get_tracking_domain_certificate(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(tracking_domain_id): Path<String>,
) -> Result<Json<CertificateView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)?;
    let id = tracking_domain_id_of(&tracking_domain_id)?;
    let status = TrackingDomainService::new(state.ctx.clone())
        .certificate(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(CertificateView::new(status)))
}

/// One recorded observation.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CheckView {
    /// Always `"tracking_domain_check"`.
    pub object: &'static str,
    /// Primary key.
    ///
    /// Typed rather than a `String`: the keyset cursor anchors on this id, and
    /// a stringly-typed view id forces the anchor to re-parse text it just
    /// formatted. The wire shape is unchanged — the id is `#[serde(transparent)]`
    /// over a uuid.
    #[schema(value_type = String, format = Uuid)]
    pub id: repo::TrackingDomainCheckId,
    /// `cname` | `well_known` | `certificate`.
    pub kind: String,
    /// Whether it passed.
    pub ok: bool,
    /// What was actually seen, so the operator can compare it themselves.
    pub observed_value: Option<String>,
    /// How many resolvers were asked.
    pub resolver_count: i16,
    /// How many agreed. `2 of 3` is a propagation report; `0 of 3` is not.
    pub resolver_agreement: i16,
    /// How long the lookup took.
    pub latency_ms: Option<i32>,
    /// The stable finding code, `namespace.name`.
    pub finding_code: Option<String>,
    /// The failure, in words.
    pub error: Option<String>,
    /// When it ran.
    pub checked_at: DateTime<Utc>,
}

impl CheckView {
    /// Render a check row.
    fn new(row: &repo::TrackingDomainCheckRow) -> Self {
        Self {
            object: "tracking_domain_check",
            id: row.id,
            kind: row.kind.clone(),
            ok: row.ok,
            observed_value: row.observed_value.clone(),
            resolver_count: row.resolver_count,
            resolver_agreement: row.resolver_agreement,
            latency_ms: row.latency_ms,
            finding_code: row.finding_code.clone(),
            error: row.error.clone(),
            checked_at: row.checked_at,
        }
    }
}

/// `GET /tracking_domains/{id}/checks` query.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListChecksQuery {
    /// Restrict to one kind of observation.
    pub kind: Option<String>,
}

/// The check history for one tracking domain.
///
/// The history matters because the interesting failure is intermittent: a
/// record that verified in March and was orange-clouded in June looks fine in
/// the current state and wrong in every message sent since.
#[utoipa::path(
    get,
    path = "/tracking_domains/{tracking_domain_id}/checks",
    tag = "tracking_domains",
    params(
        ("tracking_domain_id" = String, Path, description = "The tracking domain"),
        ListChecksQuery,
    ),
    responses(
        (status = 200, description = "Checks, newest first"),
        (status = 400, description = "The cursor does not match this query"),
        (status = 404, description = "No such tracking domain here"),
    ),
)]
async fn list_tracking_domain_checks(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(tracking_domain_id): Path<String>,
    pagination: Pagination,
    Query(query): Query<ListChecksQuery>,
) -> Result<Json<ListResponse<CheckView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)?;
    let id = tracking_domain_id_of(&tracking_domain_id)?;

    let fingerprint = filter_fingerprint(&[
        ("tracking_domain_id", &tracking_domain_id),
        ("kind", query.kind.as_deref().unwrap_or("")),
    ]);
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let before = pagination
        .cursor(sort, &fingerprint)?
        .map(|cursor| repo::TrackingDomainCheckId::from_uuid(cursor.id));

    let rows = TrackingDomainService::new(state.ctx.clone())
        .checks(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &repo::CheckFilter {
                kind: query.kind.clone(),
                before_id: before,
                limit: pagination.fetch_limit(),
            },
        )
        .await?;

    let views: Vec<CheckView> = rows.iter().map(CheckView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT,
        &fingerprint,
        |view| (Vec::new(), view.id.as_uuid()),
    )?))
}

/// Retire a tracking host.
///
/// Refused while any mailbox or campaign policy still routes links through it.
/// Both foreign keys are `on delete set null`, so deleting anyway would quietly
/// turn tracking off underneath a running campaign rather than fail.
#[utoipa::path(
    delete,
    path = "/tracking_domains/{tracking_domain_id}",
    tag = "tracking_domains",
    params(("tracking_domain_id" = String, Path, description = "The tracking domain")),
    responses(
        (status = 204, description = "Retired"),
        (status = 404, description = "No such tracking domain here"),
        (status = 409, description = "Something still routes links through it"),
    ),
)]
async fn delete_tracking_domain(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(tracking_domain_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainWrite)?;
    let id = tracking_domain_id_of(&tracking_domain_id)?;
    TrackingDomainService::new(state.ctx.clone())
        .delete(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Parse a path id.
///
/// A malformed id is a `404`, not a `422`: the caller asked for something that
/// does not exist, and a distinct code would confirm which ids are well-formed.
fn tracking_domain_id_of(value: &str) -> Result<TrackingDomainId, ApiError> {
    TrackingDomainId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;
    use tp_domain::error::Validate as _;

    #[test]
    fn a_blank_hostname_fails_validation_with_a_pointer() {
        let request = CreateTrackingDomainRequest {
            hostname: "   ".to_owned(),
            mailbox_ids: None,
        };
        let error = request.validate().unwrap_err();
        assert_eq!(
            error
                .field_errors()
                .first()
                .and_then(|e| e.pointer.as_deref()),
            Some("/hostname")
        );
    }

    #[test]
    fn a_taken_hostname_is_a_conflict_that_names_nobody() {
        let api = ApiError::from(TrackingDomainError::HostnameTaken);
        assert_eq!(api.code(), ErrorCode::ResourceInUse);
        assert_eq!(api.code().status(), StatusCode::CONFLICT);
    }

    #[test]
    fn a_non_subdomain_is_the_documented_code() {
        let api = ApiError::from(TrackingDomainError::NoSendingDomain(
            "links.example.net".to_owned(),
        ));
        assert_eq!(api.code(), ErrorCode::TrackingDomainNotSubdomain);
    }

    #[test]
    fn a_missing_row_is_a_404_and_not_a_403() {
        assert_eq!(
            ApiError::from(TrackingDomainError::NotFound).code(),
            ErrorCode::NotFound
        );
        assert_eq!(
            tracking_domain_id_of("not-a-uuid").unwrap_err().code(),
            ErrorCode::NotFound
        );
    }

    #[test]
    fn a_domain_in_use_refuses_rather_than_silently_detaching() {
        let api = ApiError::from(TrackingDomainError::InUse {
            mailboxes: 3,
            campaigns: 1,
        });
        assert_eq!(api.code(), ErrorCode::ResourceInUse);
    }
}
