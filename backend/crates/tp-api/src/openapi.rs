//! The OpenAPI document, and `/api/v1/openapi.json`.
//!
//! `utoipa` + `utoipa-axum`: `OpenApiRouter` keeps a handler and its schema in
//! one place, so a route and its documentation cannot drift. That is why
//! [`crate::v1`] composes `OpenApiRouter`s rather than plain `Router`s, and why
//! this file — which WP-01 owns forever — never needs editing when a later
//! package adds an endpoint. The path appears in the document because the
//! handler is annotated, not because anyone remembered to list it here.
//!
//! **`utoipa-swagger-ui` is deliberately absent.** Its build script downloads
//! the Swagger UI distribution at compile time, which breaks the offline
//! `docker build` and makes the build depend on a third-party CDN. The document
//! is generated at runtime from the annotations and the reference UI is a page
//! in the Astro app that fetches it — no extra Rust dependency, no build-time
//! network, and the docs get the product's own design.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, header};
use tp_app::AppCtx;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

/// Adds the two ways to authenticate.
#[derive(Debug)]
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let Some(components) = openapi.components.as_mut() else {
            return;
        };
        components.add_security_scheme(
            "api_key",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "A workspace or group API key. Scoped, revocable, and \
                         prefix-indexed so a leaked key can be identified from its \
                         first characters without storing it.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                "tp_session",
                "The web app's session cookie. Opaque, server-side, never a JWT. \
                 Cookie-authenticated requests additionally require a CSRF token.",
            ))),
        );
    }
}

/// The document root.
///
/// Paths are contributed by the annotated handlers `utoipa-axum` collects, so
/// this list is `info`, `tags`, `servers` and security — the parts that are the
/// same for every endpoint.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "outhey",
        description = "\
Self-hostable cold email outreach.

**Conventions.** `snake_case` everywhere. Identifiers are UUIDv7 in canonical \
lowercase hyphenated form. Timestamps are RFC 3339 UTC with a `Z` suffix and \
millisecond precision; a field ending `_at` is an instant, `_on` a calendar \
date, `_tz` an IANA zone name, `_rate` a float 0–1. Money is an integer of \
minor units plus an ISO 4217 code — never a float.

**Errors** are RFC 9457 `application/problem+json` with three extension \
members: a stable `code`, a `request_id`, and — for field failures — an \
`errors` array keyed by RFC 6901 JSON Pointer. Branch on `code`. Every \
`type` resolves to `/problems/{code}` on this instance.

**Pagination** is keyset, never `OFFSET`. Every list endpoint takes `limit` \
(1–200, default 50), `cursor` (or its alias `starting_after`), `order` and \
`sort`, and returns `{object: \"list\", data, has_more, next_cursor, \
total_estimate}`. A cursor is bound to the sort, order and filter set it was \
issued for.

**Idempotency.** Send `Idempotency-Key` on any retried write. Records are kept \
24 hours; a replay returns the stored response with `Idempotent-Replay: true`. \
5xx responses are never stored, so a retry after a server error genuinely \
re-executes.",
        version = env!("CARGO_PKG_VERSION"),
        license(name = "AGPL-3.0-or-later"),
    ),
    servers((url = "/api/v1", description = "This instance")),
    modifiers(&SecurityAddon),
    components(schemas(Problem, FieldProblem, ListEnvelope)),
    // `tags_and_operations_agree` checks this index against the mounted operations.
    tags(
        (name = "system", description = "Instance information, health and diagnostics."),
        (name = "auth", description = "Sessions, single sign-on, password reset, MFA."),
        (name = "users", description = "The calling user's own profile, preferences and sessions."),
        (name = "workspaces", description = "Workspaces, invitations and agency groups."),
        (name = "members", description = "Workspace membership, roles and permissions."),
        (name = "api_keys", description = "Scoped programmatic credentials."),
        (name = "mailboxes", description = "Connected sending and receiving addresses, their limits and their vitals."),
        (name = "domains", description = "Sending domains, DNS records, tracking domains, deliverability reports."),
        (name = "capacity", description = "How much this estate can send, and what it would take to send more. Reads real per-mailbox limits; a date it gives you is a ceiling, not a prediction."),
        (name = "campaigns", description = "Campaigns, sequences, steps, variants, conditions, schedules and subsequences."),
        (name = "leads", description = "Lead records, imports, and forms."),
        (name = "search", description = "Search the current workspace for leads, campaigns, and conversations."),
        (name = "discover", description = "Find contacts through Apollo and request their email addresses."),
        (name = "enrichment", description = "Request CRM data for existing leads and review recent lookups."),
        (name = "integrations", description = "Sync CRM records, send contacts to Clay, and review company data before applying changes."),
        (name = "social", description = "Connect ViceVox, select social accounts, and publish or schedule posts."),
        (name = "lead_lists", description = "Static lists of leads."),
        (name = "segments", description = "Saved filters over leads, and their preview counts."),
        (name = "custom_fields", description = "Lead custom-field definitions. Values live on the lead object."),
        (name = "lead_labels", description = "Classification labels applied to leads and threads."),
        (name = "suppression", description = "Never-contact records."),
        (name = "automations", description = "Reply rules, previews and run history."),
        (name = "inbox", description = "Threads, messages, triage, replies and delivery evidence."),
        (name = "agents", description = "Configured AI agents. Nothing runs without a provider you configured."),
        (name = "crm", description = "Manage pipelines, deals, and follow-up activities."),
        (name = "analytics", description = "The metric registry, reports and exports."),
        (name = "reports", description = "Saved and scheduled reports."),
        (name = "exports", description = "Asynchronous data exports and their download links."),
        (name = "webhooks", description = "Outbound endpoints, deliveries, replay and dead letters."),
        (name = "queue", description = "The job queue, made operator-visible."),
        (name = "audit", description = "The append-only record of who changed what."),
        (name = "gdpr", description = "Data-subject access, erasure and the certificates they produce."),
        (name = "billing", description = "Optional and inert unless TP_BILLING_ENABLED is on."),
        (name = "verification", description = "Email verification runs and their results. No provider ships with this instance: you supply the key and pay the vendor directly, and the cost of a run is shown before it is spent."),
        (name = "providers", description = "Third-party provider registrations and their batches. Credentials are encrypted at rest and never returned."),
        (name = "provider_tenants", description = "Per-tenant provider credentials, so one workspace's key is never another's."),
        (name = "tracking_domains", description = "Per-workspace link-tracking hostnames, their CNAME setup and certificate state. Separate from `domains`, which covers sending domains and their authentication."),
        (name = "tags", description = "Free-form labels on leads and campaigns. Distinct from `lead_labels`, which are classification outputs."),
        (name = "imports", description = "Import batches, their column mappings, per-row outcomes and recoverable rejects. Every lead that did not arrive is answerable here."),
        (name = "files", description = "Uploaded blobs and their expiring download links. A client-supplied filename is metadata, never a path."),
        (name = "events", description = "The workspace event stream, for reconstructing what happened and when."),
        (name = "incidents", description = "Protection incidents: what stopped sending, and the evidence frozen at the moment of the decision."),
        (name = "notifications", description = "Alert channels, routing policies and the delivery log. A channel that has never delivered says so."),
        (name = "ai", description = "Prompts, their immutable versions, and generations. Inert until you configure a model; nothing is generated without one."),
        (name = "briefs", description = "The durable business context — offer, audience, guidance — that grounds AI generation."),
        (name = "jobs", description = "Per-job detail: history, artifacts and retry. Queue-wide views live under `queue`."),
        (name = "placement", description = "Check where messages land in connected seed mailboxes."),
        (name = "warmup", description = "Warmup settings, pools, enrolment, the ramp and readiness. Pools are your own mailboxes: this project operates no warmup network and reports no network size. Warmup volume is reserved off the top of a mailbox's capacity and never counts against campaign volume, and readiness is reported as named, individually-thresholded gates rather than a score."),
        (name = "workspace_groups", description = "The agency feature: one operator administering many client workspaces, with membership held at the group instead of repeated per workspace. A group-bound credential still names the workspace it acts on, and group membership is the reason an authorization succeeds, never the mechanism — every read and write underneath is scoped to a single workspace."),
        (name = "health_signals", description = "The nine named mailbox conditions across the whole estate: the catalogue with this workspace's thresholds, every observation, the per-signal breakdown and the daily history. No composite score is computed or returned. Each observation carries the threshold snapshotted when it was evaluated, the sample it was drawn from, and how far past the threshold it is; a condition that cannot be measured returns an explicit reason rather than a zero."),
    ),
)]
pub struct ApiDoc;

/// An RFC 9457 problem document.
///
/// Present as a schema so generated clients get a type for the failure shape
/// rather than rediscovering it from examples.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(title = "Problem", example = json!({
    "type": "/problems/validation_failed",
    "title": "One or more fields failed validation",
    "status": 422,
    "detail": "daily_limit must be less than or equal to 1000",
    "instance": "/api/v1/campaigns/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10",
    "code": "validation_failed",
    "request_id": "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10",
    "errors": [{ "pointer": "/daily_limit", "code": "max_value", "detail": "must be <= 1000", "max": 1000 }]
}))]
pub struct Problem {
    /// A relative reference resolving to `/problems/{code}` on this instance.
    pub r#type: String,
    /// A fixed summary for this `code`. Never interpolated with user data.
    pub title: String,
    /// The HTTP status, repeated in the body.
    pub status: u16,
    /// Human-readable explanation. Absent on 5xx.
    pub detail: Option<String>,
    /// The request path this failure happened on.
    pub instance: Option<String>,
    /// The stable machine identifier. **Branch on this.**
    pub code: String,
    /// Mirrors the `X-Request-Id` response header.
    pub request_id: String,
    /// Per-field detail. Absent when the failure is not field-shaped.
    pub errors: Option<Vec<FieldProblem>>,
}

/// One entry of a problem document's `errors` array.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(title = "FieldProblem")]
pub struct FieldProblem {
    /// RFC 6901 JSON Pointer into the request body, or absent for a
    /// whole-request failure.
    pub pointer: Option<String>,
    /// A stable field-level code, e.g. `required`, `max_value`.
    pub code: String,
    /// Human-readable explanation for this field.
    pub detail: String,
}

/// The envelope every list endpoint returns.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(title = "ListEnvelope")]
pub struct ListEnvelope {
    /// Always `"list"`.
    pub object: String,
    /// The rows.
    pub data: Vec<serde_json::Value>,
    /// Authoritative "keep paging".
    pub has_more: bool,
    /// The cursor for the next page. `null` exactly when `has_more` is false.
    pub next_cursor: Option<String>,
    /// Reserved for endpoints that support backward paging.
    pub prev_cursor: Option<String>,
    /// **An estimate** above 50,000 rows, exact below, `null` when counting
    /// would be too expensive. Named `_estimate` so no client renders it as a
    /// fact.
    pub total_estimate: Option<i64>,
}

/// `GET /api/v1/openapi.json`.
///
/// Served from the document the router built, so it describes the routes this
/// binary actually mounted — not a checked-in file that may have drifted.
pub async fn document(State(spec): State<OpenApiDocument>) -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            ),
        ],
        spec.0,
    )
        .into_response()
}

/// The rendered document, held as a string so it is serialised once at startup
/// rather than on every request.
#[derive(Debug, Clone)]
pub struct OpenApiDocument(String);

impl OpenApiDocument {
    /// Render an `OpenApi` value.
    #[must_use]
    pub fn render(spec: &utoipa::openapi::OpenApi) -> Self {
        Self(spec.to_json().unwrap_or_else(|error| {
            // Serialising the document cannot fail for a well-formed spec; if
            // it somehow does, serve a document that says so rather than
            // panicking the whole server at startup.
            tracing::error!(%error, "the OpenAPI document could not be serialised");
            r#"{"openapi":"3.1.0","info":{"title":"outhey","version":"0"},"paths":{}}"#.to_owned()
        }))
    }

    /// The JSON text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `GET /api/v1/llms.txt` — an agent-readable index of the surface.
///
/// Plain text, deliberately: the audience is a model reading it as context, and
/// the conventions matter more than the endpoint list, which it can get in full
/// from `openapi.json`.
pub async fn llms_txt(State(ctx): State<AppCtx>) -> Response {
    let base = ctx.config().public_url_base();
    let body = format!(
        "# outhey\n\
         \n\
         Self-hostable cold email outreach. This instance: {base}\n\
         \n\
         ## Machine-readable surface\n\
         \n\
         - OpenAPI 3.1: {base}/api/v1/openapi.json\n\
         - Error catalogue: {base}/problems\n\
         - Instance info: {base}/api/v1/system/info\n\
         \n\
         ## Conventions\n\
         \n\
         - Base path /api/v1. snake_case everywhere. UUIDv7 identifiers.\n\
         - Timestamps are RFC 3339 UTC with a Z suffix. `_at` instants, `_on` dates,\n\
         \x20 `_tz` IANA zones, `_rate` floats 0-1.\n\
         - Money is integer minor units plus an ISO 4217 code. Never a float.\n\
         - Errors are RFC 9457 application/problem+json. Branch on `code`, never on\n\
         \x20 `title` or `status`. Field failures are in `errors[]`, keyed by JSON Pointer.\n\
         - Lists are keyset-paginated: limit (1-200, default 50), cursor, order, sort.\n\
         \x20 `has_more` is authoritative. `total_estimate` is an estimate and is named so.\n\
         - Send Idempotency-Key on retried writes. Replays return the stored response\n\
         \x20 with Idempotent-Replay: true. 5xx responses are never stored.\n\
         - Unknown query parameters are rejected, not ignored.\n\
         \n\
         ## What this API will not do\n\
         \n\
         - It has no contact database. Lead search and enrichment call the provider you\n\
         \x20 configured, and return provider_unconfigured when there is none.\n\
         - It has no shared warmup network. Warmup pools contain your own mailboxes.\n\
         - It has no vendor seed fleet for placement testing. Seed mailboxes are yours.\n\
         - It never returns a composite mailbox health score. Signals are named and\n\
         \x20 individually thresholded, with their inputs and sample sizes.\n"
    );
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_document_renders_and_declares_its_version() {
        let spec = ApiDoc::openapi();
        let json = spec.to_json().expect("the document serialises");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert!(
            parsed["openapi"]
                .as_str()
                .is_some_and(|version| version.starts_with("3.1")),
            "the spec must declare OpenAPI 3.1"
        );
        assert_eq!(parsed["info"]["title"], "outhey");
        assert_eq!(parsed["info"]["version"], env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn both_authentication_schemes_are_described() {
        let spec = ApiDoc::openapi();
        let json = spec.to_json().expect("serialises");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        let schemes = &parsed["components"]["securitySchemes"];
        assert_eq!(schemes["api_key"]["scheme"], "bearer");
        assert_eq!(schemes["session"]["in"], "cookie");
        assert_eq!(schemes["session"]["name"], "tp_session");
    }

    #[test]
    fn the_problem_schema_is_published_so_clients_get_a_type_for_failures() {
        let spec = ApiDoc::openapi();
        let json = spec.to_json().expect("serialises");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        let schemas = &parsed["components"]["schemas"];
        assert!(schemas.get("Problem").is_some());
        assert!(schemas.get("FieldProblem").is_some());
        assert!(schemas.get("ListEnvelope").is_some());
    }

    #[test]
    fn the_served_document_is_rendered_once_and_is_valid_json() {
        let rendered = OpenApiDocument::render(&ApiDoc::openapi());
        let parsed: serde_json::Value =
            serde_json::from_str(rendered.as_str()).expect("valid json");
        assert_eq!(parsed["info"]["title"], "outhey");
    }

    /// Both directions, against the document the router actually builds.
    ///
    /// A tag carried by an operation but absent from the catalogue renders as a
    /// bare slug with no explanation. A tag in the catalogue that no operation
    /// carries is worse: it describes a surface this build does not serve, and
    /// a reader has no way to tell that from one that is merely empty today.
    /// Four such entries (`ai`, `automations`, `jobs`, `warmup`) sat in this
    /// list while thirteen live tags had no description at all, which is how
    /// this test came to exist.
    #[test]
    fn tags_and_operations_agree() {
        let spec = crate::router::openapi_spec();
        let json = spec.to_json().expect("serialises");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");

        // Hoisted: an item declared after statements reads as if it were
        // scoped to them, when it exists from the start of the block.
        #[allow(
            clippy::items_after_statements,
            reason = "kept beside its only use; moving it to module scope would separate the \
                      HTTP method list from the loop that walks it"
        )]
        const METHODS: [&str; 8] = [
            "get", "put", "post", "delete", "options", "head", "patch", "trace",
        ];
        let mut used: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for item in parsed["paths"]
            .as_object()
            .expect("the document has paths")
            .values()
        {
            let Some(item) = item.as_object() else {
                continue;
            };
            for (method, operation) in item {
                if !METHODS.contains(&method.as_str()) {
                    continue;
                }
                for tag in operation["tags"].as_array().into_iter().flatten() {
                    if let Some(tag) = tag.as_str() {
                        used.insert(tag.to_owned());
                    }
                }
            }
        }
        assert!(
            !used.is_empty(),
            "no operation carried a tag — this check would pass vacuously"
        );

        let described: std::collections::BTreeSet<String> = parsed["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|tag| tag["name"].as_str())
            .map(str::to_owned)
            .collect();

        let undescribed: Vec<&String> = used.difference(&described).collect();
        assert!(
            undescribed.is_empty(),
            "operations carry tags with no description: {undescribed:?}"
        );

        let unused: Vec<&String> = described.difference(&used).collect();
        assert!(
            unused.is_empty(),
            "the tag catalogue describes surfaces no operation serves: {unused:?}"
        );
    }

    #[test]
    fn the_description_states_the_conventions_a_client_must_know() {
        let spec = ApiDoc::openapi();
        let description = spec.info.description.unwrap_or_default();
        for phrase in ["RFC 9457", "JSON Pointer", "keyset", "Idempotency-Key"] {
            assert!(description.contains(phrase), "`{phrase}` is not documented");
        }
    }
}
