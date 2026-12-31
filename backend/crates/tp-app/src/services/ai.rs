//! AI personalisation: prompts, versions, generations, briefs — and the model
//! seam they all sit behind.
//!
//! # The preview loop is the point
//!
//! The one genuinely good thing about the parity target's AI column writer is
//! that you can run a prompt against a handful of rows, read what came back,
//! and *then* decide whether to spend the other ten thousand calls. That loop
//! is [`AiService::preview`], and it writes nothing: no `ai_generation` rows, no
//! cells, no cost ledger. A preview that quietly persisted would turn "let me
//! see what this does" into "I have now paid for and stored ten thousand lines
//! I have not read".
//!
//! # Nothing here ever invents a generation
//!
//! With no provider configured, every generation path returns
//! [`ModelError::Unconfigured`] and the HTTP layer renders it as
//! `422 llm_unconfigured`. It does not fall back to the template with the
//! placeholders stripped, or to the lead's company name, or to anything else
//! that would look like output. Personalisation that silently produces garbage
//! for three per cent of rows is a deliverability problem an operator finds out
//! about from a spam folder, and a refusal they can read is cheaper than that
//! by several orders of magnitude.
//!
//! The same rule governs preconditions: a row whose declared inputs are missing
//! is `skipped_no_input` at zero cost, never a call with an empty slot in the
//! prompt. `ai_generation_skip_free_chk` enforces the zero.
//!
//! # Bring your own model, and nothing else
//!
//! [`PersonalizationModel`] is the whole vendor surface: one method, no vendor
//! in the signature. [`HttpModel`] implements it over the operator's own
//! endpoint — an OpenAI-compatible `/chat/completions` (which covers Ollama,
//! vLLM, LM Studio, Azure and `OpenAI` itself) or Anthropic's `/v1/messages`.
//! Every request goes through the egress guard, under a purpose chosen by
//! **who supplied the base URL** ([`Provenance`]). `TP_LLM_BASE_URL` is
//! [`Purpose::OperatorConfigured`], so a base URL pointed at `127.0.0.1:11434`
//! works and prospect data never leaves the network. A `base_url` written
//! through `PUT /providers/llm/{slug}` is [`Purpose::Integration`] instead,
//! because any member with `integration:write` can set it and an endpoint a
//! tenant chose is not an endpoint the operator chose — a workspace Ollama on a
//! private address needs a `TP_EGRESS_ALLOW_CIDRS` entry, which is the
//! graduated control and not a blanket one. There is no vendor-managed
//! inference path and no credit resale: the key is the operator's, the endpoint
//! is the operator's, and the bill is the operator's.
//!
//! # Cost is recorded or it is absent
//!
//! Providers report tokens; almost none report money. So the cost of a run is
//! computed from the operator's own rate card
//! (`provider.rate_card`, see [`RATE_CARD_SHAPE`]) and marked
//! `operator_rate_card`. With no rate card the row stores zero and
//! `cost_source = 'none'`, which reads as "nobody priced this" and not as
//! "this was free". Inventing a per-token price would make every spend figure
//! in the product a fabrication.

pub mod replies;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rust_decimal::Decimal;
use secrecy::{ExposeSecret as _, SecretString};
use tp_db::repo::ai_prompt::{
    AiGenerationRow, AiPromptRow, AiPromptVersionRow, GenerationUsageRow, LlmProviderRow,
    NewGeneration, NewPrompt, NewPromptVersion, PromptPatch,
};
use tp_db::repo::brief::{BriefPatch, BriefRow, NewBrief};
use tp_db::repo::lead::LeadRow;
use tp_db::repo::{ai_prompt, brief, lead};
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::{
    AiGenerationId, AiPromptId, AiPromptVersionId, BriefId, LeadId, ProviderId, UserId, WorkspaceId,
};
use tp_mail::egress::Purpose;
use url::Url;

use crate::AppCtx;
use crate::services::agent::ModelError;
use crate::services::domain::egress_guard;

/// The shape `provider.rate_card` is read in.
///
/// ```json
/// { "claude-opus-5": { "input_per_million": "5", "output_per_million": "25" } }
/// ```
///
/// Prices are strings so no float rounding is ever applied to money, and the
/// currency is `provider.rate_card_currency` — one currency per provider,
/// because summing two is the bug that makes a spend report meaningless. A
/// model with no entry is priced `none`, not zero.
pub const RATE_CARD_SHAPE: &str =
    r#"{"<model_id>": {"input_per_million": "<decimal>", "output_per_million": "<decimal>"}}"#;

/// The most rows a preview may touch.
///
/// Ten is a sample an operator will actually read. A "preview" of five hundred
/// rows is a run that skipped the review step and called itself something else.
pub const MAX_PREVIEW_ROWS: usize = 10;

/// The most rows one committed generation call may touch.
///
/// The synchronous path is bounded on purpose: a run larger than this is a job,
/// and this module does not have one. Returning `422` with the cap named is
/// honest; accepting fifty thousand ids and timing out is not.
pub const MAX_GENERATE_ROWS: usize = 200;

/// A preview must stay smaller than a commit, and small enough to read.
///
/// Enforced at compile time rather than by a test: if the caps ever met, `preview`
/// would be `generate` without the record — a way to spend the whole budget by
/// accident — and that must fail the build, not one test run someone can skip.
const _: () = assert!(
    MAX_PREVIEW_ROWS < MAX_GENERATE_ROWS,
    "MAX_PREVIEW_ROWS must stay below MAX_GENERATE_ROWS"
);
const _: () = assert!(
    MAX_PREVIEW_ROWS <= 10,
    "a preview larger than ten rows is not a sample anyone reads"
);

/// How long a single model call may take before it is abandoned.
pub const MODEL_TIMEOUT: Duration = Duration::from_mins(2);

/// The Anthropic API version header value this client sends.
const ANTHROPIC_VERSION: &str = "2023-06-01";

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

/// Everything the AI surface can fail with.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    /// Persistence failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// No such prompt, version, generation or brief in this workspace.
    #[error("not found")]
    NotFound,
    /// The prompt has no current version, so there is nothing to run.
    #[error("this prompt has no active version yet")]
    NoActiveVersion,
    /// The requested set of leads is larger than the endpoint's cap.
    #[error("{requested} rows requested; this endpoint runs at most {allowed} at a time")]
    TooManyRows {
        /// What was asked for.
        requested: usize,
        /// What is allowed.
        allowed: usize,
    },
    /// A review verdict that is not one the schema admits.
    #[error("`{0}` is not a review state")]
    BadReviewState(String),
    /// The model is not configured, or the call failed.
    #[error(transparent)]
    Model(#[from] ModelError),
}

// ─────────────────────────────────────────────────────────────────────────────
// The model seam
// ─────────────────────────────────────────────────────────────────────────────

/// One completion request, already rendered.
#[derive(Debug, Clone)]
pub struct CompletionRequest {
    /// The grounding context — the brief, rendered once per run.
    pub system: Option<String>,
    /// The rendered template for this one lead.
    pub prompt: String,
    /// The model id the prompt version pinned. Free text: this product does not
    /// carry a model list that goes stale.
    pub model_id: String,
    /// The version's ceiling on output length.
    pub max_output_tokens: Option<i32>,
    /// Provider-specific knobs, passed through untouched.
    pub params: serde_json::Value,
}

/// What a model returned.
#[derive(Debug, Clone)]
pub struct Completion {
    /// The text.
    pub text: String,
    /// What the endpoint answered as. Compared against the requested id so
    /// silent routing to a different model is visible rather than assumed away.
    pub model_id_returned: Option<String>,
    /// Prompt tokens, as reported. `None` when the endpoint did not say.
    pub tokens_in: Option<i32>,
    /// Completion tokens, as reported.
    pub tokens_out: Option<i32>,
    /// The reported `OpenRouter` charge in millionths of a US dollar.
    pub cost_micros: Option<i64>,
}

/// Bring your own model. One method, no vendor in the signature.
#[async_trait::async_trait]
pub trait PersonalizationModel: Send + Sync + std::fmt::Debug {
    /// Generate one cell.
    async fn complete(&self, request: &CompletionRequest) -> Result<Completion, ModelError>;
}

/// Which wire protocol an adapter speaks.
///
/// Two protocols cover every endpoint the product claims to support: Anthropic's
/// `/v1/messages`, and the OpenAI-compatible `/chat/completions` that `OpenAI`,
/// Azure, Ollama, vLLM and LM Studio all serve. An adapter slug outside this
/// set is refused by name rather than guessed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// `POST {base}/v1/messages`, `x-api-key` + `anthropic-version`.
    Anthropic,
    /// `POST {base}/chat/completions`, `Authorization: Bearer`.
    OpenAiCompatible,
}

impl Wire {
    /// Resolve an adapter slug to a protocol.
    ///
    /// `None` means "this build has no client for that adapter", which the
    /// caller reports verbatim. Silently falling back to one of the two would
    /// send a differently-shaped body to an endpoint that rejects it, and the
    /// operator would read the resulting 400 as their key being wrong.
    #[must_use]
    pub fn for_slug(slug: &str) -> Option<Self> {
        match slug {
            "anthropic" => Some(Self::Anthropic),
            "openrouter" | "openai" | "openai_compatible" | "azure_openai" | "ollama" | "vllm"
            | "lmstudio" => Some(Self::OpenAiCompatible),
            _ => None,
        }
    }

    /// The default base URL for adapters that have one.
    ///
    /// Local servers have no default on purpose: an unset `base_url` for
    /// `ollama` is a misconfiguration, and defaulting it to `localhost` would
    /// make the failure a connection refused from inside the container rather
    /// than a legible "you did not set a base URL".
    #[must_use]
    pub const fn default_base_url(slug: &str) -> Option<&'static str> {
        match slug.as_bytes() {
            b"anthropic" => Some("https://api.anthropic.com"),
            b"openai" => Some("https://api.openai.com/v1"),
            b"openrouter" => Some(replies::BASE_URL),
            _ => None,
        }
    }
}

/// Who chose this endpoint's `base_url`.
///
/// **This is a security boundary, not a label.** It selects the egress purpose,
/// and the two answers are not interchangeable:
///
/// * [`Provenance::Instance`] — the URL came from `TP_LLM_BASE_URL`, which only
///   somebody with the process environment can set. That is the same trust
///   level as the S3 endpoint and the SMTP relay, so it maps to
///   [`Purpose::OperatorConfigured`] and a private address like
///   `http://127.0.0.1:11434` is allowed, which is what makes local Ollama work.
/// * [`Provenance::Workspace`] — the URL came from a `provider` row written
///   through `PUT /providers/llm/{slug}`, which any member holding
///   `integration:write` can call. That is a tenant-supplied string and gets
///   [`Purpose::Integration`]: HTTPS only, port 443, and no private, loopback or
///   link-local destination unless the operator allow-listed the CIDR.
///
/// Treating the second as the first is a server-side request forgery: a member
/// could point `base_url` at `http://169.254.169.254/` and have the instance dial
/// its own cloud metadata service, returning up to 400 characters of whatever
/// answered in the `ModelError::Failed` detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Set in the process environment by the operator.
    Instance,
    /// Set through the API by a workspace member.
    Workspace,
}

impl Provenance {
    /// The egress purpose this provenance is entitled to.
    #[must_use]
    pub const fn purpose(self) -> Purpose {
        match self {
            Self::Instance => Purpose::OperatorConfigured,
            Self::Workspace => Purpose::Integration,
        }
    }
}

/// A resolved endpoint: where to call, how to authenticate, what to say.
#[derive(Clone)]
pub struct ModelEndpoint {
    /// Adapter slug, as the operator configured it.
    pub slug: String,
    /// Which protocol that slug speaks.
    pub wire: Wire,
    /// The base URL.
    pub base_url: Url,
    /// Who supplied [`Self::base_url`]. Decides the egress purpose; see
    /// [`Provenance`].
    pub provenance: Provenance,
    /// The operator's key. `None` is legitimate — a local server usually needs
    /// none, and sending an empty `Authorization` is worse than sending none.
    pub api_key: Option<SecretString>,
    /// Per-call timeout.
    pub timeout: Duration,
}

// The hand-written impl exists for exactly one reason: `api_key` must never
// reach a log. It is reported as the boolean `has_api_key`, which is what an
// operator debugging "did it pick up my key?" actually needs, and the secret
// itself is not formatted at all. Every other field is printed in full.
impl std::fmt::Debug for ModelEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelEndpoint")
            .field("slug", &self.slug)
            .field("wire", &self.wire)
            .field("base_url", &self.base_url.as_str())
            .field("provenance", &self.provenance)
            .field("has_api_key", &self.api_key.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// The operator's own endpoint, called through the egress guard.
#[derive(Debug, Clone)]
pub struct HttpModel {
    endpoint: ModelEndpoint,
    guard: Arc<tp_mail::egress::EgressGuard>,
    traces: crate::workflow_traces::WorkflowTraces,
    limited_instance: Option<AppCtx>,
    task: &'static str,
}

impl HttpModel {
    /// Build one.
    #[must_use]
    pub fn new(endpoint: ModelEndpoint, guard: Arc<tp_mail::egress::EgressGuard>) -> Self {
        Self {
            endpoint,
            guard,
            traces: crate::workflow_traces::WorkflowTraces::default(),
            limited_instance: None,
            task: "personalization",
        }
    }

    fn for_task(mut self, task: &'static str) -> Self {
        self.task = task;
        self
    }

    /// The URL this call goes to.
    fn target(&self) -> Result<Url, ModelError> {
        let path = match self.endpoint.wire {
            Wire::Anthropic => "v1/messages",
            Wire::OpenAiCompatible => "chat/completions",
        };
        // `join` on a base that does not end in `/` replaces the last segment,
        // which turns `…/v1` into `…/chat/completions`. Normalising here is the
        // difference between an operator's `base_url` working as typed and a
        // 404 they have to guess at.
        let mut base = self.endpoint.base_url.clone();
        if !base.path().ends_with('/') {
            let with_slash = format!("{}/", base.path());
            base.set_path(&with_slash);
        }
        base.join(path)
            .map_err(|error| ModelError::Failed(format!("base_url is not usable: {error}")))
    }

    /// The auth and protocol headers for this adapter.
    fn headers(&self) -> Result<HeaderMap, ModelError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(key) = self.endpoint.api_key.as_ref() {
            let raw = key.expose_secret();
            match self.endpoint.wire {
                Wire::Anthropic => {
                    let mut value = HeaderValue::from_str(raw).map_err(|_| {
                        ModelError::Failed(
                            "the stored API key is not a legal HTTP header value".to_owned(),
                        )
                    })?;
                    value.set_sensitive(true);
                    headers.insert(HeaderName::from_static("x-api-key"), value);
                    headers.insert(
                        HeaderName::from_static("anthropic-version"),
                        HeaderValue::from_static(ANTHROPIC_VERSION),
                    );
                }
                Wire::OpenAiCompatible => {
                    let mut value =
                        HeaderValue::from_str(&format!("Bearer {raw}")).map_err(|_| {
                            ModelError::Failed(
                                "the stored API key is not a legal HTTP header value".to_owned(),
                            )
                        })?;
                    value.set_sensitive(true);
                    headers.insert(reqwest::header::AUTHORIZATION, value);
                }
            }
        } else if self.endpoint.wire == Wire::Anthropic {
            headers.insert(
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(ANTHROPIC_VERSION),
            );
        }
        Ok(headers)
    }

    /// The request body for this adapter.
    fn body(&self, request: &CompletionRequest) -> serde_json::Value {
        let max_tokens = request.max_output_tokens.unwrap_or(1024).max(1);
        let mut body = match self.endpoint.wire {
            Wire::Anthropic => {
                let mut object = serde_json::json!({
                    "model": request.model_id,
                    "max_tokens": max_tokens,
                    "messages": [{"role": "user", "content": request.prompt}],
                });
                if let Some(system) = request.system.as_ref()
                    && let Some(map) = object.as_object_mut()
                {
                    map.insert(
                        "system".to_owned(),
                        serde_json::Value::String(system.clone()),
                    );
                }
                object
            }
            Wire::OpenAiCompatible => {
                let mut messages = Vec::new();
                if let Some(system) = request.system.as_ref() {
                    messages.push(serde_json::json!({"role": "system", "content": system}));
                }
                messages.push(serde_json::json!({"role": "user", "content": request.prompt}));
                serde_json::json!({
                    "model": request.model_id,
                    "max_tokens": max_tokens,
                    "messages": messages,
                })
            }
        };
        // The version's `params` are merged last and win. They are the
        // operator's own knobs for their own endpoint; this client does not
        // curate them, because the moment it does, every new provider parameter
        // needs a release here before an operator can use it.
        if let (Some(target), Some(extra)) = (body.as_object_mut(), request.params.as_object()) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        body
    }

    /// Pull the text and the token counts out of whichever shape came back.
    fn parse(&self, payload: &serde_json::Value) -> Result<Completion, ModelError> {
        let (text, tokens_in, tokens_out) = match self.endpoint.wire {
            Wire::Anthropic => {
                let text = payload
                    .get("content")
                    .and_then(serde_json::Value::as_array)
                    .map(|blocks| {
                        blocks
                            .iter()
                            .filter(|block| {
                                block.get("type").and_then(serde_json::Value::as_str)
                                    == Some("text")
                            })
                            .filter_map(|block| {
                                block.get("text").and_then(serde_json::Value::as_str)
                            })
                            .collect::<Vec<_>>()
                            .join("")
                    })
                    .unwrap_or_default();
                let usage = payload.get("usage");
                (
                    text,
                    read_token_count(usage, "input_tokens"),
                    read_token_count(usage, "output_tokens"),
                )
            }
            Wire::OpenAiCompatible => {
                let text = payload
                    .get("choices")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|choices| choices.first())
                    .and_then(|choice| choice.get("message"))
                    .and_then(|message| message.get("content"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let usage = payload.get("usage");
                (
                    text,
                    read_token_count(usage, "prompt_tokens"),
                    read_token_count(usage, "completion_tokens"),
                )
            }
        };
        if text.trim().is_empty() {
            // An empty answer is a failure, not a cell. Storing it would write
            // an empty personalisation slot into a campaign, which is the exact
            // outcome the mandatory fallback exists to prevent.
            return Err(ModelError::Failed(
                "the endpoint returned no text for this row".to_owned(),
            ));
        }
        Ok(Completion {
            text,
            model_id_returned: payload
                .get("model")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            tokens_in,
            tokens_out,
            cost_micros: (self.endpoint.slug == "openrouter")
                .then(|| replies::usage_cost(payload))
                .flatten(),
        })
    }
}

/// Read one usage counter, clamped into `i32` and never negative.
fn read_token_count(usage: Option<&serde_json::Value>, key: &str) -> Option<i32> {
    usage
        .and_then(|value| value.get(key))
        .and_then(serde_json::Value::as_i64)
        .map(|count| i32::try_from(count.max(0)).unwrap_or(i32::MAX))
}

#[async_trait::async_trait]
impl PersonalizationModel for HttpModel {
    async fn complete(&self, request: &CompletionRequest) -> Result<Completion, ModelError> {
        self.traces
            .model(
                self.task,
                &self.endpoint.slug,
                &request.model_id,
                self.request_completion(request),
            )
            .await
    }
}

impl HttpModel {
    async fn request_completion(
        &self,
        request: &CompletionRequest,
    ) -> Result<Completion, ModelError> {
        let url = self.target()?;
        let headers = self.headers()?;
        if let Some(ctx) = &self.limited_instance {
            let unavailable = || {
                ModelError::Failed("Cannot check the model request limit. Try again.".to_owned())
            };
            if !ai_prompt::reserve_instance_call(
                ctx.pool(),
                ctx.now(),
                ctx.config().llm.max_monthly_calls,
            )
            .await
            .map_err(|_| unavailable())?
            {
                return Err(ModelError::MonthlyLimit);
            }
        }
        // The guard resolves, validates every answer and pins the address, so
        // the client cannot be re-pointed by a DNS answer that changes between
        // the check and the connect. The purpose comes from who supplied the
        // base URL, never a constant: a workspace-written endpoint is
        // tenant-controlled input and must not inherit the private-range
        // latitude that `.env` gets.
        let client = self
            .guard
            .http_client(self.endpoint.provenance.purpose(), &url)
            .await
            .map_err(|error| {
                ModelError::Failed(format!("the endpoint is not reachable: {error}"))
            })?;
        let response = client
            .post(url)
            .timeout(self.endpoint.timeout)
            .headers(headers)
            .json(&self.body(request))
            .send()
            .await
            .map_err(|error| ModelError::Failed(format!("the endpoint did not answer: {error}")))?;

        let status = response.status();
        let body = response.text().await.map_err(|error| {
            ModelError::Failed(format!("the answer could not be read: {error}"))
        })?;
        if !status.is_success() {
            // The provider's own message is carried through verbatim and
            // truncated. An operator debugging their own key needs to read what
            // their own vendor said, not our paraphrase of it.
            let truncated: String = body.chars().take(400).collect();
            let detail: &str = if truncated.trim().is_empty() {
                "no body"
            } else {
                &truncated
            };
            return Err(ModelError::Failed(format!(
                "{} answered {}: {detail}",
                self.endpoint.slug, status
            )));
        }
        let payload: serde_json::Value = serde_json::from_str(&body)
            .map_err(|error| ModelError::Failed(format!("the answer was not JSON: {error}")))?;
        self.parse(&payload)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Templates, preconditions, validators
// ─────────────────────────────────────────────────────────────────────────────

/// The flattened facts one lead offers a template.
///
/// Built-in columns under their own names, custom fields under
/// `custom_fields.<key>` — the same addressing the segment filter compiler
/// uses, so a field an operator can filter on is a field they can interpolate.
#[must_use]
pub fn lead_facts(row: &LeadRow) -> BTreeMap<String, String> {
    let mut facts = BTreeMap::new();
    let mut put = |key: &str, value: Option<&str>| {
        if let Some(text) = value
            && !text.trim().is_empty()
        {
            facts.insert(key.to_owned(), text.to_owned());
        }
    };
    put("email", row.email.as_deref());
    put("first_name", row.first_name.as_deref());
    put("last_name", row.last_name.as_deref());
    put("full_name", row.full_name.as_deref());
    put("title", row.title.as_deref());
    put("seniority", row.seniority.as_deref());
    put("department", row.department.as_deref());
    put("linkedin_url", row.linkedin_url.as_deref());
    put("company_name", row.company_name.as_deref());
    put("company_domain", row.company_domain.as_deref());
    put("website", row.website.as_deref());
    put("industry", row.industry.as_deref());
    put("city", row.city.as_deref());
    put("state", row.state.as_deref());
    put("country", row.country.as_deref());
    // `put` holds `&mut facts`; that borrow ends here at its last call, so
    // `facts` is usable again below without an explicit `drop`.
    if let Some(count) = row.employee_count {
        facts.insert("employee_count".to_owned(), count.to_string());
    }
    if let Some(custom) = row.custom.as_object() {
        for (key, value) in custom {
            let rendered = match value {
                serde_json::Value::String(text) => text.clone(),
                serde_json::Value::Null => continue,
                other => other.to_string(),
            };
            if !rendered.trim().is_empty() {
                facts.insert(format!("custom_fields.{key}"), rendered);
            }
        }
    }
    facts
}

/// One rendered template, with the placeholders it could not fill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The text, with every resolvable placeholder substituted.
    pub text: String,
    /// The placeholder names that had no value. Reported rather than silently
    /// blanked, because an operator whose prompt says "at `{{company_name}}`"
    /// needs to know which rows would have said "at ".
    pub missing: Vec<String>,
}

/// Substitute `{{ name }}` placeholders from `facts`.
///
/// A placeholder with no value renders as the empty string **and** is recorded
/// in `missing`; the run plan turns a missing *declared* input into
/// `skipped_no_input` before any token is spent, so the blank never reaches a
/// model. An unterminated `{{` is left verbatim — a template the operator can
/// see is broken beats a silent truncation at the first brace.
#[must_use]
pub fn render(template: &str, facts: &BTreeMap<String, String>) -> Rendered {
    let mut out = String::with_capacity(template.len());
    let mut missing = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        let (before, from_open) = rest.split_at(open);
        out.push_str(before);
        let after_open = from_open.get(2..).unwrap_or_default();
        let Some(close) = after_open.find("}}") else {
            out.push_str(from_open);
            return Rendered { text: out, missing };
        };
        let name = after_open.get(..close).unwrap_or_default().trim();
        match facts.get(name) {
            Some(value) => out.push_str(value),
            None => {
                if !missing.iter().any(|seen| seen == name) {
                    missing.push(name.to_owned());
                }
            }
        }
        rest = after_open
            .get(close.saturating_add(2)..)
            .unwrap_or_default();
    }
    out.push_str(rest);
    Rendered { text: out, missing }
}

/// Every placeholder a template names, in order of first appearance.
///
/// The API uses this to answer "which fields does this prompt read" without
/// running it — the input-coverage line an operator sees before committing.
#[must_use]
pub fn template_placeholders(template: &str) -> Vec<String> {
    let empty = BTreeMap::new();
    render(template, &empty).missing
}

/// A declared post-generation check.
///
/// Guardrails are validators, not prompt text: a model asked nicely not to
/// exceed 200 characters will sometimes exceed 200 characters, and the only
/// thing that reliably stops it reaching a prospect is a check on the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validator {
    /// At most N characters.
    MaxChars(usize),
    /// At least N characters.
    MinChars(usize),
    /// Must not contain this text, case-insensitively.
    Forbid(String),
    /// Must contain this text, case-insensitively.
    RequireContains(String),
    /// No line breaks — for a column rendered into a subject line.
    SingleLine,
    /// No `{{` left in the output: the model echoed the template back.
    NoUnrenderedPlaceholder,
}

impl Validator {
    /// The stable name recorded in `ai_generation.validator_failures`.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::MaxChars(n) => format!("max_chars:{n}"),
            Self::MinChars(n) => format!("min_chars:{n}"),
            Self::Forbid(text) => format!("forbid:{text}"),
            Self::RequireContains(text) => format!("require_contains:{text}"),
            Self::SingleLine => "single_line".to_owned(),
            Self::NoUnrenderedPlaceholder => "no_unrendered_placeholder".to_owned(),
        }
    }

    /// Does this output pass?
    #[must_use]
    pub fn passes(&self, output: &str) -> bool {
        match self {
            Self::MaxChars(n) => output.chars().count() <= *n,
            Self::MinChars(n) => output.chars().count() >= *n,
            Self::Forbid(text) => !output.to_lowercase().contains(&text.to_lowercase()),
            Self::RequireContains(text) => output.to_lowercase().contains(&text.to_lowercase()),
            Self::SingleLine => !output.contains('\n') && !output.contains('\r'),
            Self::NoUnrenderedPlaceholder => !output.contains("{{"),
        }
    }
}

/// The validators a version declares, plus the entries this build cannot read.
///
/// An unreadable entry becomes an advisory flag rather than being dropped. A
/// validator the operator declared and the product silently ignored is worse
/// than no validator at all: they believe the check is running.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorSet {
    /// The checks this build will run.
    pub checks: Vec<Validator>,
    /// Names of declared entries this build does not implement.
    pub unrecognised: Vec<String>,
}

/// Parse `ai_prompt_version.validators`.
#[must_use]
pub fn parse_validators(declared: &serde_json::Value) -> ValidatorSet {
    let mut set = ValidatorSet::default();
    let Some(entries) = declared.as_array() else {
        return set;
    };
    for entry in entries {
        let kind = entry.get("kind").and_then(serde_json::Value::as_str);
        let number = entry
            .get("value")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| usize::try_from(value).ok());
        let text = entry
            .get("value")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        match (kind, number, text) {
            (Some("max_chars"), Some(n), _) => set.checks.push(Validator::MaxChars(n)),
            (Some("min_chars"), Some(n), _) => set.checks.push(Validator::MinChars(n)),
            (Some("forbid"), _, Some(value)) => set.checks.push(Validator::Forbid(value)),
            (Some("require_contains"), _, Some(value)) => {
                set.checks.push(Validator::RequireContains(value));
            }
            (Some("single_line"), _, _) => set.checks.push(Validator::SingleLine),
            (Some("no_unrendered_placeholder"), _, _) => {
                set.checks.push(Validator::NoUnrenderedPlaceholder);
            }
            (Some(other), _, _) => set.unrecognised.push(other.to_owned()),
            (None, _, _) => set.unrecognised.push("<no kind>".to_owned()),
        }
    }
    set
}

/// Which declared inputs a lead is missing.
///
/// This is the whole precondition machinery, and it is deliberately one rule:
/// a declared input must be present and non-empty. The `preconditions` column
/// exists for richer rules and this build does not read it — see the module's
/// gap note rather than assuming a rule you wrote there is being enforced.
#[must_use]
pub fn missing_inputs(declared: &[String], facts: &BTreeMap<String, String>) -> Vec<String> {
    declared
        .iter()
        .filter(|field| !facts.contains_key(field.as_str()))
        .cloned()
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Grounding
// ─────────────────────────────────────────────────────────────────────────────

/// Render a brief into the system message that grounds a generation.
///
/// Only the fields the operator filled in appear. An empty brief renders to
/// `None` — a prompt run against nothing is grounded on nothing, and the
/// preview says so rather than pretending the model knows the offer.
#[must_use]
pub fn brief_context(row: Option<&BriefRow>) -> Option<String> {
    let row = row?;
    let mut out = String::new();
    let mut section = |label: &str, value: Option<&str>| {
        if let Some(text) = value
            && !text.trim().is_empty()
        {
            out.push_str(label);
            out.push_str(": ");
            out.push_str(text.trim());
            out.push('\n');
        }
    };
    section("Tone", row.tone.as_deref());
    section("Offer", row.offer.as_deref());
    section("Audience", row.audience.as_deref());
    section("Qualifying criteria", row.qualifying_criteria.as_deref());
    section(
        "Disqualifying criteria",
        row.disqualifying_criteria.as_deref(),
    );
    section("Company context", row.company_context.as_deref());
    // `section` holds `&mut out`; that borrow ends here at its last call, so
    // `out` is usable again below without an explicit `drop`.
    if let Some(facts) = row.facts.as_array()
        && !facts.is_empty()
    {
        out.push_str("Verifiable facts (the only claims you may make):\n");
        for fact in facts {
            let rendered = match fact {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            if !rendered.trim().is_empty() {
                out.push_str("- ");
                out.push_str(rendered.trim());
                out.push('\n');
            }
        }
    }
    if out.trim().is_empty() {
        None
    } else {
        Some(out)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Cost
// ─────────────────────────────────────────────────────────────────────────────

/// What one call cost, and who says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostLine {
    /// The amount.
    pub amount: Decimal,
    /// The currency, when there is one.
    pub currency: Option<String>,
    /// One of `provider_reported`, `operator_rate_card`, `none`.
    pub source: &'static str,
}

impl CostLine {
    /// The honest answer when nobody priced the call.
    #[must_use]
    pub const fn unpriced() -> Self {
        Self {
            amount: Decimal::ZERO,
            currency: None,
            source: "none",
        }
    }
}

/// Price a call from the operator's own rate card.
///
/// Returns [`CostLine::unpriced`] whenever the card has no entry for this
/// model, or no currency, or the numbers do not parse. Every one of those is a
/// missing fact, and a missing fact is reported as missing.
#[must_use]
pub fn price(
    rate_card: &serde_json::Value,
    currency: Option<&str>,
    model_id: &str,
    tokens_in: i32,
    tokens_out: i32,
) -> CostLine {
    let Some(entry) = rate_card.get(model_id) else {
        return CostLine::unpriced();
    };
    let Some(currency) = currency else {
        return CostLine::unpriced();
    };
    let rate = |key: &str| -> Option<Decimal> {
        entry
            .get(key)
            .and_then(serde_json::Value::as_str)
            .and_then(|text| text.parse::<Decimal>().ok())
    };
    let (Some(per_in), Some(per_out)) = (rate("input_per_million"), rate("output_per_million"))
    else {
        return CostLine::unpriced();
    };
    let million = Decimal::from(1_000_000_u32);
    let amount = (Decimal::from(tokens_in.max(0)) * per_in
        + Decimal::from(tokens_out.max(0)) * per_out)
        / million;
    CostLine {
        amount: amount.max(Decimal::ZERO),
        currency: Some(currency.to_owned()),
        source: "operator_rate_card",
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Run outcomes
// ─────────────────────────────────────────────────────────────────────────────

/// What happened for one lead, before anything was written down.
#[derive(Debug, Clone)]
pub struct GenerationOutcome {
    /// The lead.
    pub lead_id: LeadId,
    /// The prompt exactly as it was sent, so a bad answer is reproducible.
    pub rendered_prompt: String,
    /// One of `ai_prompt::GENERATION_STATUSES`.
    pub status: &'static str,
    /// The text, when there is any.
    pub output: Option<String>,
    /// Declared inputs this lead did not have.
    pub missing_inputs: Vec<String>,
    /// Validators the output failed.
    pub validator_failures: Vec<String>,
    /// Non-blocking observations, including unrecognised validator names.
    pub advisory_flags: Vec<String>,
    /// Prompt tokens.
    pub tokens_in: i32,
    /// Completion tokens.
    pub tokens_out: i32,
    /// What it cost.
    pub cost: CostLine,
    /// What the endpoint answered as.
    pub model_id_returned: Option<String>,
    /// When the model answered.
    pub generated_at: Option<DateTime<Utc>>,
    /// Why it failed, when it did. Never rendered as output.
    pub error: Option<String>,
}

/// A dry run: what a prompt would produce, and what it would cost.
#[derive(Debug, Clone)]
pub struct PreviewRun {
    /// Which version was exercised.
    pub version: AiPromptVersionRow,
    /// Whether a brief grounded it, and which one.
    pub brief_id: Option<BriefId>,
    /// Per-lead results.
    pub outcomes: Vec<GenerationOutcome>,
}

/// Whether this instance can generate at all, and on whose key.
#[derive(Debug, Clone)]
pub struct ModelStatus {
    /// UTC reset time when the instance key has no calls left this month.
    pub limit_resets_at: Option<DateTime<Utc>>,
    /// Whether a call would be attempted.
    pub configured: bool,
    /// Where the configuration came from: `workspace_provider`, `instance` or
    /// `none`.
    pub source: &'static str,
    /// The adapter slug.
    pub provider: Option<String>,
    /// The default model, when one is set.
    pub model_id: Option<String>,
    /// The endpoint, so an operator can see it points where they think.
    pub base_url: Option<String>,
    /// Whether that endpoint is a private address — the case in which prospect
    /// data does not leave the network.
    pub is_local: bool,
    /// Whether the operator's rate card can price this model's calls. `false`
    /// means spend will be reported as `none`, not as zero.
    pub has_rate_card: bool,
    /// Plain-language explanation, shown verbatim.
    pub detail: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Service
// ─────────────────────────────────────────────────────────────────────────────

/// An owned prompt, ready to cross a transaction boundary.
///
/// The repository takes borrowed `&str`s — the right shape for a query — but a
/// transaction closure has to be `'static`, so the service owns the strings and
/// lends them inside. Two shapes for one thing, and this is the seam.
#[derive(Debug, Clone)]
pub struct PromptDraft {
    /// Primary key.
    pub id: AiPromptId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Name.
    pub name: String,
    /// Destination column.
    pub output_custom_field_id: Option<tp_domain::ids::CustomFieldId>,
    /// One of `ai_prompt::FALLBACK_KINDS`.
    pub fallback_kind: String,
    /// `None` exactly when the kind is `exclude_lead`.
    pub fallback_value: Option<String>,
    /// Whether a human must read the output.
    pub require_review: bool,
}

impl PromptDraft {
    /// Lend the strings to a query.
    #[must_use]
    pub fn as_new(&self) -> NewPrompt<'_> {
        NewPrompt {
            id: self.id,
            workspace_id: self.workspace_id,
            name: &self.name,
            output_custom_field_id: self.output_custom_field_id,
            fallback_kind: &self.fallback_kind,
            fallback_value: self.fallback_value.as_deref(),
            require_review: self.require_review,
        }
    }
}

/// An owned prompt version, ready to cross a transaction boundary.
#[derive(Debug, Clone)]
pub struct VersionDraft {
    /// Primary key.
    pub id: AiPromptVersionId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The prompt this revises.
    pub ai_prompt_id: AiPromptId,
    /// The template.
    pub template: String,
    /// Which provider, when the operator pinned one.
    pub provider_id: Option<ProviderId>,
    /// Which model.
    pub model_id: String,
    /// Provider knobs.
    pub params: serde_json::Value,
    /// Declared inputs.
    pub input_fields: Vec<String>,
    /// Declared preconditions.
    pub preconditions: serde_json::Value,
    /// Declared validators.
    pub validators: serde_json::Value,
    /// Output ceiling.
    pub max_output_tokens: Option<i32>,
    /// Author.
    pub author_user_id: Option<UserId>,
}

impl VersionDraft {
    /// Lend the strings to a query.
    #[must_use]
    pub fn as_new(&self) -> NewPromptVersion<'_> {
        NewPromptVersion {
            id: self.id,
            workspace_id: self.workspace_id,
            ai_prompt_id: self.ai_prompt_id,
            template: &self.template,
            provider_id: self.provider_id,
            model_id: &self.model_id,
            params: &self.params,
            input_fields: &self.input_fields,
            preconditions: &self.preconditions,
            validators: &self.validators,
            max_output_tokens: self.max_output_tokens,
            author_user_id: self.author_user_id,
        }
    }
}

/// Prompts, versions, generations and briefs.
#[derive(Debug, Clone)]
pub struct AiService {
    ctx: AppCtx,
}

impl AiService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── Briefs ──────────────────────────────────────────────────────────────

    /// A page of briefs.
    pub async fn list_briefs(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        include_archived: bool,
        after: Option<(DateTime<Utc>, BriefId)>,
        limit: i64,
    ) -> Result<Vec<BriefRow>, AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(brief::list(&mut conn, workspace, include_archived, after, limit).await?)
    }

    /// One brief.
    pub async fn find_brief(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: BriefId,
    ) -> Result<BriefRow, AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        brief::find(&mut conn, workspace, id)
            .await?
            .ok_or(AiError::NotFound)
    }

    /// Create a brief.
    pub async fn create_brief(
        &self,
        scope: &WorkspaceScope,
        new: &NewBrief<'_>,
    ) -> Result<BriefRow, AiError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(brief::insert(&mut conn, new, now).await?)
    }

    /// Edit a brief.
    pub async fn update_brief(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: BriefId,
        patch: &BriefPatch<'_>,
        actor: Option<UserId>,
    ) -> Result<BriefRow, AiError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        brief::update(&mut conn, workspace, id, patch, actor, now)
            .await?
            .ok_or(AiError::NotFound)
    }

    /// Promote a brief to the workspace default.
    ///
    /// One transaction, because the partial unique index refuses the
    /// intermediate state where two rows claim it.
    pub async fn set_default_brief(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: BriefId,
    ) -> Result<BriefRow, AiError> {
        let now = self.now();
        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move { brief::set_default(conn, workspace, id, now).await })
        })
        .await?;
        row.ok_or(AiError::NotFound)
    }

    /// Delete a brief.
    pub async fn delete_brief(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: BriefId,
    ) -> Result<(), AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if brief::delete(&mut conn, workspace, id).await? {
            Ok(())
        } else {
            Err(AiError::NotFound)
        }
    }

    // ── Prompts ─────────────────────────────────────────────────────────────

    /// A page of prompts.
    pub async fn list_prompts(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        include_deleted: bool,
        after: Option<(DateTime<Utc>, AiPromptId)>,
        limit: i64,
    ) -> Result<Vec<AiPromptRow>, AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(ai_prompt::list_prompts(&mut conn, workspace, include_deleted, after, limit).await?)
    }

    /// One prompt.
    pub async fn find_prompt(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: AiPromptId,
    ) -> Result<AiPromptRow, AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        ai_prompt::find_prompt(&mut conn, workspace, id)
            .await?
            .ok_or(AiError::NotFound)
    }

    /// Create a prompt and its first version in one transaction.
    ///
    /// One call, because a prompt with no version is a prompt that cannot run,
    /// and leaving that state reachable means every later code path has to
    /// handle it. The version is activated immediately.
    pub async fn create_prompt(
        &self,
        scope: &WorkspaceScope,
        prompt: PromptDraft,
        version: VersionDraft,
    ) -> Result<(AiPromptRow, AiPromptVersionRow), AiError> {
        let now = self.now();
        let workspace = prompt.workspace_id;
        let prompt_id = prompt.id;
        let version_id = version.id;
        let outcome = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let prompt = prompt.clone();
            let version = version.clone();
            Box::pin(async move {
                let row = ai_prompt::insert_prompt(conn, &prompt.as_new(), now).await?;
                let version = ai_prompt::insert_version(conn, &version.as_new(), now).await?;
                let row =
                    ai_prompt::set_current_version(conn, workspace, prompt_id, version_id, now)
                        .await?
                        .unwrap_or(row);
                Ok((row, version))
            })
        })
        .await?;
        Ok(outcome)
    }

    /// Edit a prompt's name, destination, fallback or review requirement.
    pub async fn update_prompt(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: AiPromptId,
        patch: &PromptPatch<'_>,
    ) -> Result<AiPromptRow, AiError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        ai_prompt::update_prompt(&mut conn, workspace, id, patch, now)
            .await?
            .ok_or(AiError::NotFound)
    }

    /// Soft-delete a prompt.
    pub async fn delete_prompt(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: AiPromptId,
    ) -> Result<(), AiError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if ai_prompt::soft_delete_prompt(&mut conn, workspace, id, now).await? {
            Ok(())
        } else {
            Err(AiError::NotFound)
        }
    }

    // ── Versions ────────────────────────────────────────────────────────────

    /// A page of versions, newest first.
    pub async fn list_versions(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt: AiPromptId,
        after_version: Option<i32>,
        limit: i64,
    ) -> Result<Vec<AiPromptVersionRow>, AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(ai_prompt::list_versions(&mut conn, workspace, prompt, after_version, limit).await?)
    }

    /// One version, by its number within the prompt.
    pub async fn find_version(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt: AiPromptId,
        version: i32,
    ) -> Result<AiPromptVersionRow, AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        ai_prompt::find_version_by_number(&mut conn, workspace, prompt, version)
            .await?
            .ok_or(AiError::NotFound)
    }

    /// Add a version. Never mutates an existing one.
    pub async fn add_version(
        &self,
        scope: &WorkspaceScope,
        new: VersionDraft,
        activate: bool,
    ) -> Result<AiPromptVersionRow, AiError> {
        let now = self.now();
        let workspace = new.workspace_id;
        let prompt = new.ai_prompt_id;
        let version_id = new.id;
        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let new = new.clone();
            Box::pin(async move {
                let row = ai_prompt::insert_version(conn, &new.as_new(), now).await?;
                if activate {
                    ai_prompt::set_current_version(conn, workspace, prompt, version_id, now)
                        .await?;
                }
                Ok(row)
            })
        })
        .await?;
        Ok(row)
    }

    /// Point a prompt at one of its versions — the free rollback.
    pub async fn activate_version(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt: AiPromptId,
        version: i32,
    ) -> Result<AiPromptRow, AiError> {
        let now = self.now();
        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let Some(target) =
                    ai_prompt::find_version_by_number(conn, workspace, prompt, version).await?
                else {
                    return Ok(None);
                };
                ai_prompt::set_current_version(conn, workspace, prompt, target.id, now).await
            })
        })
        .await?;
        row.ok_or(AiError::NotFound)
    }

    /// Retire a version. It stays readable and stays cited.
    pub async fn retire_version(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt: AiPromptId,
        version: i32,
    ) -> Result<AiPromptVersionRow, AiError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let target = ai_prompt::find_version_by_number(&mut conn, workspace, prompt, version)
            .await?
            .ok_or(AiError::NotFound)?;
        ai_prompt::retire_version(&mut conn, workspace, target.id, now)
            .await?
            .ok_or(AiError::NotFound)
    }

    // ── Generations ─────────────────────────────────────────────────────────

    /// A page of generations.
    pub async fn list_generations(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt: Option<AiPromptId>,
        status: Option<&str>,
        review_state: Option<&str>,
        after: Option<(DateTime<Utc>, AiGenerationId)>,
        limit: i64,
    ) -> Result<Vec<AiGenerationRow>, AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(ai_prompt::list_generations(
            &mut conn,
            workspace,
            prompt,
            status,
            review_state,
            after,
            limit,
        )
        .await?)
    }

    /// Record a reviewer's verdict.
    pub async fn review_generation(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: AiGenerationId,
        review_state: &str,
        edited_output: Option<&str>,
        reviewer: Option<UserId>,
    ) -> Result<AiGenerationRow, AiError> {
        if !ai_prompt::REVIEW_STATES.contains(&review_state) {
            return Err(AiError::BadReviewState(review_state.to_owned()));
        }
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        ai_prompt::review_generation(
            &mut conn,
            workspace,
            id,
            review_state,
            edited_output,
            reviewer,
            now,
        )
        .await?
        .ok_or(AiError::NotFound)
    }

    /// Per-model spend for one prompt, and how many cells still await a human.
    pub async fn prompt_usage(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt: AiPromptId,
    ) -> Result<(Vec<GenerationUsageRow>, i64), AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let usage = ai_prompt::prompt_usage(&mut conn, workspace, prompt).await?;
        let unreviewed = ai_prompt::unreviewed_count(&mut conn, workspace, prompt).await?;
        Ok((usage, unreviewed))
    }

    // ── The model ───────────────────────────────────────────────────────────

    /// [`Self::model_status`] for a workspace-configured `provider` row.
    ///
    /// Split out because it is one of three independent branches and the only
    /// one with no `self` and no I/O — which also makes it directly testable
    /// without a pool.
    fn workspace_model_status(provider: tp_db::repo::ai_prompt::LlmProviderRow) -> ModelStatus {
        let base_url = provider
            .base_url
            .clone()
            .or_else(|| Wire::default_base_url(&provider.slug).map(str::to_owned));
        let model_id = provider
            .options
            .get("default_model")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let is_local = base_url.as_deref().is_some_and(is_private_endpoint);
        let has_rate_card = provider
            .rate_card
            .as_object()
            .is_some_and(|card| !card.is_empty())
            && provider.rate_card_currency.is_some();
        let configured = Wire::for_slug(&provider.slug).is_some()
            && (provider.slug != "openrouter"
                || replies::ready(
                    base_url.as_deref(),
                    model_id.as_deref(),
                    provider.has_secret,
                ));
        let detail = if !configured && provider.slug == "openrouter" {
            "Set an OpenRouter key and a default model. Leave the base URL empty.".to_owned()
        } else if !configured {
            "Choose a supported provider.".to_owned()
        } else {
            format!(
                "This workspace uses its own {} configuration.",
                provider.display_name
            )
        };
        ModelStatus {
            limit_resets_at: None,
            configured,
            source: "workspace_provider",
            provider: Some(provider.slug),
            model_id,
            base_url,
            is_local,
            has_rate_card,
            detail,
        }
    }

    /// Is anything configured, and on whose key?
    ///
    /// This never fails and never decrypts. An operator asks it constantly, and
    /// the answer with nothing configured is a plain sentence, not an error.
    pub async fn model_status(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<ModelStatus, AiError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let workspace_provider = if self.ctx.config().llm.allow_workspace_provider_keys {
            ai_prompt::resolve_llm_provider(&mut conn, workspace, None, now).await?
        } else {
            None
        };
        if let Some(provider) = workspace_provider {
            return Ok(Self::workspace_model_status(provider));
        }

        let llm = &self.ctx.config().llm;
        if llm.is_configured() {
            let base_url = llm
                .base_url
                .as_ref()
                .map(Url::to_string)
                .or_else(|| Wire::default_base_url(&llm.provider).map(str::to_owned));
            let is_local = base_url.as_deref().is_some_and(is_private_endpoint);
            let known = Wire::for_slug(&llm.provider).is_some();
            let detail = if known {
                format!("This instance uses {}.", llm.provider)
            } else {
                "Set TP_LLM_PROVIDER to a supported provider.".to_owned()
            };
            let limit_resets_at =
                ai_prompt::instance_limit_resets_at(&mut *conn, now, llm.max_monthly_calls).await?;
            return Ok(ModelStatus {
                limit_resets_at,
                configured: known,
                source: "instance",
                provider: Some(llm.provider.clone()),
                model_id: llm.model.clone(),
                base_url,
                is_local,
                // The instance config has no rate card; instance-keyed runs are
                // reported unpriced unless the operator configures a workspace
                // provider with one.
                has_rate_card: false,
                detail,
            });
        }

        Ok(ModelStatus {
            limit_resets_at: None,
            configured: false,
            source: "none",
            provider: None,
            model_id: None,
            base_url: None,
            is_local: false,
            has_rate_card: false,
            detail: "AI is off. Add a provider key and model to run prompts.".to_owned(),
        })
    }

    /// Resolve the endpoint a run should call, decrypting the key if there is
    /// one.
    ///
    /// The workspace's own provider wins when the operator allows workspace
    /// keys; otherwise the instance configuration. Neither → [`ModelError::Unconfigured`].
    async fn endpoint(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        pinned: Option<ProviderId>,
    ) -> Result<(ModelEndpoint, Option<LlmProviderRow>), AiError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = if self.ctx.config().llm.allow_workspace_provider_keys {
            ai_prompt::resolve_llm_provider(&mut conn, workspace, pinned, now).await?
        } else {
            None
        };

        if let Some(provider) = row {
            if provider.slug == "openrouter"
                && !replies::ready(
                    provider.base_url.as_deref(),
                    provider
                        .options
                        .get("default_model")
                        .and_then(serde_json::Value::as_str),
                    provider.has_secret,
                )
            {
                return Err(AiError::Model(ModelError::Unconfigured));
            }
            let Some(wire) = Wire::for_slug(&provider.slug) else {
                return Err(AiError::Model(ModelError::Failed(format!(
                    "this build has no client for the `{}` adapter",
                    provider.slug
                ))));
            };
            let raw = provider
                .base_url
                .clone()
                .or_else(|| Wire::default_base_url(&provider.slug).map(str::to_owned))
                .ok_or_else(|| {
                    AiError::Model(ModelError::Failed(format!(
                        "`{}` needs a base_url and none is set",
                        provider.slug
                    )))
                })?;
            let base_url = Url::parse(&raw).map_err(|error| {
                AiError::Model(ModelError::Failed(format!(
                    "the configured base_url is not a URL: {error}"
                )))
            })?;
            let api_key = ai_prompt::open_llm_provider_secret(
                &mut conn,
                self.ctx.keyring().map(Arc::as_ref),
                workspace,
                provider.id,
            )
            .await?
            .map(SecretString::from);
            return Ok((
                ModelEndpoint {
                    slug: provider.slug.clone(),
                    wire,
                    base_url,
                    // Written through `PUT /providers/llm/{slug}` by a workspace
                    // member, so it is guarded as tenant input, not as `.env`.
                    provenance: Provenance::Workspace,
                    api_key,
                    timeout: MODEL_TIMEOUT,
                },
                Some(provider),
            ));
        }
        drop(conn);

        let llm = &self.ctx.config().llm;
        if !llm.is_configured() {
            return Err(AiError::Model(ModelError::Unconfigured));
        }
        let Some(wire) = Wire::for_slug(&llm.provider) else {
            return Err(AiError::Model(ModelError::Failed(format!(
                "this build has no client for the `{}` adapter",
                llm.provider
            ))));
        };
        let base_url = if let Some(url) = llm.base_url.clone() {
            url
        } else {
            let raw = Wire::default_base_url(&llm.provider).ok_or_else(|| {
                AiError::Model(ModelError::Failed(format!(
                    "`TP_LLM_PROVIDER={}` needs TP_LLM_BASE_URL and none is set",
                    llm.provider
                )))
            })?;
            Url::parse(raw).map_err(|error| {
                AiError::Model(ModelError::Failed(format!(
                    "built-in base URL is broken: {error}"
                )))
            })?
        };
        Ok((
            ModelEndpoint {
                slug: llm.provider.clone(),
                wire,
                base_url,
                // `TP_LLM_BASE_URL`: only reachable by somebody who can set the
                // process environment, so `http://127.0.0.1:11434` is allowed.
                provenance: Provenance::Instance,
                api_key: llm.api_key.clone(),
                timeout: llm.timeout.min(MODEL_TIMEOUT),
            },
            None,
        ))
    }

    /// Build the client for a run.
    fn model(&self, endpoint: ModelEndpoint) -> Result<HttpModel, AiError> {
        let guard = egress_guard(self.ctx.config()).map_err(|error| {
            AiError::Model(ModelError::Failed(format!(
                "the egress policy could not be built: {error}"
            )))
        })?;
        let limited = endpoint.provenance == Provenance::Instance
            && self.ctx.config().llm.max_monthly_calls != 0;
        let mut model = HttpModel::new(endpoint, guard);
        model.limited_instance = limited.then(|| self.ctx.clone());
        model.traces = self.ctx.traces().clone();
        Ok(model)
    }

    // ── The preview loop ────────────────────────────────────────────────────

    /// Run a prompt against a handful of leads and **write nothing**.
    ///
    /// This is the loop the whole surface is shaped around: see the output,
    /// then decide. Nothing here touches `ai_generation`, so a preview cannot
    /// occupy a cell, cannot be mistaken for a committed run, and cannot be
    /// counted as reviewed.
    pub async fn preview(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt_id: AiPromptId,
        version: Option<i32>,
        lead_ids: &[LeadId],
        brief_id: Option<BriefId>,
    ) -> Result<PreviewRun, AiError> {
        if lead_ids.len() > MAX_PREVIEW_ROWS {
            return Err(AiError::TooManyRows {
                requested: lead_ids.len(),
                allowed: MAX_PREVIEW_ROWS,
            });
        }
        self.run(
            scope, workspace, prompt_id, version, lead_ids, brief_id, false,
        )
        .await
        .map(|(run, _)| run)
    }

    /// Run a prompt and record every unit in `ai_generation`.
    ///
    /// Returns the run and the rows written. Idempotent on
    /// `(version, lead)`, so a retry after a timeout re-states the same
    /// outcomes rather than charging for them twice.
    pub async fn generate(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt_id: AiPromptId,
        version: Option<i32>,
        lead_ids: &[LeadId],
        brief_id: Option<BriefId>,
    ) -> Result<(PreviewRun, Vec<AiGenerationRow>), AiError> {
        if lead_ids.len() > MAX_GENERATE_ROWS {
            return Err(AiError::TooManyRows {
                requested: lead_ids.len(),
                allowed: MAX_GENERATE_ROWS,
            });
        }
        self.run(
            scope, workspace, prompt_id, version, lead_ids, brief_id, true,
        )
        .await
    }

    /// The shared body of [`Self::preview`] and [`Self::generate`].
    ///
    /// One function on purpose: a preview that took a different code path from
    /// the committed run would be a preview of something else, which is the
    /// failure mode that makes preview loops untrustworthy.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "one run is one linear story — resolve, ground, render, call, \
                  validate, price, record. Splitting it would hide the ordering \
                  that the free-skip guarantee depends on."
    )]
    async fn run(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        prompt_id: AiPromptId,
        version: Option<i32>,
        lead_ids: &[LeadId],
        brief_id: Option<BriefId>,
        commit: bool,
    ) -> Result<(PreviewRun, Vec<AiGenerationRow>), AiError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let prompt = ai_prompt::find_prompt(&mut conn, workspace, prompt_id)
            .await?
            .filter(|row| row.deleted_at.is_none())
            .ok_or(AiError::NotFound)?;
        let version = if let Some(number) = version {
            ai_prompt::find_version_by_number(&mut conn, workspace, prompt_id, number)
                .await?
                .ok_or(AiError::NotFound)?
        } else {
            let id = prompt.current_version_id.ok_or(AiError::NoActiveVersion)?;
            ai_prompt::find_version(&mut conn, workspace, id)
                .await?
                .ok_or(AiError::NoActiveVersion)?
        };
        let grounding = match brief_id {
            Some(id) => brief::find(&mut conn, workspace, id)
                .await?
                .ok_or(AiError::NotFound)
                .map(Some)?,
            None => brief::find_default(&mut conn, workspace).await?,
        };
        let mut leads = Vec::with_capacity(lead_ids.len());
        for id in lead_ids {
            if let Some(row) = lead::find(&mut conn, workspace, *id).await? {
                leads.push(row);
            }
        }
        drop(conn);

        let (endpoint, provider) = self.endpoint(scope, workspace, version.provider_id).await?;
        let model = self.model(endpoint)?.for_task(if commit {
            "personalization.generate"
        } else {
            "personalization.preview"
        });
        let system = brief_context(grounding.as_ref());
        let validators = parse_validators(&version.validators);
        let (rate_card, currency) = provider.as_ref().map_or_else(
            || (serde_json::Value::Null, None),
            |row| (row.rate_card.clone(), row.rate_card_currency.clone()),
        );

        let mut outcomes = Vec::with_capacity(leads.len());
        for lead_row in &leads {
            let facts = lead_facts(lead_row);
            let missing = missing_inputs(&version.input_fields, &facts);
            let rendered = render(&version.template, &facts);
            if !missing.is_empty() {
                // Preconditions are evaluated before the call, so a skipped row
                // costs nothing. The database enforces the zero as well.
                outcomes.push(GenerationOutcome {
                    lead_id: lead_row.id,
                    rendered_prompt: rendered.text,
                    status: "skipped_no_input",
                    output: None,
                    missing_inputs: missing,
                    validator_failures: Vec::new(),
                    advisory_flags: Vec::new(),
                    tokens_in: 0,
                    tokens_out: 0,
                    cost: CostLine::unpriced(),
                    model_id_returned: None,
                    generated_at: None,
                    error: None,
                });
                continue;
            }

            let request = CompletionRequest {
                system: system.clone(),
                prompt: rendered.text.clone(),
                model_id: version.model_id.clone(),
                max_output_tokens: version.max_output_tokens,
                params: version.params.clone(),
            };
            match model.complete(&request).await {
                Ok(completion) => {
                    let tokens_in = completion.tokens_in.unwrap_or(0);
                    let tokens_out = completion.tokens_out.unwrap_or(0);
                    let cost = price(
                        &rate_card,
                        currency.as_deref(),
                        &version.model_id,
                        tokens_in,
                        tokens_out,
                    );
                    let failures: Vec<String> = validators
                        .checks
                        .iter()
                        .filter(|check| !check.passes(&completion.text))
                        .map(Validator::name)
                        .collect();
                    let mut advisory: Vec<String> = validators
                        .unrecognised
                        .iter()
                        .map(|name| format!("unrecognised_validator:{name}"))
                        .collect();
                    if !rendered.missing.is_empty() {
                        advisory.push(format!(
                            "undeclared_placeholders_empty:{}",
                            rendered.missing.join(",")
                        ));
                    }
                    if completion
                        .model_id_returned
                        .as_deref()
                        .is_some_and(|answered| answered != version.model_id)
                    {
                        advisory.push("model_id_mismatch".to_owned());
                    }
                    if cost.source == "none" {
                        advisory.push("cost_unpriced".to_owned());
                    }
                    let held = !failures.is_empty();
                    outcomes.push(GenerationOutcome {
                        lead_id: lead_row.id,
                        rendered_prompt: rendered.text,
                        // A validator failure is `held_validator`, never `ok`:
                        // the constraint on `ok` requires output, and a held
                        // row must not be usable as a cell.
                        status: if held { "held_validator" } else { "ok" },
                        output: Some(completion.text),
                        missing_inputs: Vec::new(),
                        validator_failures: failures,
                        advisory_flags: advisory,
                        tokens_in,
                        tokens_out,
                        cost,
                        model_id_returned: completion.model_id_returned,
                        generated_at: Some(self.now()),
                        error: None,
                    });
                }
                Err(ModelError::Unconfigured) => {
                    return Err(AiError::Model(ModelError::Unconfigured));
                }
                Err(error @ (ModelError::MonthlyLimit | ModelError::Failed(_))) => {
                    let reason = error.to_string();
                    outcomes.push(GenerationOutcome {
                        lead_id: lead_row.id,
                        rendered_prompt: rendered.text,
                        status: "failed",
                        output: None,
                        missing_inputs: Vec::new(),
                        validator_failures: Vec::new(),
                        advisory_flags: Vec::new(),
                        tokens_in: 0,
                        tokens_out: 0,
                        cost: CostLine::unpriced(),
                        model_id_returned: None,
                        generated_at: None,
                        error: Some(reason),
                    });
                }
            }
        }

        let mut written = Vec::new();
        if commit {
            let now = self.now();
            let require_review = prompt.require_review;
            let version_id = version.id;
            for outcome in &outcomes {
                let review_state = review_state_for(outcome.status, require_review);
                let row = {
                    let mut conn = scope.acquire(self.ctx.pool()).await?;
                    ai_prompt::upsert_generation(
                        &mut conn,
                        &NewGeneration {
                            id: AiGenerationId::new(),
                            workspace_id: workspace,
                            lead_id: outcome.lead_id,
                            ai_prompt_id: prompt_id,
                            ai_prompt_version_id: version_id,
                            status: outcome.status,
                            output: outcome.output.as_deref(),
                            tokens_in: outcome.tokens_in,
                            tokens_out: outcome.tokens_out,
                            cost_amount: outcome.cost.amount,
                            cost_currency: outcome.cost.currency.as_deref(),
                            cost_source: outcome.cost.source,
                            model_id_returned: outcome.model_id_returned.as_deref(),
                            validator_failures: &outcome.validator_failures,
                            advisory_flags: &outcome.advisory_flags,
                            review_state,
                            generated_at: outcome.generated_at,
                        },
                        now,
                    )
                    .await?
                };
                written.push(row);
            }
        }

        Ok((
            PreviewRun {
                version,
                brief_id: grounding.as_ref().map(|row| row.id),
                outcomes,
            },
            written,
        ))
    }
}

/// The review state a fresh unit starts in.
///
/// Only `ok` output can be pending: a held or failed row has nothing for a
/// human to approve, and putting it in the queue would make the queue's depth
/// meaningless.
#[must_use]
pub fn review_state_for(status: &str, require_review: bool) -> &'static str {
    if status == "ok" && require_review {
        "pending"
    } else {
        "not_required"
    }
}

/// Does this endpoint point at a private address?
///
/// A textual check on the host, deliberately conservative: it answers "can I
/// tell the operator their data stays inside" and says no when unsure. The
/// binding decision about whether the connection is permitted at all belongs to
/// the egress guard, which resolves DNS and re-checks after it.
#[must_use]
pub fn is_private_endpoint(base_url: &str) -> bool {
    let Ok(url) = Url::parse(base_url) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".internal") {
        return true;
    }
    // `Url::host_str` returns an IPv6 literal with its brackets — `[::1]` — and
    // `IpAddr::from_str` does not accept them. Without this, every `http://[::1]`
    // endpoint would be reported as public and the "data stays on this network"
    // claim would be withheld from the one case where it is most obviously true.
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(&host);
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments().first().unwrap_or(&0) & 0xfe00) == 0xfc00
        }
        Err(_) => false,
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn facts() -> BTreeMap<String, String> {
        let mut facts = BTreeMap::new();
        facts.insert("first_name".to_owned(), "Ada".to_owned());
        facts.insert("company_name".to_owned(), "Analytical Engines".to_owned());
        facts.insert("custom_fields.icp_score".to_owned(), "82".to_owned());
        facts
    }

    #[test]
    fn a_template_renders_and_names_what_it_could_not_fill() {
        let rendered = render(
            "Hi {{first_name}} at {{company_name}} ({{title}})",
            &facts(),
        );
        assert_eq!(rendered.text, "Hi Ada at Analytical Engines ()");
        assert_eq!(rendered.missing, vec!["title".to_owned()]);
    }

    #[test]
    fn custom_fields_are_addressed_the_way_filters_address_them() {
        let rendered = render("score {{custom_fields.icp_score}}", &facts());
        assert_eq!(rendered.text, "score 82");
        assert!(rendered.missing.is_empty());
    }

    #[test]
    fn an_unterminated_placeholder_is_left_visible_rather_than_truncating() {
        // The failure mode this avoids: a template with a typo silently losing
        // everything after the typo, which reads as a model problem.
        let rendered = render("Hi {{first_name}} and {{oops", &facts());
        assert_eq!(rendered.text, "Hi Ada and {{oops");
    }

    #[test]
    fn whitespace_inside_a_placeholder_is_tolerated() {
        let rendered = render("Hi {{ first_name }}", &facts());
        assert_eq!(rendered.text, "Hi Ada");
    }

    #[test]
    fn a_missing_declared_input_is_reported_before_any_token_is_spent() {
        let declared = vec!["first_name".to_owned(), "title".to_owned()];
        assert_eq!(
            missing_inputs(&declared, &facts()),
            vec!["title".to_owned()]
        );
    }

    #[test]
    fn a_skipped_row_is_never_pending_review() {
        // `pending` is the count a campaign preflight blocks on. A row with no
        // output in that queue is a queue nobody can empty.
        assert_eq!(review_state_for("skipped_no_input", true), "not_required");
        assert_eq!(review_state_for("failed", true), "not_required");
        assert_eq!(review_state_for("held_validator", true), "not_required");
        assert_eq!(review_state_for("ok", true), "pending");
        assert_eq!(review_state_for("ok", false), "not_required");
    }

    #[test]
    fn validators_parse_and_an_unknown_one_is_reported_not_dropped() {
        let declared = serde_json::json!([
            {"kind": "max_chars", "value": 200},
            {"kind": "single_line"},
            {"kind": "forbid", "value": "guarantee"},
            {"kind": "telepathy"},
        ]);
        let set = parse_validators(&declared);
        assert_eq!(set.checks.len(), 3);
        assert_eq!(set.unrecognised, vec!["telepathy".to_owned()]);
    }

    #[test]
    fn each_validator_actually_checks_its_thing() {
        assert!(Validator::MaxChars(3).passes("abc"));
        assert!(!Validator::MaxChars(3).passes("abcd"));
        assert!(Validator::MinChars(3).passes("abc"));
        assert!(!Validator::MinChars(4).passes("abc"));
        assert!(!Validator::Forbid("Guarantee".to_owned()).passes("we guarantee results"));
        assert!(Validator::RequireContains("ada".to_owned()).passes("Hi Ada"));
        assert!(!Validator::SingleLine.passes("one\ntwo"));
        assert!(!Validator::NoUnrenderedPlaceholder.passes("Hi {{first_name}}"));
    }

    #[test]
    fn an_unpriced_call_is_none_and_not_a_zero_price() {
        let card = serde_json::json!({});
        let line = price(&card, Some("usd"), "some-model", 1000, 500);
        assert_eq!(line.source, "none");
        assert!(line.currency.is_none());
        assert_eq!(line.amount, Decimal::ZERO);
    }

    #[test]
    fn the_rate_card_prices_a_call_from_the_operators_own_numbers() {
        let card = serde_json::json!({
            "local-7b": {"input_per_million": "1", "output_per_million": "2"},
        });
        let line = price(&card, Some("usd"), "local-7b", 1_000_000, 500_000);
        assert_eq!(line.source, "operator_rate_card");
        assert_eq!(line.currency.as_deref(), Some("usd"));
        // 1M in at 1 + 0.5M out at 2 = 2.
        assert_eq!(line.amount, Decimal::from(2_u32));
    }

    #[test]
    fn a_rate_card_missing_a_currency_prices_nothing() {
        let card = serde_json::json!({"m": {"input_per_million": "1", "output_per_million": "1"}});
        assert_eq!(price(&card, None, "m", 10, 10).source, "none");
    }

    #[test]
    fn every_adapter_the_status_names_has_a_client() {
        for slug in [
            "openrouter",
            "anthropic",
            "openai",
            "openai_compatible",
            "azure_openai",
            "ollama",
            "vllm",
        ] {
            assert!(Wire::for_slug(slug).is_some(), "{slug} must have a client");
        }
        assert!(Wire::for_slug("telepathy").is_none());
    }

    #[test]
    fn a_local_endpoint_is_recognised_so_the_claim_can_be_made_honestly() {
        assert!(is_private_endpoint("http://localhost:11434"));
        assert!(is_private_endpoint("http://127.0.0.1:8000/v1"));
        assert!(is_private_endpoint("http://10.4.2.9/v1"));
        assert!(is_private_endpoint("http://192.168.1.5:1234"));
        assert!(!is_private_endpoint("https://api.anthropic.com"));
        assert!(!is_private_endpoint("not a url"));
    }

    #[test]
    fn an_empty_brief_grounds_nothing_and_says_so() {
        // The alternative — emitting a system prompt full of empty headings —
        // reads to the model as "the offer is blank", which is worse than no
        // grounding at all.
        assert!(brief_context(None).is_none());
    }

    // The cap relationship is asserted at compile time beside the declarations
    // above, where a bad edit fails the build rather than one test run.

    // ── Provenance decides the egress purpose ───────────────────────────────
    //
    // These four assert the boundary from both sides. Before the fix,
    // `complete` passed the constant `Purpose::OperatorConfigured` for **every**
    // endpoint, including one whose `base_url` a workspace member had written
    // through `PUT /providers/llm/{slug}` — so `http://169.254.169.254/` was a
    // legal model endpoint and the instance would dial its own cloud metadata
    // service on request.

    #[test]
    fn a_workspace_written_base_url_is_not_treated_as_operator_configuration() {
        assert_eq!(
            Provenance::Instance.purpose(),
            Purpose::OperatorConfigured,
            "TP_LLM_BASE_URL is set by whoever owns the process environment"
        );
        assert_eq!(
            Provenance::Workspace.purpose(),
            Purpose::Integration,
            "a `provider` row is written by any member with integration:write, so it is \
             tenant input and must be guarded as such"
        );
        assert_ne!(
            Provenance::Instance.purpose(),
            Provenance::Workspace.purpose(),
            "collapsing these two is the SSRF; they must stay distinct purposes"
        );
    }

    #[test]
    fn the_workspace_purpose_refuses_the_metadata_service_and_the_instance_one_does_not() {
        use std::net::IpAddr;
        use tp_mail::egress::{EgressGuard, EgressPolicy, StaticResolver};

        let imds: IpAddr = "169.254.169.254".parse().expect("a literal");
        let guard = EgressGuard::new(
            EgressPolicy::default(),
            Arc::new(StaticResolver::new(vec![imds])),
        );

        let denial = guard
            .check_addr(Provenance::Workspace.purpose(), "metadata", imds)
            .expect_err("a workspace-supplied endpoint must not reach link-local");
        assert_eq!(denial.purpose, Provenance::Workspace.purpose());

        // The other side of the same coin: an operator who typed a private
        // address into `.env` still gets to use it, which is the whole reason
        // local Ollama and vLLM are supported at all. If this ever starts
        // failing, the fix broke the feature instead of the hole.
        guard
            .check_addr(Provenance::Instance.purpose(), "ollama", imds)
            .expect("an operator-configured endpoint may be private");
    }

    #[test]
    fn a_workspace_endpoint_may_not_be_plain_http_or_reach_a_stray_port() {
        // Belt to the address check's braces: `check_url` runs first inside
        // `http_client`, so a workspace `base_url` is refused on scheme before
        // a single packet is sent, and only 443 is reachable afterwards.
        let workspace = Provenance::Workspace.purpose();
        assert_eq!(workspace.schemes(), &["https"]);
        assert!(!workspace.private_allowed_by_default());
        assert_eq!(
            tp_mail::egress::EgressPolicy::default().allowed_ports(workspace),
            Some([443].as_slice()),
        );

        let instance = Provenance::Instance.purpose();
        assert!(instance.schemes().contains(&"http"));
        assert!(instance.private_allowed_by_default());
    }

    #[test]
    fn the_only_egress_purpose_in_this_file_comes_from_the_provenance() {
        // The behavioural tests above prove the two purposes differ. This one
        // proves `complete` still *asks* for the right one. A future edit that
        // reinstates the literal would leave every assertion above passing
        // while the hole is wide open again, because nothing else in the suite
        // observes which purpose the call site passes.
        let source = include_str!("ai.rs");
        // Assembled at runtime so this assertion is not itself a match for the
        // needle it is hunting.
        let literal = format!("http_client({}::", "Purpose");
        let derived = format!(
            "http_client({}, &url)",
            "self.endpoint.provenance.purpose()"
        );
        assert!(
            !source.contains(&literal),
            "no outbound call in this file may name a purpose literally; it must come from \
             the endpoint's provenance, or a workspace-written base_url inherits `.env`'s trust"
        );
        assert!(
            source.contains(&derived),
            "`complete` must derive the egress purpose from the endpoint's provenance. A \
             literal `Purpose::OperatorConfigured` here grants a workspace-written base_url \
             the private-range latitude reserved for `.env`, which is an SSRF onto \
             169.254.169.254 and every other internal address."
        );
    }

    #[test]
    fn the_api_key_is_absent_from_the_debug_rendering_and_the_provenance_is_present() {
        let endpoint = ModelEndpoint {
            slug: "openai_compatible".to_owned(),
            wire: Wire::OpenAiCompatible,
            base_url: Url::parse("https://models.example.com/v1").expect("a url"),
            provenance: Provenance::Workspace,
            api_key: Some(SecretString::from("sk-live-do-not-print-me")),
            timeout: MODEL_TIMEOUT,
        };
        let rendered = format!("{endpoint:?}");
        assert!(
            !rendered.contains("sk-live-do-not-print-me"),
            "a key that reaches a log is a leaked key: {rendered}"
        );
        assert!(rendered.contains("has_api_key: true"));
        assert!(
            rendered.contains("Workspace"),
            "the provenance decides the egress purpose, so a log that omits it cannot \
             explain why a call was refused: {rendered}"
        );
    }
}
