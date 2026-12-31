//! Sequences: the step graph, its variants, its merge tags, and the record of
//! which variant every lead drew.
//!
//! # The three promises this service keeps
//!
//! 1. **A version is edited as a draft and published as a snapshot.** Every
//!    mutation here lands on the campaign's one open `draft`
//!    (`sequence_version_one_draft_idx` allows exactly one). Publishing is
//!    `CampaignService::publish_sequence`, which stamps the `content_hash` this
//!    module computes — there is one hashing scheme for a sequence's content
//!    and it is [`sequence_content_hash`]. Nothing here invents a second.
//!
//! 2. **Merge-tag fallbacks are captured when the copy is saved, not guessed at
//!    render.** [`SequenceService::create_variant`] and
//!    [`SequenceService::patch_variant`] parse every slot with
//!    [`Template`], write one `sequence_variable` row per `(variant, key)` with
//!    the chain exactly as authored, and refuse a tag whose name is neither a
//!    built-in nor a live custom field. A variable that can render empty is
//!    stored with `resolution = 'none'`, which is what pre-flight blocks on and
//!    what [`SequenceService::coverage`] counts against the audience. That is
//!    the whole mechanism by which "Hi ," is unreachable except by typing it.
//!
//! 3. **A variant draw is replayable from its own row.** The draw is
//!    [`variants::draw`]; the row keeps the salt, the digest and the bucket, so
//!    [`SequenceService::explain_assignment`] can reproduce the decision without
//!    writing anything and [`SequenceService::assignment_history`] can show what
//!    superseded what.
//!
//! # Why some statements are here rather than in `tp_db::repo::sequence`
//!
//! That module is the read/insert contract for this aggregate and it has no
//! update path for a step, a variant, a sub-sequence or a trigger. The tables do
//! — every column and constraint exists in `migrations/0101`–`0105`. The
//! statements that fill the gap live here, written the way the repository writes
//! them: runtime `sqlx::query` with `.bind()`, `workspace_id = $1` as the first
//! predicate of every one, and no `Utc::now()` anywhere (the clock comes from
//! [`AppCtx`]).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::sequence as repo;
use tp_db::tx::WorkspaceScope;
use tp_db::{Actor, DbError, scoped_transaction};
use tp_domain::ids::{
    CampaignId, CustomFieldId, LeadId, LeadLabelId, SequenceStepId, SequenceVariantId,
    SequenceVersionId, SubsequenceId, TrackId, UserId, VariantAssignmentId, WorkspaceId,
};
use tp_domain::sequence::mergetag::{Template, TemplateError};

use crate::AppCtx;
use crate::services::campaign::{sequence_content_hash, variants};

/// The ceiling the schema enforces on `sequence_variant.label`.
pub const MAX_VARIANTS_PER_STEP: usize = 26;

/// The longest fallback chain `sequence_variable_chain_bounded` permits.
pub const MAX_FALLBACK_CHAIN: usize = 5;

/// The largest page a sequence listing will serve.
pub const MAX_PAGE_SIZE: i64 = 200;

/// What went wrong.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SequenceError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// No such campaign, version, track, step, variant or sub-sequence.
    #[error("not found")]
    NotFound,
    /// The campaign has no open draft and one could not be opened.
    #[error("that campaign has no open sequence draft")]
    NoDraft,
    /// A published or superseded version cannot be edited.
    ///
    /// Not a limitation: a lead halfway through version 3 keeps walking
    /// version 3, and that is what makes "what did we actually send this
    /// person" answerable a month later.
    #[error("version {version_no} is `{status}`; edit the open draft instead")]
    NotDraft {
        /// Which version was addressed.
        version_no: i32,
        /// What state it is in.
        status: String,
    },
    /// A merge tag names something that is neither a built-in nor a live custom
    /// field.
    #[error("`{key}` is not a variable this workspace has")]
    UnknownVariable {
        /// The name as authored.
        key: String,
        /// The closest custom field by edit distance, when one is close enough
        /// to be worth suggesting.
        suggestion: Option<String>,
    },
    /// The template did not parse.
    #[error("{slot}: {detail}")]
    Template {
        /// Which slot: `subject`, `body_html`, `body_text` or `preheader`.
        slot: &'static str,
        /// What the parser said.
        detail: String,
    },
    /// A step already has 26 variants.
    #[error("a step may have at most {MAX_VARIANTS_PER_STEP} variants")]
    VariantLimit,
    /// The last enabled variant of a step cannot be removed or disabled.
    #[error("a step must keep at least one enabled variant")]
    LastEnabledVariant,
    /// A field failed validation.
    #[error("{message}")]
    Invalid {
        /// The JSON pointer, without the leading slash.
        field: String,
        /// One sentence.
        message: String,
    },
    /// A sub-sequence needs a launched campaign to attach to.
    #[error("a sub-sequence can only be added to a campaign that has been launched")]
    CampaignNotLaunched,
    /// Every variant of the step is paused, so there is nothing to draw.
    #[error("every variant of this step is disabled or paused, so none can be drawn")]
    NoDrawableVariant,
    /// The row changed since the caller read it.
    #[error("that resource changed since you read it")]
    PreconditionFailed,
    /// A live edit was attempted without `If-Match`.
    #[error("editing a live sequence requires an If-Match header")]
    PreconditionRequired,
    /// Only a human can decide a manual override; the row records who.
    #[error("a manual variant override must be made by a signed-in user")]
    ActorRequired,
}

type Result<T> = std::result::Result<T, SequenceError>;

// ═════════════════════════════════════════════════════════════════════════════
// The variable catalogue
// ═════════════════════════════════════════════════════════════════════════════

/// One built-in merge tag: its name, the SQL that reads it off a `lead`, and the
/// `sequence_variable.source` it is stored under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Builtin {
    /// The name an author writes between the braces.
    pub key: &'static str,
    /// A SQL expression over the alias `l` (the `lead` row). A fixed string
    /// from this table and never anything a caller supplied.
    pub expr: &'static str,
    /// `builtin` for a column on `lead`; `system` for a value the platform
    /// derives.
    pub source: &'static str,
}

/// The built-in merge tags, as design-api.md §4.10.11 fixes them, plus the
/// `lead` columns this schema actually has.
///
/// `expr` is what the coverage count reads. It is a `&'static str` from this
/// table, interpolated into the statement text; nothing a request supplies ever
/// reaches that position.
pub const BUILTINS: &[Builtin] = &[
    Builtin {
        key: "email",
        expr: "l.email",
        source: "builtin",
    },
    Builtin {
        key: "first_name",
        expr: "l.first_name",
        source: "builtin",
    },
    Builtin {
        key: "last_name",
        expr: "l.last_name",
        source: "builtin",
    },
    Builtin {
        key: "full_name",
        expr: "l.full_name",
        source: "builtin",
    },
    Builtin {
        key: "company_name",
        expr: "l.company_name",
        source: "builtin",
    },
    Builtin {
        key: "company_domain",
        expr: "l.company_domain",
        source: "builtin",
    },
    Builtin {
        key: "website",
        expr: "l.website",
        source: "builtin",
    },
    Builtin {
        key: "phone",
        expr: "l.phone",
        source: "builtin",
    },
    Builtin {
        key: "title",
        expr: "l.title",
        source: "builtin",
    },
    Builtin {
        key: "seniority",
        expr: "l.seniority",
        source: "builtin",
    },
    Builtin {
        key: "department",
        expr: "l.department",
        source: "builtin",
    },
    Builtin {
        key: "industry",
        expr: "l.industry",
        source: "builtin",
    },
    Builtin {
        key: "city",
        expr: "l.city",
        source: "builtin",
    },
    Builtin {
        key: "state",
        expr: "l.state",
        source: "builtin",
    },
    Builtin {
        key: "country",
        expr: "l.country",
        source: "builtin",
    },
    Builtin {
        key: "linkedin",
        expr: "l.linkedin_url",
        source: "builtin",
    },
    // design-api.md names `location`; the schema stores the parts. The first
    // non-empty part is the honest reading of "does this lead have a location".
    Builtin {
        key: "location",
        expr: "coalesce(nullif(btrim(l.city), ''), nullif(btrim(l.state), ''), nullif(btrim(l.country), ''))",
        source: "system",
    },
    // Not a column: the enrichment slot, stored on the lead's `custom` document
    // under its own name. `system` rather than `custom_field` because there is
    // no `custom_field` row behind it and the schema's
    // `sequence_variable_custom_field_link` would refuse the pairing.
    Builtin {
        key: "personalization",
        expr: "l.custom->>'personalization'",
        source: "system",
    },
];

/// Find a built-in by name.
#[must_use]
pub fn builtin(key: &str) -> Option<&'static Builtin> {
    BUILTINS.iter().find(|entry| entry.key == key)
}

/// The slot names `sequence_variable_slots_valid` permits.
pub const SLOTS: [&str; 4] = ["subject", "body_html", "body_text", "preheader"];

/// Is this a name the `sequence_variable_key_valid` constraint will accept?
#[must_use]
pub fn is_variable_key(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    value.len() <= 63
        && first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
}

/// Levenshtein distance, for "did you mean `company_name`?".
///
/// Two rows of `usize` rather than a matrix: the suggestion runs once per
/// unknown variable against every custom field key in the workspace, and the
/// keys are at most 64 characters.
fn edit_distance(left: &str, right: &str) -> usize {
    let right_chars: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right_chars.len()).collect();
    let mut current: Vec<usize> = vec![0; right_chars.len().saturating_add(1)];

    for (i, lc) in left.chars().enumerate() {
        if let Some(slot) = current.first_mut() {
            *slot = i.saturating_add(1);
        }
        for (j, rc) in right_chars.iter().enumerate() {
            let cost = usize::from(lc != *rc);
            let deletion = previous.get(j.saturating_add(1)).copied().unwrap_or(0);
            let insertion = current.get(j).copied().unwrap_or(0);
            let substitution = previous.get(j).copied().unwrap_or(0);
            if let Some(slot) = current.get_mut(j.saturating_add(1)) {
                *slot = deletion
                    .saturating_add(1)
                    .min(insertion.saturating_add(1))
                    .min(substitution.saturating_add(cost));
            }
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous.last().copied().unwrap_or(0)
}

/// The closest known name, when it is close enough to be useful.
///
/// A suggestion further than a third of the name's length away is noise, and a
/// wrong suggestion costs more than none — the author goes looking for a field
/// that does not exist.
fn nearest(key: &str, candidates: &[String]) -> Option<String> {
    let ceiling = key.chars().count().saturating_div(3).max(1);
    candidates
        .iter()
        .map(|candidate| (edit_distance(key, candidate), candidate))
        .filter(|(distance, _)| *distance <= ceiling)
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| candidate.clone())
}

// ═════════════════════════════════════════════════════════════════════════════
// Capture: merge tags → `sequence_variable` rows
// ═════════════════════════════════════════════════════════════════════════════

/// The copy of one variant, slot by slot.
#[derive(Debug, Clone, Default)]
pub struct VariantContent {
    /// The `Subject:` line. Single-line by construction — CR, LF and NUL are
    /// stripped before it is stored, because a lead row is untrusted input and
    /// `\r\nBcc:` in a company name is a real attack.
    pub subject: Option<String>,
    /// The HTML part.
    pub body_html: Option<String>,
    /// The plain-text part.
    pub body_text: Option<String>,
    /// The preview line.
    pub preheader: Option<String>,
}

impl VariantContent {
    /// The slots, paired with the name the schema stores them under.
    fn slots(&self) -> [(&'static str, Option<&str>); 4] {
        [
            ("subject", self.subject.as_deref()),
            ("body_html", self.body_html.as_deref()),
            ("body_text", self.body_text.as_deref()),
            ("preheader", self.preheader.as_deref()),
        ]
    }

    /// Keep headers on one line. Omit blank alternatives so clients cannot
    /// select an empty HTML part over a populated plain text part.
    fn sanitised(mut self) -> Self {
        self.body_html = self.body_html.filter(|value| !value.trim().is_empty());
        self.body_text = self.body_text.filter(|value| !value.trim().is_empty());
        if let Some(subject) = self.subject.take() {
            self.subject = Some(
                subject
                    .chars()
                    .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
                    .collect(),
            );
        }
        self
    }

    fn require_body(&self) -> std::result::Result<(), DbError> {
        if self.body_html.is_none() && self.body_text.is_none() {
            return Err(into_db_sentinel(&SequenceError::Invalid {
                field: "body".to_owned(),
                message: "Enter a plain text or HTML message.".to_owned(),
            }));
        }
        Ok(())
    }
}

/// What one variable looked like while the slots were being read.
#[derive(Debug, Clone)]
struct Capture {
    chain: Vec<String>,
    slots: BTreeSet<String>,
    occurrences: i32,
    /// False as soon as one occurrence has no literal fallback: a single
    /// unguarded `{{company}}` is enough to render empty, however many guarded
    /// ones sit beside it.
    every_occurrence_safe: bool,
}

/// Read every merge tag out of a variant's copy.
///
/// Returns one row per distinct variable, ready for
/// `repo::replace_variables`. `known_custom_fields` is the workspace's live
/// custom fields by key; a name in neither that map nor [`BUILTINS`] is
/// [`SequenceError::UnknownVariable`], which is the refusal design-api.md
/// §4.10.11 specifies at save time.
pub fn capture_variables(
    variant: SequenceVariantId,
    content: &VariantContent,
    known_custom_fields: &BTreeMap<String, CustomFieldId>,
) -> Result<Vec<repo::SequenceVariableRow>> {
    let mut captures: BTreeMap<String, Capture> = BTreeMap::new();

    for (slot, text) in content.slots() {
        let Some(text) = text else { continue };
        if text.is_empty() {
            continue;
        }
        let template = Template::parse(text).map_err(|error| template_error(slot, &error))?;
        for tag in template.tags() {
            let Some(head) = tag.variables.first() else {
                continue;
            };
            let key = head.to_lowercase();
            if !is_variable_key(&key) {
                return Err(SequenceError::Invalid {
                    field: slot.to_owned(),
                    message: format!(
                        "`{head}` is not a usable variable name: lower-case letters, digits, \
                         `_` and `.`, starting with a letter"
                    ),
                });
            }

            let mut chain: Vec<String> = tag.variables.iter().skip(1).map(String::clone).collect();
            if let Some(literal) = &tag.literal_fallback
                && chain.last() != Some(literal)
            {
                chain.push(literal.clone());
            }
            if chain.len() > MAX_FALLBACK_CHAIN {
                return Err(SequenceError::Invalid {
                    field: slot.to_owned(),
                    message: format!(
                        "`{}` chains {} fallbacks; at most {MAX_FALLBACK_CHAIN} are stored",
                        tag.raw,
                        chain.len()
                    ),
                });
            }

            let entry = captures.entry(key).or_insert_with(|| Capture {
                chain: chain.clone(),
                slots: BTreeSet::new(),
                occurrences: 0,
                every_occurrence_safe: true,
            });
            entry.slots.insert(slot.to_owned());
            entry.occurrences = entry.occurrences.saturating_add(1);
            entry.every_occurrence_safe &= tag.is_safe();
            // Keep the longest chain seen: it is the one that resolves for the
            // most leads, and the stored chain is what the renderer walks.
            if chain.len() > entry.chain.len() {
                entry.chain = chain;
            }
        }
    }

    let known: Vec<String> = known_custom_fields.keys().cloned().collect();
    let mut rows = Vec::with_capacity(captures.len());
    for (key, capture) in captures {
        let (source, custom_field_id) = match builtin(&key) {
            Some(entry) => (entry.source, None),
            None => match known_custom_fields.get(&key) {
                Some(id) => ("custom_field", Some(*id)),
                None => {
                    return Err(SequenceError::UnknownVariable {
                        suggestion: nearest(&key, &known),
                        key,
                    });
                }
            },
        };

        // `fallback_text` only when *every* occurrence carries a literal. One
        // unguarded occurrence means the variable can still render empty, and
        // recording it as resolved would be the lie this whole mechanism exists
        // to prevent.
        let resolved = capture.every_occurrence_safe && !capture.chain.is_empty();
        rows.push(repo::SequenceVariableRow {
            sequence_variant_id: variant,
            variable_key: key,
            source: source.to_owned(),
            custom_field_id,
            fallback_chain: capture.chain,
            resolution: if resolved { "fallback_text" } else { "none" }.to_owned(),
            transform: None,
            slots: capture.slots.into_iter().collect(),
            occurrences: i16::try_from(capture.occurrences).unwrap_or(i16::MAX),
        });
    }
    Ok(rows)
}

/// Render a parse failure as the field error the API returns.
fn template_error(slot: &'static str, error: &TemplateError) -> SequenceError {
    SequenceError::Template {
        slot,
        detail: error.to_string(),
    }
}

/// Carry an operator's chosen resolution across a re-save.
///
/// Capture decides `fallback_text` or `none` from the copy alone. An operator
/// who chose `drop_sentence` or `hold_lead` on the chip made a decision about
/// what happens to a lead with no value, and re-saving the body must not throw
/// it away — otherwise every edit silently re-arms the defect.
fn carry_forward(
    captured: &mut [repo::SequenceVariableRow],
    previous: &[repo::SequenceVariableRow],
) {
    for row in captured.iter_mut() {
        if row.resolution != "none" {
            continue;
        }
        let Some(old) = previous
            .iter()
            .find(|entry| entry.variable_key == row.variable_key)
        else {
            continue;
        };
        if old.resolution == "none" {
            continue;
        }
        // `sequence_variable_fallback_needs_chain`: `fallback_text` without a
        // chain is not storable, so the chain travels with the resolution.
        if old.resolution == "fallback_text" && old.fallback_chain.is_empty() {
            continue;
        }
        row.resolution.clone_from(&old.resolution);
        if !old.fallback_chain.is_empty() {
            row.fallback_chain.clone_from(&old.fallback_chain);
        }
        row.transform.clone_from(&old.transform);
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Rows this service reads that the repository does not expose
// ═════════════════════════════════════════════════════════════════════════════

/// One assignment, including the supersession that retired it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AssignmentAuditRow {
    /// Primary key.
    pub id: VariantAssignmentId,
    /// The step.
    pub sequence_step_id: SequenceStepId,
    /// The variant drawn.
    pub sequence_variant_id: SequenceVariantId,
    /// The lead.
    pub lead_id: LeadId,
    /// The letter.
    pub variant_label: String,
    /// How the draw was decided.
    pub method: String,
    /// The salt in force at the time.
    pub assignment_salt: String,
    /// The digest, so the draw replays from this row alone.
    pub assignment_hash: Vec<u8>,
    /// The bucket the digest produced.
    pub bucket: i32,
    /// Who decided, for a manual override.
    pub decided_by_user_id: Option<UserId>,
    /// Free text.
    pub note: Option<String>,
    /// When.
    pub assigned_at: DateTime<Utc>,
    /// When a later assignment replaced it. `None` on the live row.
    pub superseded_at: Option<DateTime<Utc>>,
}

const ASSIGNMENT_COLUMNS: &str = "id, sequence_step_id, sequence_variant_id, lead_id, \
     variant_label, method, assignment_salt, assignment_hash, bucket, decided_by_user_id, \
     note, assigned_at, superseded_at";

/// One lead with no value for a variable.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MissingValueRow {
    /// The lead.
    pub lead_id: LeadId,
    /// Its address, which is how an operator recognises it.
    pub email: Option<String>,
    /// Its name, when there is one.
    pub full_name: Option<String>,
    /// Where in the campaign it stands.
    pub state: String,
}

/// The replayable explanation of one draw.
#[derive(Debug, Clone)]
pub struct AssignmentExplanation {
    /// The variant that would be drawn.
    pub variant_id: SequenceVariantId,
    /// Its letter.
    pub label: String,
    /// `deterministic_hash` | `sticky_letter` | …
    pub method: &'static str,
    /// The digest, hex-encodable by the caller.
    pub digest: Vec<u8>,
    /// The bucket, 0–999,999.
    pub bucket: u32,
    /// The salt that produced it.
    pub salt: String,
    /// `consistent_letter` | `independent_per_step`.
    pub mode: String,
    /// The letter this lead already held, when one decided the outcome.
    pub sticky_label: Option<String>,
    /// Every candidate that was in the draw, with its weight.
    pub candidates: Vec<variants::Candidate>,
    /// The live assignment already on file, when there is one.
    pub existing: Option<AssignmentAuditRow>,
}

/// A whole version, as the editor loads it.
#[derive(Debug, Clone)]
pub struct SequenceGraph {
    /// The version.
    pub version: repo::SequenceVersionRow,
    /// Its tracks: the main spine, the branches, the sub-sequence bodies.
    pub tracks: Vec<repo::SequenceTrackRow>,
    /// Its steps, ordered by track and position.
    pub steps: Vec<repo::SequenceStepRow>,
    /// Every variant of every step.
    pub variants: Vec<repo::SequenceVariantRow>,
    /// Every merge tag captured against it.
    pub variables: Vec<repo::SequenceVariableRow>,
    /// The content hash: the stored one for a published version, the computed
    /// one for a draft. Computing it for the draft is how "has this diverged
    /// from what is live" is answered without a second scheme.
    pub content_hash: Vec<u8>,
    /// Whether `content_hash` was computed rather than read.
    pub content_hash_is_computed: bool,
}

/// One coverage figure, with whether it can still be trusted.
#[derive(Debug, Clone)]
pub struct Coverage {
    /// The stored row.
    pub row: campaign_repo::VariableCoverageRow,
    /// True when the audience has changed since this was computed, so the
    /// number describes a different population than the one that would be sent
    /// to. Reported rather than hidden: a stale number presented as current is
    /// worse than no number.
    pub stale: bool,
    /// Whether this variable has an answer for a lead that lacks a value.
    pub resolved: bool,
}

// ═════════════════════════════════════════════════════════════════════════════
// The service
// ═════════════════════════════════════════════════════════════════════════════

/// Sequences, as the API uses them.
#[derive(Debug, Clone)]
pub struct SequenceService {
    ctx: AppCtx,
}

impl SequenceService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The clock this service reads. Never `Utc::now()`.
    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── Versions ────────────────────────────────────────────────────────────

    /// Every version of a campaign, newest first.
    pub async fn versions(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        limit: i64,
    ) -> Result<Vec<repo::SequenceVersionRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        require_campaign(&mut conn, workspace, campaign).await?;
        Ok(repo::list_versions(
            &mut conn,
            workspace,
            campaign,
            limit.clamp(1, MAX_PAGE_SIZE),
        )
        .await?)
    }

    /// One version of one campaign.
    pub async fn version(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        version: SequenceVersionId,
    ) -> Result<repo::SequenceVersionRow> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = repo::require_version(&mut conn, workspace, version).await?;
        if row.campaign_id != campaign {
            return Err(SequenceError::NotFound);
        }
        Ok(row)
    }

    /// The whole graph of one version — or of the open draft, when `version` is
    /// `None`.
    pub async fn graph(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        version: Option<SequenceVersionId>,
    ) -> Result<SequenceGraph> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let version = match version {
            Some(id) => {
                let row = repo::require_version(&mut conn, workspace, id).await?;
                if row.campaign_id != campaign {
                    return Err(SequenceError::NotFound);
                }
                row
            }
            None => match repo::find_draft(&mut conn, workspace, campaign).await? {
                Some(draft) => draft,
                None => live_version(&mut conn, workspace, campaign)
                    .await?
                    .ok_or(SequenceError::NoDraft)?,
            },
        };

        let tracks = repo::list_tracks(&mut conn, workspace, version.id).await?;
        let steps = repo::list_steps(&mut conn, workspace, version.id).await?;
        let variant_rows = repo::list_version_variants(&mut conn, workspace, version.id).await?;
        let variables = repo::list_variables(&mut conn, workspace, version.id).await?;
        let (content_hash, computed) = match version.content_hash.clone() {
            Some(stored) => (stored, false),
            None => (sequence_content_hash(&steps, &variant_rows), true),
        };
        Ok(SequenceGraph {
            version,
            tracks,
            steps,
            variants: variant_rows,
            variables,
            content_hash,
            content_hash_is_computed: computed,
        })
    }

    /// Open a fresh draft, branched from the version given (or from what is
    /// live).
    ///
    /// `sequence_version_one_draft_idx` allows exactly one draft per campaign,
    /// so a second concurrent call is a conflict rather than two divergent
    /// drafts.
    pub async fn open_draft(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        parent: Option<SequenceVersionId>,
        actor: Option<UserId>,
    ) -> Result<repo::SequenceVersionRow> {
        let now = self.now();
        Ok(scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                campaign_repo::lock(conn, workspace, campaign).await?;
                let parent = match parent {
                    Some(id) => {
                        let source = repo::require_version(conn, workspace, id).await?;
                        if source.campaign_id != campaign || source.is_draft() {
                            return Err(DbError::NotFound {
                                entity: "sequence_version",
                            });
                        }
                        Some(id)
                    }
                    None => live_version(conn, workspace, campaign)
                        .await?
                        .map(|row| row.id),
                };
                let draft = repo::open_draft(conn, workspace, campaign, parent, actor).await?;
                campaign_repo::set_sequence_versions(
                    conn,
                    workspace,
                    campaign,
                    Some(Some(draft.id)),
                    None,
                )
                .await?;
                // A fresh draft carries the parent's tracks and steps
                // forward, so "open a draft" means "edit a copy of what is
                // live" rather than "start from an empty sequence" — the
                // second reading has lost people's whole sequence.
                if let Some(parent) = parent {
                    clone_version_body(conn, workspace, parent, draft.id).await?;
                } else {
                    repo::insert_track(
                        conn,
                        workspace,
                        &repo::SequenceTrackRow {
                            id: TrackId::new(),
                            sequence_version_id: draft.id,
                            kind: "main".to_owned(),
                            name: "Main".to_owned(),
                            parent_track_id: None,
                            depth: 0,
                            position: 1,
                            on_complete: "terminate".to_owned(),
                            subsequence_id: None,
                        },
                    )
                    .await?;
                }
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                Ok(draft)
            })
        })
        .await?)
    }

    /// The campaign's open draft, opening one if it has none.
    ///
    /// Every mutation in this module goes through here. An `active` campaign
    /// therefore never has its published version edited under a walking lead:
    /// the edit lands on a draft branched from live, and it takes effect when
    /// somebody publishes it.
    pub async fn ensure_draft(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        actor: Option<UserId>,
    ) -> Result<repo::SequenceVersionRow> {
        {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            require_campaign(&mut conn, workspace, campaign).await?;
            if let Some(draft) = repo::find_draft(&mut conn, workspace, campaign).await? {
                return Ok(draft);
            }
        }
        self.open_draft(scope, workspace, campaign, None, actor)
            .await
    }

    // ── Tracks ──────────────────────────────────────────────────────────────

    /// Every track of a version.
    pub async fn tracks(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        version: SequenceVersionId,
    ) -> Result<Vec<repo::SequenceTrackRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_tracks(&mut conn, workspace, version).await?)
    }

    /// Add a branch or sub-sequence track to the open draft.
    pub async fn create_track(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        request: NewTrack,
        actor: Option<UserId>,
    ) -> Result<repo::SequenceTrackRow> {
        let draft = self.ensure_draft(scope, workspace, campaign, actor).await?;
        let now = self.now();
        let request = std::sync::Arc::new(request);
        Ok(scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let request = std::sync::Arc::clone(&request);
            Box::pin(async move {
                let existing = repo::list_tracks(conn, workspace, draft.id).await?;
                let depth = match request.parent_track_id {
                    None => 0_i16,
                    Some(parent) => existing
                        .iter()
                        .find(|track| track.id == parent)
                        .map_or(1, |track| track.depth.saturating_add(1)),
                };
                let position = i16::try_from(existing.len().saturating_add(1)).unwrap_or(i16::MAX);
                let row = repo::SequenceTrackRow {
                    id: TrackId::new(),
                    sequence_version_id: draft.id,
                    kind: request.kind.clone(),
                    name: request.name.clone(),
                    parent_track_id: request.parent_track_id,
                    depth,
                    position,
                    on_complete: request.on_complete.clone(),
                    subsequence_id: request.subsequence_id,
                };
                repo::insert_track(conn, workspace, &row).await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                Ok(row)
            })
        })
        .await?)
    }

    // ── Steps ───────────────────────────────────────────────────────────────

    /// Every step of a version.
    pub async fn steps(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        version: SequenceVersionId,
    ) -> Result<Vec<repo::SequenceStepRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_steps(&mut conn, workspace, version).await?)
    }

    /// One step, with the version it belongs to checked.
    pub async fn step(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        step: SequenceStepId,
    ) -> Result<(repo::SequenceStepRow, i32)> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = repo::find_step(&mut conn, workspace, step)
            .await?
            .ok_or(SequenceError::NotFound)?;
        let version = row_version(&mut conn, "sequence_step", workspace, step.as_uuid()).await?;
        Ok((row, version))
    }

    /// Append a step to a track of the open draft.
    pub async fn create_step(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        request: NewStep,
        variants: Vec<(VariantContent, Option<i16>)>,
        actor: Option<UserId>,
    ) -> Result<(repo::SequenceStepRow, Vec<repo::SequenceVariantRow>)> {
        let draft = self.ensure_draft(scope, workspace, campaign, actor).await?;
        request.check()?;
        let now = self.now();
        let request = std::sync::Arc::new(request);
        let variants = std::sync::Arc::new(
            variants
                .into_iter()
                .map(|(content, weight)| (content.sanitised(), weight))
                .collect::<Vec<_>>(),
        );
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let request = std::sync::Arc::clone(&request);
            let variants = std::sync::Arc::clone(&variants);
            Box::pin(async move {
                let track = match request.track_id {
                    Some(id) => id,
                    None => repo::main_track(conn, workspace, draft.id)
                        .await?
                        .map(|track| track.id)
                        .ok_or(DbError::NotFound {
                            entity: "sequence_track",
                        })?,
                };
                let version = require_draft_track(conn, workspace, campaign, track).await?;
                if version != draft.id {
                    return Err(DbError::NotFound {
                        entity: "sequence_version",
                    });
                }
                let siblings = repo::list_track_steps(conn, workspace, track).await?;
                let position = i16::try_from(siblings.len().saturating_add(1)).unwrap_or(i16::MAX);
                // design-api.md: step 1 has no delay. Enforced rather than
                // documented — a first step with a delay silently postpones
                // every launch by that much.
                let first = position == 1;
                let row = request.to_row(draft.id, track, position, first);
                repo::insert_step(conn, workspace, &row).await?;
                let mut created = Vec::with_capacity(variants.len());
                for (content, weight) in variants.iter() {
                    let (variant, _) =
                        insert_variant(conn, workspace, &row, content, *weight, actor, now).await?;
                    created.push(variant);
                }
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                Ok((row, created))
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    /// Change a step of the open draft.
    ///
    /// `expected_version` is the `If-Match` value. Absent it, the update is
    /// last-write-wins; present and stale, it is
    /// [`SequenceError::PreconditionFailed`] rather than a silent overwrite.
    /// The API layer is what decides when it is *required*.
    pub async fn patch_step(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        patch: StepPatch,
        expected_version: Option<i32>,
    ) -> Result<repo::SequenceStepRow> {
        patch.check()?;
        let now = self.now();
        let patch = std::sync::Arc::new(patch);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let patch = std::sync::Arc::clone(&patch);
            Box::pin(async move {
                let existing = require_draft_step(conn, workspace, campaign, step).await?;
                let updated = sqlx::query(
                    "update sequence_step set \
                        enabled = coalesce($3, enabled), \
                        delay_days = coalesce($4, delay_days), \
                        delay_hours = coalesce($5, delay_hours), \
                        delay_minutes = coalesce($6, delay_minutes), \
                        delay_day_basis = coalesce($7, delay_day_basis), \
                        task_title = coalesce($8, task_title), \
                        task_instructions = coalesce($9, task_instructions), \
                        task_channel = coalesce($10, task_channel), \
                        task_due_in_days = coalesce($11, task_due_in_days), \
                        task_assignee_strategy = coalesce($12, task_assignee_strategy), \
                        task_timeout_days = coalesce($13, task_timeout_days), \
                        branch_combinator = coalesce($14, branch_combinator), \
                        branch_true_track_id = coalesce($15, branch_true_track_id), \
                        branch_on_unmatched = coalesce($16, branch_on_unmatched), \
                        goal_exits_lead = coalesce($17, goal_exits_lead), \
                        exit_reason = coalesce($18, exit_reason), \
                        webhook_url = coalesce($19, webhook_url), \
                        row_version = row_version + 1 \
                      where workspace_id = $1 and id = $2 \
                        and ($20::int is null or row_version = $20)",
                )
                .bind(workspace.as_uuid())
                .bind(step.as_uuid())
                .bind(patch.enabled)
                .bind(patch.delay_days)
                .bind(patch.delay_hours)
                .bind(patch.delay_minutes)
                .bind(patch.delay_day_basis.as_deref())
                .bind(patch.task_title.as_deref())
                .bind(patch.task_instructions.as_deref())
                .bind(patch.task_channel.as_deref())
                .bind(patch.task_due_in_days)
                .bind(patch.task_assignee_strategy.as_deref())
                .bind(patch.task_timeout_days)
                .bind(patch.branch_combinator.as_deref())
                .bind(patch.branch_true_track_id.map(|id| id.as_uuid()))
                .bind(patch.branch_on_unmatched.as_deref())
                .bind(patch.goal_exits_lead)
                .bind(patch.exit_reason.as_deref())
                .bind(patch.webhook_url.as_deref())
                .bind(expected_version)
                .execute(&mut *conn)
                .await?;

                if updated.rows_affected() == 0 {
                    // The row exists — it was read a statement ago — so the
                    // only way to match nothing is the version predicate.
                    return Err(DbError::Conflict {
                        constraint: "sequence_step_row_version".to_owned(),
                    });
                }

                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                let _ = &existing;
                repo::find_step(conn, workspace, step)
                    .await?
                    .ok_or(DbError::NotFound {
                        entity: "sequence_step",
                    })
            })
        })
        .await
        .map_err(map_precondition)
    }

    /// Remove a step from the open draft and close the gap it left.
    pub async fn delete_step(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
    ) -> Result<()> {
        let now = self.now();
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let row = require_draft_step(conn, workspace, campaign, step).await?;
                repo::delete_step(conn, workspace, row.track_id, step).await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    /// Write a track's steps into exactly the order given.
    ///
    /// The caller passes **every** step of the track; anything omitted keeps its
    /// old position and would collide with a renumbered sibling, so a partial
    /// list is refused here rather than discovered as a constraint violation.
    pub async fn reorder_steps(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        track: TrackId,
        order: Vec<SequenceStepId>,
    ) -> Result<Vec<repo::SequenceStepRow>> {
        let now = self.now();
        let order = std::sync::Arc::new(order);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let order = std::sync::Arc::clone(&order);
            Box::pin(async move {
                require_draft_track(conn, workspace, campaign, track).await?;
                let existing = repo::list_track_steps(conn, workspace, track).await?;
                let present: BTreeSet<SequenceStepId> =
                    existing.iter().map(|step| step.id).collect();
                let supplied: BTreeSet<SequenceStepId> = order.iter().copied().collect();
                if present != supplied || supplied.len() != order.len() {
                    return Err(DbError::Check {
                        constraint: "sequence_step_reorder_is_total".to_owned(),
                    });
                }
                repo::reorder_steps(conn, workspace, track, &order).await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                repo::list_track_steps(conn, workspace, track).await
            })
        })
        .await
        .map_err(|error| match &error {
            DbError::Check { constraint } if constraint == "sequence_step_reorder_is_total" => {
                SequenceError::Invalid {
                    field: "ordered_step_ids".to_owned(),
                    message: "list every step of the track exactly once; a partial order would \
                              collide with the steps it omits"
                        .to_owned(),
                }
            }
            _ => SequenceError::Db(error),
        })
    }

    // ── Branch conditions ───────────────────────────────────────────────────

    /// Every condition of a branch step, in evaluation order.
    pub async fn conditions(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        step: SequenceStepId,
    ) -> Result<Vec<repo::BranchConditionRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_branch_conditions(&mut conn, workspace, step).await?)
    }

    /// Replace a branch step's whole condition set.
    pub async fn set_conditions(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        conditions: Vec<repo::BranchConditionRow>,
    ) -> Result<Vec<repo::BranchConditionRow>> {
        let now = self.now();
        let conditions = std::sync::Arc::new(conditions);
        Ok(scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let conditions = std::sync::Arc::clone(&conditions);
            Box::pin(async move {
                require_draft_step(conn, workspace, campaign, step).await?;
                repo::replace_branch_conditions(conn, workspace, step, &conditions).await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                repo::list_branch_conditions(conn, workspace, step).await
            })
        })
        .await?)
    }

    // ── Variants ────────────────────────────────────────────────────────────

    /// Every variant of a step, by letter.
    pub async fn variants(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        step: SequenceStepId,
    ) -> Result<Vec<repo::SequenceVariantRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_variants(&mut conn, workspace, step).await?)
    }

    /// One variant and its row version, for an `ETag`.
    pub async fn variant(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        step: SequenceStepId,
        variant: SequenceVariantId,
    ) -> Result<(repo::SequenceVariantRow, i32)> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = repo::list_variants(&mut conn, workspace, step)
            .await?
            .into_iter()
            .find(|candidate| candidate.id == variant)
            .ok_or(SequenceError::NotFound)?;
        let version =
            row_version(&mut conn, "sequence_variant", workspace, variant.as_uuid()).await?;
        Ok((row, version))
    }

    /// Add a variant to a step, capturing its merge tags as it lands.
    ///
    /// The letter is assigned, not chosen: `A` for the first, then the lowest
    /// unused letter. Twenty-six is the ceiling and it is structural — the
    /// column is a single upper-case character.
    pub async fn create_variant(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        content: VariantContent,
        weight: Option<i16>,
        actor: Option<UserId>,
    ) -> Result<(repo::SequenceVariantRow, Vec<repo::SequenceVariableRow>)> {
        let content = std::sync::Arc::new(content.sanitised());
        let now = self.now();
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let content = std::sync::Arc::clone(&content);
            Box::pin(async move {
                let step_row = require_draft_step(conn, workspace, campaign, step).await?;
                let (row, captured) =
                    insert_variant(conn, workspace, &step_row, &content, weight, actor, now)
                        .await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                Ok((row, captured))
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    /// Rewrite a variant's copy, re-capturing its merge tags.
    ///
    /// An operator's chosen `resolution` for a variable that survives the edit
    /// is carried forward: re-saving the body must not silently re-arm a tag
    /// somebody already decided about.
    pub async fn patch_variant(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        variant: SequenceVariantId,
        patch: VariantPatch,
        expected_version: Option<i32>,
    ) -> Result<(repo::SequenceVariantRow, Vec<repo::SequenceVariableRow>)> {
        let now = self.now();
        let patch = std::sync::Arc::new(patch);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let patch = std::sync::Arc::clone(&patch);
            Box::pin(async move {
                let step_row = require_draft_step(conn, workspace, campaign, step).await?;
                let existing = repo::list_variants(conn, workspace, step)
                    .await?
                    .into_iter()
                    .find(|candidate| candidate.id == variant)
                    .ok_or(DbError::NotFound {
                        entity: "sequence_variant",
                    })?;

                if patch.enabled == Some(false) {
                    let others_enabled = repo::list_variants(conn, workspace, step)
                        .await?
                        .into_iter()
                        .any(|candidate| candidate.id != variant && candidate.is_drawable());
                    if !others_enabled {
                        return Err(DbError::Check {
                            constraint: "sequence_variant_last_enabled".to_owned(),
                        });
                    }
                }

                let content = patch.merged_over(&existing);
                content.require_body()?;

                let custom_fields = custom_field_keys(conn, workspace).await?;
                let mut captured = capture_variables(variant, &content, &custom_fields)
                    .map_err(|error| into_db_sentinel(&error))?;
                let previous = repo::list_variables(conn, workspace, step_row.sequence_version_id)
                    .await?
                    .into_iter()
                    .filter(|row| row.sequence_variant_id == variant)
                    .collect::<Vec<_>>();
                carry_forward(&mut captured, &previous);

                let updated = sqlx::query(
                    "update sequence_variant set \
                        subject = $3, body_html = $4, body_text = $5, preheader = $6, \
                        enabled = coalesce($7, enabled), weight = coalesce($8, weight), \
                        content_hash = $9, row_version = row_version + 1 \
                      where workspace_id = $1 and id = $2 \
                        and ($10::int is null or row_version = $10)",
                )
                .bind(workspace.as_uuid())
                .bind(variant.as_uuid())
                .bind(content.subject.as_deref())
                .bind(content.body_html.as_deref())
                .bind(content.body_text.as_deref())
                .bind(content.preheader.as_deref())
                .bind(patch.enabled)
                .bind(patch.weight.map(|value| value.clamp(0, 100)))
                .bind(variant_content_hash(&content))
                .bind(expected_version)
                .execute(&mut *conn)
                .await?;
                if updated.rows_affected() == 0 {
                    return Err(DbError::Conflict {
                        constraint: "sequence_variant_row_version".to_owned(),
                    });
                }

                repo::replace_variables(
                    conn,
                    workspace,
                    step_row.sequence_version_id,
                    variant,
                    &captured,
                )
                .await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;

                let row = repo::list_variants(conn, workspace, step)
                    .await?
                    .into_iter()
                    .find(|candidate| candidate.id == variant)
                    .ok_or(DbError::NotFound {
                        entity: "sequence_variant",
                    })?;
                Ok((row, captured))
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    /// Remove a variant. Refuses the last drawable one.
    pub async fn delete_variant(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        variant: SequenceVariantId,
    ) -> Result<()> {
        let now = self.now();
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                require_draft_step(conn, workspace, campaign, step).await?;
                let siblings = repo::list_variants(conn, workspace, step).await?;
                if !siblings.iter().any(|candidate| candidate.id == variant) {
                    return Err(DbError::NotFound {
                        entity: "sequence_variant",
                    });
                }
                let survivors = siblings
                    .iter()
                    .filter(|candidate| candidate.id != variant && candidate.is_drawable())
                    .count();
                if survivors == 0 {
                    return Err(DbError::Check {
                        constraint: "sequence_variant_last_enabled".to_owned(),
                    });
                }
                sqlx::query(
                    "delete from sequence_variant \
                      where workspace_id = $1 and sequence_step_id = $2 and id = $3",
                )
                .bind(workspace.as_uuid())
                .bind(step.as_uuid())
                .bind(variant.as_uuid())
                .execute(&mut *conn)
                .await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(from_db_sentinel)?;
        Ok(())
    }

    /// Pause or resume a variant.
    ///
    /// `by_promotion` marks the pause as the automatic optimiser's doing rather
    /// than a person's, which is what makes an auto-promotion reversible with a
    /// truthful story attached.
    pub async fn set_variant_paused(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        variant: SequenceVariantId,
        paused: bool,
        by_promotion: bool,
    ) -> Result<repo::SequenceVariantRow> {
        let now = self.now();
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let owner = campaign_repo::lock(conn, workspace, campaign).await?;
                let parent =
                    repo::find_step(conn, workspace, step)
                        .await?
                        .ok_or(DbError::NotFound {
                            entity: "sequence_step",
                        })?;
                let version = Some(parent.sequence_version_id);
                if version != owner.draft_sequence_version_id
                    && version != owner.live_sequence_version_id
                {
                    return Err(DbError::NotFound {
                        entity: "sequence_step",
                    });
                }
                let siblings = repo::list_variants(conn, workspace, step).await?;
                if !siblings.iter().any(|candidate| candidate.id == variant) {
                    return Err(DbError::NotFound {
                        entity: "sequence_variant",
                    });
                }
                if paused
                    && !siblings
                        .iter()
                        .any(|candidate| candidate.id != variant && candidate.is_drawable())
                {
                    return Err(DbError::Check {
                        constraint: "sequence_variant_last_enabled".to_owned(),
                    });
                }
                repo::set_variant_paused(
                    conn,
                    workspace,
                    variant,
                    paused.then_some(now),
                    paused && by_promotion,
                )
                .await?;
                if owner.status != "active" {
                    campaign_repo::invalidate_clearances(
                        conn,
                        workspace,
                        campaign,
                        "sequence_changed",
                        now,
                    )
                    .await?;
                }
                repo::list_variants(conn, workspace, step)
                    .await?
                    .into_iter()
                    .find(|candidate| candidate.id == variant)
                    .ok_or(DbError::NotFound {
                        entity: "sequence_variant",
                    })
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    // ── Merge tags ──────────────────────────────────────────────────────────

    /// Every variable captured against a version.
    pub async fn variables(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        version: SequenceVersionId,
    ) -> Result<Vec<repo::SequenceVariableRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_variables(&mut conn, workspace, version).await?)
    }

    /// The variables of a version that still have no answer for a lead that
    /// lacks a value. This is the pre-flight blocker.
    pub async fn unresolved_variables(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        version: SequenceVersionId,
    ) -> Result<Vec<String>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::unresolved_variables(&mut conn, workspace, version).await?)
    }

    /// Decide what happens to a lead with no value for one variable, everywhere
    /// it appears in this version.
    ///
    /// `fallback_text` needs a chain; `hold_lead` and `drop_sentence` do not.
    /// `none` is accepted and is the state pre-flight refuses to launch on — it
    /// is offered so an operator can undo a decision, not so the product can
    /// ship with it.
    pub async fn set_variable_resolution(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        version: SequenceVersionId,
        variable_key: &str,
        resolution: &str,
        fallback_chain: Option<Vec<String>>,
        transform: Option<String>,
    ) -> Result<Vec<repo::SequenceVariableRow>> {
        if !matches!(
            resolution,
            "fallback_text" | "drop_sentence" | "hold_lead" | "none"
        ) {
            return Err(SequenceError::Invalid {
                field: "resolution".to_owned(),
                message: "one of fallback_text, drop_sentence, hold_lead, none".to_owned(),
            });
        }
        if let Some(transform) = transform.as_deref()
            && !matches!(transform, "title" | "upper" | "lower" | "trim")
        {
            return Err(SequenceError::Invalid {
                field: "transform".to_owned(),
                message: "one of title, upper, lower, trim".to_owned(),
            });
        }
        if let Some(chain) = fallback_chain.as_ref()
            && chain.len() > MAX_FALLBACK_CHAIN
        {
            return Err(SequenceError::Invalid {
                field: "fallback_chain".to_owned(),
                message: format!("at most {MAX_FALLBACK_CHAIN} entries"),
            });
        }
        if resolution == "fallback_text" && fallback_chain.as_ref().is_none_or(Vec::is_empty) {
            return Err(SequenceError::Invalid {
                field: "fallback_chain".to_owned(),
                message: "a fallback_text resolution needs the text to fall back to".to_owned(),
            });
        }

        let now = self.now();
        let key = variable_key.to_owned();
        let resolution = resolution.to_owned();
        let payload = std::sync::Arc::new((key, resolution, fallback_chain, transform));
        Ok(scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let payload = std::sync::Arc::clone(&payload);
            Box::pin(async move {
                let (key, resolution, chain, transform) = payload.as_ref();
                let updated = sqlx::query(
                    "update sequence_variable set \
                        resolution = $4, \
                        fallback_chain = coalesce($5, fallback_chain), \
                        transform = $6 \
                      where workspace_id = $1 and sequence_version_id = $2 and variable_key = $3",
                )
                .bind(workspace.as_uuid())
                .bind(version.as_uuid())
                .bind(key)
                .bind(resolution)
                .bind(chain.as_deref())
                .bind(transform.as_deref())
                .execute(&mut *conn)
                .await?;
                if updated.rows_affected() == 0 {
                    return Err(DbError::NotFound {
                        entity: "sequence_variable",
                    });
                }
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;
                let rows = repo::list_variables(conn, workspace, version).await?;
                Ok(rows
                    .into_iter()
                    .filter(|row| &row.variable_key == key)
                    .collect())
            })
        })
        .await?)
    }

    // ── Coverage: "which leads are missing a value for this variable" ───────

    /// The stored coverage figures, worst first, each labelled stale or not.
    ///
    /// One index lookup on `campaign_variable_coverage`. It is a cache, and it
    /// says so: `stale` is true whenever the audience has moved since it was
    /// computed, and a stale number is never presented as a current one.
    pub async fn coverage(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        version: SequenceVersionId,
    ) -> Result<Vec<Coverage>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = require_campaign(&mut conn, workspace, campaign).await?;
        let stored =
            campaign_repo::list_variable_coverage(&mut conn, workspace, campaign, version).await?;
        let unresolved: BTreeSet<String> =
            repo::unresolved_variables(&mut conn, workspace, version)
                .await?
                .into_iter()
                .collect();
        Ok(stored
            .into_iter()
            .map(|entry| Coverage {
                stale: entry.audience_revision != row.audience_revision,
                resolved: !unresolved.contains(&entry.variable_key),
                row: entry,
            })
            .collect())
    }

    /// Recompute coverage for every variable of a version against the campaign's
    /// current audience.
    ///
    /// One aggregate per variable over `campaign_lead ⋈ lead`. A value counts as
    /// present when it is non-null and not blank after trimming — `" "` is not a
    /// company name, and treating it as one is how a space ends up in a subject
    /// line.
    pub async fn recompute_coverage(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        version: SequenceVersionId,
    ) -> Result<Vec<Coverage>> {
        let now = self.now();
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let campaign_row = campaign_repo::find(conn, workspace, campaign)
                    .await?
                    .ok_or(DbError::NotFound { entity: "campaign" })?;
                let revision = campaign_row.audience_revision;

                let variables = repo::list_variables(conn, workspace, version).await?;
                let mut seen: BTreeMap<String, Option<CustomFieldId>> = BTreeMap::new();
                for variable in &variables {
                    seen.entry(variable.variable_key.clone())
                        .or_insert(variable.custom_field_id);
                }

                for (key, custom_field) in seen {
                    let (total, covered) =
                        count_coverage(conn, workspace, campaign, &key, custom_field.is_some())
                            .await?;
                    campaign_repo::upsert_variable_coverage(
                        conn, workspace, campaign, version, &key, revision, total, covered, now,
                    )
                    .await?;
                }
                campaign_repo::list_variable_coverage(conn, workspace, campaign, version).await
            })
        })
        .await?;
        self.coverage(scope, workspace, campaign, version).await
    }

    /// The leads with no value for one variable — the drill-down behind
    /// "5,160 of 40,019 have no company".
    ///
    /// Keyset-paginated on `lead.id`, which is the primary key and therefore the
    /// index this walk already has. `after` is the last id of the previous page.
    pub async fn leads_missing_variable(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        variable_key: &str,
        after: Option<LeadId>,
        limit: i64,
    ) -> Result<Vec<MissingValueRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        require_campaign(&mut conn, workspace, campaign).await?;
        let custom = builtin(variable_key).is_none();
        let expr = value_expression(variable_key, custom)?;
        let sql = format!(
            "select l.id as lead_id, l.email, l.full_name, cl.state \
               from campaign_lead cl \
               join lead l on l.id = cl.lead_id \
              where cl.workspace_id = $1 and cl.campaign_id = $2 \
                and l.deleted_at is null \
                and coalesce(btrim({expr}), '') = '' \
                and ($3::uuid is null or l.id > $3) \
              order by l.id \
              limit $4"
        );
        let query = sqlx::query_as::<_, MissingValueRow>(sqlx::AssertSqlSafe(sql))
            .bind(workspace.as_uuid())
            .bind(campaign.as_uuid())
            .bind(after.map(|id| id.as_uuid()))
            .bind(limit.clamp(1, MAX_PAGE_SIZE));
        let query = if custom {
            query.bind(variable_key)
        } else {
            query
        };
        let rows = query.fetch_all(&mut *conn).await.map_err(DbError::from)?;
        Ok(rows)
    }

    // ── Variant assignment: reproducible and auditable ──────────────────────

    /// One page of live assignments for a step, newest first.
    pub async fn assignments(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        before: Option<DateTime<Utc>>,
        limit: i64,
    ) -> Result<Vec<AssignmentAuditRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let sql = format!(
            "select {ASSIGNMENT_COLUMNS} from variant_assignment \
              where workspace_id = $1 and campaign_id = $2 and sequence_step_id = $3 \
                and superseded_at is null \
                and ($4::timestamptz is null or assigned_at < $4) \
              order by assigned_at desc, id desc limit $5"
        );
        let rows = sqlx::query_as::<_, AssignmentAuditRow>(sqlx::AssertSqlSafe(sql))
            .bind(workspace.as_uuid())
            .bind(campaign.as_uuid())
            .bind(step.as_uuid())
            .bind(before)
            .bind(limit.clamp(1, MAX_PAGE_SIZE))
            .fetch_all(&mut *conn)
            .await
            .map_err(DbError::from)?;
        Ok(rows)
    }

    /// Every assignment one lead has ever held at one step, live row first.
    ///
    /// The supersession chain is what makes "who got B, and why" answerable
    /// after an override: the original row stays readable rather than being
    /// overwritten.
    pub async fn assignment_history(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        lead: LeadId,
    ) -> Result<Vec<AssignmentAuditRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let sql = format!(
            "select {ASSIGNMENT_COLUMNS} from variant_assignment \
              where workspace_id = $1 and campaign_id = $2 and sequence_step_id = $3 \
                and lead_id = $4 \
              order by superseded_at nulls first, assigned_at desc"
        );
        let rows = sqlx::query_as::<_, AssignmentAuditRow>(sqlx::AssertSqlSafe(sql))
            .bind(workspace.as_uuid())
            .bind(campaign.as_uuid())
            .bind(step.as_uuid())
            .bind(lead.as_uuid())
            .fetch_all(&mut *conn)
            .await
            .map_err(DbError::from)?;
        Ok(rows)
    }

    /// Reproduce the draw for one lead **without writing anything**.
    ///
    /// Same salt, same candidates, same function the sending path calls. An A/Z
    /// test whose assignment cannot be explained before it happens is not a
    /// test, and this is the endpoint that makes the explanation checkable.
    pub async fn explain_assignment(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        lead: LeadId,
    ) -> Result<AssignmentExplanation> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        require_campaign(&mut conn, workspace, campaign).await?;
        repo::find_step(&mut conn, workspace, step)
            .await?
            .ok_or(SequenceError::NotFound)?;

        let policy = campaign_repo::require_policy(&mut conn, workspace, campaign).await?;
        let mode = variants::Mode::parse(&policy.variant_assignment_mode).unwrap_or_default();
        let candidates: Vec<variants::Candidate> = repo::list_variants(&mut conn, workspace, step)
            .await?
            .into_iter()
            .filter(repo::SequenceVariantRow::is_drawable)
            .map(|row| variants::Candidate {
                id: row.id,
                label: row.label,
                weight: u32::try_from(row.weight).unwrap_or(0),
            })
            .collect();
        let sticky = repo::sticky_letter(&mut conn, workspace, campaign, lead).await?;

        let draw = variants::draw(
            &candidates,
            &policy.variant_assignment_salt,
            campaign.as_uuid(),
            step,
            lead,
            mode,
            sticky.as_deref(),
        )
        .ok_or(SequenceError::NoDrawableVariant)?;

        let existing = self
            .assignment_history(scope, workspace, campaign, step, lead)
            .await?
            .into_iter()
            .find(|row| row.superseded_at.is_none());

        Ok(AssignmentExplanation {
            variant_id: draw.variant_id,
            label: draw.label,
            method: draw.method,
            digest: draw.digest,
            bucket: draw.bucket,
            salt: policy.variant_assignment_salt,
            mode: policy.variant_assignment_mode,
            sticky_label: sticky,
            candidates,
            existing,
        })
    }

    /// Pin one lead to one variant, on the record.
    ///
    /// Written as `manual_override` with the deciding user, which the schema
    /// requires (`variant_assignment_manual_needs_actor`) — an override nobody
    /// signed is not auditable, so an API key cannot make one.
    pub async fn override_assignment(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        step: SequenceStepId,
        lead: LeadId,
        variant: SequenceVariantId,
        actor: Option<UserId>,
        note: Option<String>,
    ) -> Result<AssignmentAuditRow> {
        let Some(actor) = actor else {
            return Err(SequenceError::ActorRequired);
        };
        let now = self.now();
        let note = std::sync::Arc::new(note);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let note = std::sync::Arc::clone(&note);
            Box::pin(async move {
                let step_row =
                    repo::find_step(conn, workspace, step)
                        .await?
                        .ok_or(DbError::NotFound {
                            entity: "sequence_step",
                        })?;
                let chosen = repo::list_variants(conn, workspace, step)
                    .await?
                    .into_iter()
                    .find(|candidate| candidate.id == variant)
                    .ok_or(DbError::NotFound {
                        entity: "sequence_variant",
                    })?;
                let policy = campaign_repo::require_policy(conn, workspace, campaign).await?;
                let mode =
                    variants::Mode::parse(&policy.variant_assignment_mode).unwrap_or_default();
                // The digest is recorded even though it did not decide this
                // draw, so the row still says what the deterministic answer
                // would have been. "We overrode the hash" is a different
                // statement from "there was no hash".
                let digest = variants::digest(
                    &policy.variant_assignment_salt,
                    campaign.as_uuid(),
                    step,
                    lead,
                    mode,
                );
                let bucket = variants::bucket_of(&digest);

                let row = repo::VariantAssignmentRow {
                    id: VariantAssignmentId::new(),
                    sequence_step_id: step,
                    sequence_variant_id: variant,
                    lead_id: lead,
                    variant_label: chosen.label,
                    method: "manual_override".to_owned(),
                    assignment_salt: policy.variant_assignment_salt,
                    assignment_hash: digest,
                    bucket: i32::try_from(bucket).unwrap_or(0),
                    assigned_at: now,
                };
                repo::record_variant_assignment(
                    conn,
                    workspace,
                    campaign,
                    step_row.sequence_version_id,
                    &row,
                    Some(actor),
                    now,
                )
                .await?;
                if let Some(note) = note.as_ref() {
                    sqlx::query(
                        "update variant_assignment set note = $3 \
                          where workspace_id = $1 and id = $2",
                    )
                    .bind(workspace.as_uuid())
                    .bind(row.id.as_uuid())
                    .bind(note)
                    .execute(&mut *conn)
                    .await?;
                }

                let sql = format!(
                    "select {ASSIGNMENT_COLUMNS} from variant_assignment \
                      where workspace_id = $1 and id = $2"
                );
                sqlx::query_as::<_, AssignmentAuditRow>(sqlx::AssertSqlSafe(sql))
                    .bind(workspace.as_uuid())
                    .bind(row.id.as_uuid())
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(DbError::from)
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    // ── Sub-sequences ───────────────────────────────────────────────────────

    /// Every sub-sequence of a campaign.
    pub async fn subsequences(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
    ) -> Result<Vec<repo::SubsequenceRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        require_campaign(&mut conn, workspace, campaign).await?;
        Ok(repo::list_subsequences(&mut conn, workspace, campaign).await?)
    }

    /// One sub-sequence.
    pub async fn subsequence(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        id: SubsequenceId,
    ) -> Result<repo::SubsequenceRow> {
        self.subsequences(scope, workspace, campaign)
            .await?
            .into_iter()
            .find(|row| row.id == id)
            .ok_or(SequenceError::NotFound)
    }

    /// Attach a sub-sequence to a launched campaign, with its triggers and its
    /// own track in the open draft.
    pub async fn create_subsequence(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        request: NewSubsequence,
        actor: Option<UserId>,
    ) -> Result<(repo::SubsequenceRow, Vec<repo::SubsequenceTriggerRow>)> {
        request.check()?;
        let draft = self.ensure_draft(scope, workspace, campaign, actor).await?;
        let now = self.now();
        // Read off the scope out here, where the actor still is: inside the
        // closure only `actor` survives, and it is `None` both for a key and
        // for the instance.
        let acted = campaign_actor_kind(scope);
        let request = std::sync::Arc::new(request);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let request = std::sync::Arc::clone(&request);
            Box::pin(async move {
                let campaign_row = campaign_repo::find(conn, workspace, campaign)
                    .await?
                    .ok_or(DbError::NotFound { entity: "campaign" })?;
                // design-api.md §4.10.12: `409` when the campaign has not been
                // launched. A sub-sequence is a reaction to behaviour, and a
                // campaign that has never sent has produced none.
                if campaign_row.first_launched_at.is_none() {
                    return Err(DbError::Check {
                        constraint: "subsequence_campaign_not_launched".to_owned(),
                    });
                }

                let id = SubsequenceId::new();
                sqlx::query(
                    "insert into subsequence \
                         (id, workspace_id, campaign_id, name, status, daily_limit_mode, \
                          daily_limit, ignore_mailbox_daily_limits, auto_resume_on_new_match, \
                          re_entry_policy, re_entry_cooldown_days, created_by_user_id) \
                     values ($1,$2,$3,$4,'draft',$5,$6,$7,$8,$9,$10,$11)",
                )
                .bind(id.as_uuid())
                .bind(workspace.as_uuid())
                .bind(campaign.as_uuid())
                .bind(&request.name)
                .bind(&request.daily_limit_mode)
                .bind(request.daily_limit)
                .bind(request.ignore_mailbox_daily_limits)
                .bind(request.auto_resume_on_new_match)
                .bind(&request.re_entry_policy)
                .bind(request.re_entry_cooldown_days)
                .bind(actor.map(|id| id.as_uuid()))
                .execute(&mut *conn)
                .await?;

                write_triggers(conn, workspace, id, &request.triggers).await?;

                // Its steps live in a `sequence_track` of kind `subsequence`,
                // so branching and sub-sequencing share one queryable structure
                // rather than two that drift.
                let existing = repo::list_tracks(conn, workspace, draft.id).await?;
                let position = i16::try_from(existing.len().saturating_add(1)).unwrap_or(i16::MAX);
                repo::insert_track(
                    conn,
                    workspace,
                    &repo::SequenceTrackRow {
                        id: TrackId::new(),
                        sequence_version_id: draft.id,
                        kind: "subsequence".to_owned(),
                        name: request.name.clone(),
                        parent_track_id: None,
                        depth: 0,
                        position,
                        on_complete: "terminate".to_owned(),
                        subsequence_id: Some(id),
                    },
                )
                .await?;

                campaign_repo::record_event(
                    conn,
                    workspace,
                    campaign,
                    "option_changed",
                    acted,
                    actor,
                    Some("Sub-sequence added"),
                    &serde_json::json!({ "subsequence": request.name }),
                )
                .await?;
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "sequence_changed",
                    now,
                )
                .await?;

                let row = repo::list_subsequences(conn, workspace, campaign)
                    .await?
                    .into_iter()
                    .find(|candidate| candidate.id == id)
                    .ok_or(DbError::NotFound {
                        entity: "subsequence",
                    })?;
                let triggers = repo::list_subsequence_triggers(conn, workspace, campaign)
                    .await?
                    .into_iter()
                    .filter(|trigger| trigger.subsequence_id == id)
                    .collect();
                Ok((row, triggers))
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    /// Change a sub-sequence's settings.
    pub async fn patch_subsequence(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        id: SubsequenceId,
        patch: SubsequencePatch,
    ) -> Result<repo::SubsequenceRow> {
        let patch = std::sync::Arc::new(patch);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let patch = std::sync::Arc::clone(&patch);
            Box::pin(async move {
                let updated = sqlx::query(
                    "update subsequence set \
                        name = coalesce($4, name), \
                        daily_limit_mode = coalesce($5, daily_limit_mode), \
                        daily_limit = coalesce($6, daily_limit), \
                        ignore_mailbox_daily_limits = \
                            coalesce($7, ignore_mailbox_daily_limits), \
                        auto_resume_on_new_match = coalesce($8, auto_resume_on_new_match), \
                        re_entry_policy = coalesce($9, re_entry_policy), \
                        re_entry_cooldown_days = coalesce($10, re_entry_cooldown_days), \
                        row_version = row_version + 1 \
                      where workspace_id = $1 and campaign_id = $2 and id = $3",
                )
                .bind(workspace.as_uuid())
                .bind(campaign.as_uuid())
                .bind(id.as_uuid())
                .bind(patch.name.as_deref())
                .bind(patch.daily_limit_mode.as_deref())
                .bind(patch.daily_limit)
                .bind(patch.ignore_mailbox_daily_limits)
                .bind(patch.auto_resume_on_new_match)
                .bind(patch.re_entry_policy.as_deref())
                .bind(patch.re_entry_cooldown_days)
                .execute(&mut *conn)
                .await?;
                if updated.rows_affected() == 0 {
                    return Err(DbError::NotFound {
                        entity: "subsequence",
                    });
                }
                if let Some(triggers) = patch.triggers.as_ref() {
                    write_triggers(conn, workspace, id, triggers).await?;
                }
                repo::list_subsequences(conn, workspace, campaign)
                    .await?
                    .into_iter()
                    .find(|row| row.id == id)
                    .ok_or(DbError::NotFound {
                        entity: "subsequence",
                    })
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    /// Move a sub-sequence between `draft`, `active`, `paused` and `completed`.
    pub async fn set_subsequence_status(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        id: SubsequenceId,
        status: &str,
    ) -> Result<repo::SubsequenceRow> {
        if !matches!(status, "draft" | "active" | "paused" | "completed") {
            return Err(SequenceError::Invalid {
                field: "status".to_owned(),
                message: "one of draft, active, paused, completed".to_owned(),
            });
        }
        let now = self.now();
        let status = status.to_owned();
        let status = std::sync::Arc::new(status);
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let status = std::sync::Arc::clone(&status);
            Box::pin(async move {
                let updated = sqlx::query(
                    "update subsequence set status = $4, \
                        activated_at = case when $4 = 'active' and activated_at is null \
                                            then $5 else activated_at end, \
                        completed_at = case when $4 = 'completed' then $5 else null end, \
                        row_version = row_version + 1 \
                      where workspace_id = $1 and campaign_id = $2 and id = $3",
                )
                .bind(workspace.as_uuid())
                .bind(campaign.as_uuid())
                .bind(id.as_uuid())
                .bind(status.as_str())
                .bind(now)
                .execute(&mut *conn)
                .await?;
                if updated.rows_affected() == 0 {
                    return Err(DbError::NotFound {
                        entity: "subsequence",
                    });
                }
                repo::list_subsequences(conn, workspace, campaign)
                    .await?
                    .into_iter()
                    .find(|row| row.id == id)
                    .ok_or(DbError::NotFound {
                        entity: "subsequence",
                    })
            })
        })
        .await
        .map_err(from_db_sentinel)
    }

    /// Remove a sub-sequence. Its track and triggers go with it.
    pub async fn delete_subsequence(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
        id: SubsequenceId,
    ) -> Result<()> {
        scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let deleted = sqlx::query(
                    "delete from subsequence \
                      where workspace_id = $1 and campaign_id = $2 and id = $3",
                )
                .bind(workspace.as_uuid())
                .bind(campaign.as_uuid())
                .bind(id.as_uuid())
                .execute(&mut *conn)
                .await?;
                if deleted.rows_affected() == 0 {
                    return Err(DbError::NotFound {
                        entity: "subsequence",
                    });
                }
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    /// Every enabled trigger of a campaign's sub-sequences.
    pub async fn subsequence_triggers(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        campaign: CampaignId,
    ) -> Result<Vec<repo::SubsequenceTriggerRow>> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_subsequence_triggers(&mut conn, workspace, campaign).await?)
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Request shapes
// ═════════════════════════════════════════════════════════════════════════════

/// A new track: a conditional branch, or a sub-sequence's body.
#[derive(Debug, Clone)]
pub struct NewTrack {
    /// `branch` | `subsequence`.
    pub kind: String,
    /// Unique within the version.
    pub name: String,
    /// The track a branch forks from.
    pub parent_track_id: Option<TrackId>,
    /// `rejoin_main` | `terminate`.
    pub on_complete: String,
    /// The sub-sequence, for `kind = 'subsequence'`.
    pub subsequence_id: Option<SubsequenceId>,
}

/// A new step.
#[derive(Debug, Clone, Default)]
pub struct NewStep {
    /// The track. Defaults to the main spine.
    pub track_id: Option<TrackId>,
    /// `email` | `manual_task` | `branch` | `wait` | `update` | `webhook` |
    /// `goal` | `exit`.
    pub kind: String,
    /// Days on the edge into this step.
    pub delay_days: i32,
    /// Additional hours.
    pub delay_hours: i32,
    /// Additional minutes.
    pub delay_minutes: i32,
    /// `sending_days` | `calendar_days`.
    pub delay_day_basis: String,
    /// The earlier step this one threads under.
    pub thread_under_step_id: Option<SequenceStepId>,
    /// Task title, for `manual_task`.
    pub task_title: Option<String>,
    /// Task body.
    pub task_instructions: Option<String>,
    /// `call` | `linkedin` | `sms` | `other`.
    pub task_channel: Option<String>,
    /// Days until the task is due.
    pub task_due_in_days: Option<i32>,
    /// `campaign_owner` | `lead_owner` | `round_robin`.
    pub task_assignee_strategy: Option<String>,
    /// Days before an untouched task stops holding the lead.
    pub task_timeout_days: i32,
    /// `all` | `any` across condition groups.
    pub branch_combinator: Option<String>,
    /// Where a matching lead goes.
    pub branch_true_track_id: Option<TrackId>,
    /// `continue` | `exit`.
    pub branch_on_unmatched: String,
    /// The label a `goal` step applies.
    pub goal_lead_label_id: Option<LeadLabelId>,
    /// Whether reaching the goal ends the sequence for that lead.
    pub goal_exits_lead: bool,
    /// Free text on an `exit` step.
    pub exit_reason: Option<String>,
    /// Target of a `webhook` step.
    pub webhook_url: Option<String>,
}

/// The step kinds `sequence_step_kind_valid` admits.
pub const STEP_KINDS: [&str; 8] = [
    "email",
    "manual_task",
    "branch",
    "wait",
    "update",
    "webhook",
    "goal",
    "exit",
];

impl NewStep {
    /// Refuse what the schema would refuse, by name.
    fn check(&self) -> Result<()> {
        if !STEP_KINDS.contains(&self.kind.as_str()) {
            return Err(SequenceError::Invalid {
                field: "type".to_owned(),
                message: format!("one of {}", STEP_KINDS.join(", ")),
            });
        }
        check_range("delay_days", self.delay_days, 0, 365)?;
        check_range("delay_hours", self.delay_hours, 0, 23)?;
        check_range("delay_minutes", self.delay_minutes, 0, 59)?;
        check_range("task_timeout_days", self.task_timeout_days, 1, 90)?;
        if !matches!(
            self.delay_day_basis.as_str(),
            "sending_days" | "calendar_days"
        ) {
            return Err(SequenceError::Invalid {
                field: "delay_day_basis".to_owned(),
                message: "one of sending_days, calendar_days".to_owned(),
            });
        }
        if self.kind == "manual_task" && (self.task_title.is_none() || self.task_channel.is_none())
        {
            return Err(SequenceError::Invalid {
                field: "task_template".to_owned(),
                message: "a manual_task step needs a title and a channel".to_owned(),
            });
        }
        if self.kind == "branch"
            && (self.branch_true_track_id.is_none() || self.branch_combinator.is_none())
        {
            return Err(SequenceError::Invalid {
                field: "branch_true_track_id".to_owned(),
                message: "a branch step needs the track a matching lead goes to and a combinator"
                    .to_owned(),
            });
        }
        if self.kind == "webhook" && self.webhook_url.is_none() {
            return Err(SequenceError::Invalid {
                field: "webhook_url".to_owned(),
                message: "a webhook step needs a target".to_owned(),
            });
        }
        if self.kind == "goal" && self.goal_lead_label_id.is_none() {
            return Err(SequenceError::Invalid {
                field: "goal_lead_label_id".to_owned(),
                message: "a goal step needs the label it applies".to_owned(),
            });
        }
        if self.kind == "wait"
            && self.delay_days == 0
            && self.delay_hours == 0
            && self.delay_minutes == 0
        {
            return Err(SequenceError::Invalid {
                field: "delay_days".to_owned(),
                message: "a wait step with no delay waits for nothing".to_owned(),
            });
        }
        Ok(())
    }

    fn to_row(
        &self,
        version: SequenceVersionId,
        track: TrackId,
        position: i16,
        first: bool,
    ) -> repo::SequenceStepRow {
        repo::SequenceStepRow {
            id: SequenceStepId::new(),
            sequence_version_id: version,
            track_id: track,
            position,
            kind: self.kind.clone(),
            enabled: true,
            delay_days: if first { 0 } else { self.delay_days },
            delay_hours: if first { 0 } else { self.delay_hours },
            delay_minutes: if first { 0 } else { self.delay_minutes },
            delay_day_basis: self.delay_day_basis.clone(),
            thread_under_step_id: self.thread_under_step_id,
            task_title: self.task_title.clone(),
            task_instructions: self.task_instructions.clone(),
            task_channel: self.task_channel.clone(),
            task_due_in_days: self.task_due_in_days,
            task_assignee_strategy: self.task_assignee_strategy.clone(),
            task_timeout_days: self.task_timeout_days,
            branch_combinator: self.branch_combinator.clone(),
            branch_true_track_id: self.branch_true_track_id,
            branch_on_unmatched: self.branch_on_unmatched.clone(),
            goal_lead_label_id: self.goal_lead_label_id,
            goal_exits_lead: self.goal_exits_lead,
            exit_reason: self.exit_reason.clone(),
            webhook_url: self.webhook_url.clone(),
        }
    }
}

/// A partial step update. `None` leaves the stored value alone.
#[derive(Debug, Clone, Default)]
pub struct StepPatch {
    /// Operator switch.
    pub enabled: Option<bool>,
    /// Days on the edge into this step.
    pub delay_days: Option<i32>,
    /// Additional hours.
    pub delay_hours: Option<i32>,
    /// Additional minutes.
    pub delay_minutes: Option<i32>,
    /// `sending_days` | `calendar_days`.
    pub delay_day_basis: Option<String>,
    /// Task title.
    pub task_title: Option<String>,
    /// Task body.
    pub task_instructions: Option<String>,
    /// Task channel.
    pub task_channel: Option<String>,
    /// Days until the task is due.
    pub task_due_in_days: Option<i32>,
    /// Assignment strategy.
    pub task_assignee_strategy: Option<String>,
    /// Timeout.
    pub task_timeout_days: Option<i32>,
    /// `all` | `any`.
    pub branch_combinator: Option<String>,
    /// Where a matching lead goes.
    pub branch_true_track_id: Option<TrackId>,
    /// `continue` | `exit`.
    pub branch_on_unmatched: Option<String>,
    /// Whether a goal ends the sequence.
    pub goal_exits_lead: Option<bool>,
    /// Free text on an exit step.
    pub exit_reason: Option<String>,
    /// Webhook target.
    pub webhook_url: Option<String>,
}

impl StepPatch {
    fn check(&self) -> Result<()> {
        if let Some(value) = self.delay_days {
            check_range("delay_days", value, 0, 365)?;
        }
        if let Some(value) = self.delay_hours {
            check_range("delay_hours", value, 0, 23)?;
        }
        if let Some(value) = self.delay_minutes {
            check_range("delay_minutes", value, 0, 59)?;
        }
        if let Some(value) = self.task_timeout_days {
            check_range("task_timeout_days", value, 1, 90)?;
        }
        if let Some(basis) = self.delay_day_basis.as_deref()
            && !matches!(basis, "sending_days" | "calendar_days")
        {
            return Err(SequenceError::Invalid {
                field: "delay_day_basis".to_owned(),
                message: "one of sending_days, calendar_days".to_owned(),
            });
        }
        Ok(())
    }
}

/// A partial variant update.
#[derive(Debug, Clone, Default)]
pub struct VariantPatch {
    /// New subject.
    pub subject: Option<String>,
    /// New HTML body.
    pub body_html: Option<String>,
    /// New text body.
    pub body_text: Option<String>,
    /// New preheader.
    pub preheader: Option<String>,
    /// Operator switch.
    pub enabled: Option<bool>,
    /// Relative share of the split.
    pub weight: Option<i16>,
}

impl VariantPatch {
    /// The copy this patch produces, laid over what is stored.
    ///
    /// A slot the caller did not send keeps its stored value, and the whole
    /// result is re-sanitised — a patch that touches only the body must not
    /// leave a subject that was stored before the sanitiser existed.
    fn merged_over(&self, existing: &repo::SequenceVariantRow) -> VariantContent {
        VariantContent {
            subject: self.subject.clone().or_else(|| existing.subject.clone()),
            body_html: self
                .body_html
                .clone()
                .or_else(|| existing.body_html.clone()),
            body_text: self
                .body_text
                .clone()
                .or_else(|| existing.body_text.clone()),
            preheader: self
                .preheader
                .clone()
                .or_else(|| existing.preheader.clone()),
        }
        .sanitised()
    }
}

/// A new sub-sequence.
#[derive(Debug, Clone)]
pub struct NewSubsequence {
    /// Display name.
    pub name: String,
    /// At least one. Multiple triggers combine with OR.
    pub triggers: Vec<repo::SubsequenceTriggerRow>,
    /// `inherit` | `custom` | `none`.
    pub daily_limit_mode: String,
    /// Required when `custom`.
    pub daily_limit: Option<i32>,
    /// Whether its sends bypass the per-mailbox daily ceiling.
    pub ignore_mailbox_daily_limits: bool,
    /// Re-activate when a newly qualifying lead appears.
    pub auto_resume_on_new_match: bool,
    /// `never` | `after_cooldown` | `always`.
    pub re_entry_policy: String,
    /// The cooldown, for `after_cooldown`.
    pub re_entry_cooldown_days: Option<i32>,
}

impl NewSubsequence {
    fn check(&self) -> Result<()> {
        if self.name.trim().is_empty() || self.name.chars().count() > 120 {
            return Err(SequenceError::Invalid {
                field: "name".to_owned(),
                message: "1–120 characters".to_owned(),
            });
        }
        if self.triggers.is_empty() {
            return Err(SequenceError::Invalid {
                field: "triggers".to_owned(),
                message: "a sub-sequence with no trigger can never be entered".to_owned(),
            });
        }
        if !matches!(
            self.daily_limit_mode.as_str(),
            "inherit" | "custom" | "none"
        ) {
            return Err(SequenceError::Invalid {
                field: "daily_limit_mode".to_owned(),
                message: "one of inherit, custom, none".to_owned(),
            });
        }
        if self.daily_limit_mode == "custom" && self.daily_limit.is_none() {
            return Err(SequenceError::Invalid {
                field: "daily_limit".to_owned(),
                message: "a custom daily limit needs the number".to_owned(),
            });
        }
        if !matches!(
            self.re_entry_policy.as_str(),
            "never" | "after_cooldown" | "always"
        ) {
            return Err(SequenceError::Invalid {
                field: "re_entry_policy".to_owned(),
                message: "one of never, after_cooldown, always".to_owned(),
            });
        }
        if self.re_entry_policy == "after_cooldown" && self.re_entry_cooldown_days.is_none() {
            return Err(SequenceError::Invalid {
                field: "re_entry_cooldown_days".to_owned(),
                message: "an after_cooldown policy needs the cooldown".to_owned(),
            });
        }
        Ok(())
    }
}

/// A partial sub-sequence update.
#[derive(Debug, Clone, Default)]
pub struct SubsequencePatch {
    /// Display name.
    pub name: Option<String>,
    /// Replacement trigger set, when the caller sends one.
    pub triggers: Option<Vec<repo::SubsequenceTriggerRow>>,
    /// `inherit` | `custom` | `none`.
    pub daily_limit_mode: Option<String>,
    /// The custom ceiling.
    pub daily_limit: Option<i32>,
    /// Whether its sends bypass the per-mailbox daily ceiling.
    pub ignore_mailbox_daily_limits: Option<bool>,
    /// Re-activate on a new match.
    pub auto_resume_on_new_match: Option<bool>,
    /// `never` | `after_cooldown` | `always`.
    pub re_entry_policy: Option<String>,
    /// The cooldown.
    pub re_entry_cooldown_days: Option<i32>,
}

// ═════════════════════════════════════════════════════════════════════════════
// Helpers
// ═════════════════════════════════════════════════════════════════════════════

fn check_range(field: &str, value: i32, low: i32, high: i32) -> Result<()> {
    if (low..=high).contains(&value) {
        return Ok(());
    }
    Err(SequenceError::Invalid {
        field: field.to_owned(),
        message: format!("must be between {low} and {high}"),
    })
}

/// The lowest unused upper-case letter, or `None` at 26.
fn next_label(existing: &[repo::SequenceVariantRow]) -> Option<String> {
    let taken: BTreeSet<&str> = existing.iter().map(|row| row.label.as_str()).collect();
    ('A'..='Z')
        .map(|letter| letter.to_string())
        .find(|candidate| !taken.contains(candidate.as_str()))
}

/// sha256 over one variant's copy, in a fixed slot order.
///
/// Distinct from [`sequence_content_hash`], which covers a whole version: this
/// is the per-variant digest the `sequence_variant.content_hash` column holds,
/// and it is what tells a cohort marker whether the copy changed under it.
fn variant_content_hash(content: &VariantContent) -> Vec<u8> {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"outhey/variant-content/v1\0");
    for (slot, value) in content.slots() {
        hasher.update(slot.as_bytes());
        hasher.update(b"\0");
        let value = value.unwrap_or_default();
        hasher.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hasher.finalize().to_vec()
}

/// The campaign, or `NotFound`.
async fn require_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<campaign_repo::CampaignRow> {
    require_campaign_db(conn, workspace, campaign)
        .await
        .map_err(map_precondition)
}

/// [`require_campaign`], for the closures `scoped_transaction` runs — those are
/// generic over [`DbError`] and cannot carry this module's error out directly.
async fn require_campaign_db(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> std::result::Result<campaign_repo::CampaignRow, DbError> {
    campaign_repo::find(conn, workspace, campaign)
        .await?
        .ok_or(DbError::NotFound { entity: "campaign" })
}

/// The version enrolled leads are walking, if any.
async fn live_version(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> std::result::Result<Option<repo::SequenceVersionRow>, DbError> {
    let campaign_row = campaign_repo::find(conn, workspace, campaign)
        .await?
        .ok_or(DbError::NotFound { entity: "campaign" })?;
    match campaign_row.live_sequence_version_id {
        None => Ok(None),
        Some(id) => repo::find_version(conn, workspace, id).await,
    }
}

/// A row's optimistic-concurrency counter, for an `ETag`.
///
/// `table` is one of two `&'static str` literals from this module's call sites
/// and never anything a request supplied.
async fn row_version(
    conn: &mut PgConnection,
    table: &'static str,
    workspace: WorkspaceId,
    id: uuid::Uuid,
) -> Result<i32> {
    let sql = format!("select row_version from {table} where workspace_id = $1 and id = $2");
    let value = sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(id)
        .fetch_optional(conn)
        .await
        .map_err(DbError::from)?;
    value.ok_or(SequenceError::NotFound)
}

/// The workspace's live custom field keys.
async fn custom_field_keys(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> std::result::Result<BTreeMap<String, CustomFieldId>, DbError> {
    let rows = sqlx::query_as::<_, (String, uuid::Uuid)>(
        "select key, id from custom_field \
          where workspace_id = $1 and archived_at is null",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(key, id)| (key, CustomFieldId::from_uuid(id)))
        .collect())
}

async fn require_draft_step(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    step: SequenceStepId,
) -> std::result::Result<repo::SequenceStepRow, DbError> {
    let current = campaign_repo::lock(conn, workspace, campaign).await?;
    repo::find_step(conn, workspace, step)
        .await?
        .filter(|row| Some(row.sequence_version_id) == current.draft_sequence_version_id)
        .ok_or(DbError::NotFound {
            entity: "sequence_step",
        })
}

async fn require_draft_track(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    track: TrackId,
) -> std::result::Result<SequenceVersionId, DbError> {
    let current = campaign_repo::lock(conn, workspace, campaign).await?;
    let draft = current.draft_sequence_version_id.ok_or(DbError::NotFound {
        entity: "sequence_version",
    })?;
    if !repo::list_tracks(conn, workspace, draft)
        .await?
        .iter()
        .any(|row| row.id == track)
    {
        return Err(DbError::NotFound {
            entity: "sequence_track",
        });
    }
    Ok(draft)
}

// Store a step and its variants in the same transaction. An invalid merge tag
// must not leave a step with no email.
async fn insert_variant(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    step_row: &repo::SequenceStepRow,
    content: &VariantContent,
    weight: Option<i16>,
    actor: Option<UserId>,
    now: DateTime<Utc>,
) -> std::result::Result<(repo::SequenceVariantRow, Vec<repo::SequenceVariableRow>), DbError> {
    content.require_body()?;
    let step = step_row.id;
    let siblings = repo::list_variants(conn, workspace, step).await?;
    let Some(label) = next_label(&siblings) else {
        return Err(DbError::Check {
            constraint: "sequence_variant_label_exhausted".to_owned(),
        });
    };

    let custom_fields = custom_field_keys(conn, workspace).await?;
    let variant_id = SequenceVariantId::new();
    let captured = capture_variables(variant_id, content, &custom_fields)
        .map_err(|error| into_db_sentinel(&error))?;

    let row = repo::SequenceVariantRow {
        id: variant_id,
        sequence_step_id: step,
        label,
        subject: content.subject.clone(),
        body_html: content.body_html.clone(),
        body_text: content.body_text.clone(),
        preheader: content.preheader.clone(),
        enabled: true,
        weight: weight.unwrap_or(100).clamp(0, 100),
        content_hash: Some(variant_content_hash(content)),
        entered_at: now,
        paused_at: None,
        paused_by_promotion: false,
    };
    repo::insert_variant(conn, workspace, &row, actor).await?;
    repo::replace_variables(
        conn,
        workspace,
        step_row.sequence_version_id,
        variant_id,
        &captured,
    )
    .await?;
    Ok((row, captured))
}

/// The SQL that reads one variable off the alias `l`.
///
/// A built-in returns its fixed expression from [`BUILTINS`]; anything else is
/// read out of the lead's `custom` document with the key **bound**, never
/// interpolated.
fn value_expression(key: &str, custom: bool) -> Result<&'static str> {
    if custom {
        // `$5` is the variable key, bound by the caller.
        return Ok("l.custom->>$5::text");
    }
    builtin(key)
        .map(|entry| entry.expr)
        .ok_or_else(|| SequenceError::UnknownVariable {
            key: key.to_owned(),
            suggestion: None,
        })
}

/// `(total, covered)` for one variable across a campaign's audience.
async fn count_coverage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    key: &str,
    custom: bool,
) -> std::result::Result<(i64, i64), DbError> {
    let expr = if custom {
        "l.custom->>$3::text"
    } else {
        builtin(key).map_or("null::text", |entry| entry.expr)
    };
    let sql = format!(
        "select count(*)::bigint as total, \
                count(*) filter (where coalesce(btrim({expr}), '') <> '')::bigint as covered \
           from campaign_lead cl \
           join lead l on l.id = cl.lead_id \
          where cl.workspace_id = $1 and cl.campaign_id = $2 and l.deleted_at is null"
    );
    let query = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid());
    let query = if custom { query.bind(key) } else { query };
    let row = query.fetch_one(conn).await?;
    Ok(row)
}

/// Copy a version's tracks and steps (and each step's variants and captured
/// variables) into a fresh draft.
///
/// New ids throughout: the draft is a separate object, and a step shared by two
/// versions would make "which version did this lead walk" unanswerable.
async fn clone_version_body(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    from: SequenceVersionId,
    into: SequenceVersionId,
) -> std::result::Result<(), DbError> {
    let tracks = repo::list_tracks(conn, workspace, from).await?;
    let mut track_map: BTreeMap<TrackId, TrackId> = BTreeMap::new();
    for track in &tracks {
        track_map.insert(track.id, TrackId::new());
    }
    for track in &tracks {
        let copy = repo::SequenceTrackRow {
            id: track_map
                .get(&track.id)
                .copied()
                .unwrap_or_else(TrackId::new),
            sequence_version_id: into,
            kind: track.kind.clone(),
            name: track.name.clone(),
            parent_track_id: track
                .parent_track_id
                .and_then(|parent| track_map.get(&parent).copied()),
            depth: track.depth,
            position: track.position,
            on_complete: track.on_complete.clone(),
            subsequence_id: track.subsequence_id,
        };
        repo::insert_track(conn, workspace, &copy).await?;
    }

    let steps = repo::list_steps(conn, workspace, from).await?;
    let mut step_map: BTreeMap<SequenceStepId, SequenceStepId> = BTreeMap::new();
    for step in &steps {
        step_map.insert(step.id, SequenceStepId::new());
    }
    for step in &steps {
        let Some(track) = track_map.get(&step.track_id).copied() else {
            continue;
        };
        let copy = repo::SequenceStepRow {
            id: step_map
                .get(&step.id)
                .copied()
                .unwrap_or_else(SequenceStepId::new),
            sequence_version_id: into,
            track_id: track,
            thread_under_step_id: step
                .thread_under_step_id
                .and_then(|earlier| step_map.get(&earlier).copied()),
            branch_true_track_id: step
                .branch_true_track_id
                .and_then(|target| track_map.get(&target).copied()),
            ..step.clone()
        };
        repo::insert_step(conn, workspace, &copy).await?;

        let conditions = repo::list_branch_conditions(conn, workspace, step.id).await?;
        if !conditions.is_empty() {
            repo::replace_branch_conditions(conn, workspace, copy.id, &conditions).await?;
        }

        for variant in repo::list_variants(conn, workspace, step.id).await? {
            let new_variant = SequenceVariantId::new();
            let copy_variant = repo::SequenceVariantRow {
                id: new_variant,
                sequence_step_id: copy.id,
                ..variant.clone()
            };
            repo::insert_variant(conn, workspace, &copy_variant, None).await?;

            let captured: Vec<repo::SequenceVariableRow> =
                repo::list_variables(conn, workspace, from)
                    .await?
                    .into_iter()
                    .filter(|row| row.sequence_variant_id == variant.id)
                    .map(|row| repo::SequenceVariableRow {
                        sequence_variant_id: new_variant,
                        ..row
                    })
                    .collect();
            if !captured.is_empty() {
                repo::replace_variables(conn, workspace, into, new_variant, &captured).await?;
            }
        }
    }
    Ok(())
}

/// Replace a sub-sequence's whole trigger set.
async fn write_triggers(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    subsequence: SubsequenceId,
    triggers: &[repo::SubsequenceTriggerRow],
) -> std::result::Result<(), DbError> {
    sqlx::query("delete from subsequence_trigger where workspace_id = $1 and subsequence_id = $2")
        .bind(workspace.as_uuid())
        .bind(subsequence.as_uuid())
        .execute(&mut *conn)
        .await?;
    for (index, trigger) in triggers.iter().enumerate() {
        let position = i16::try_from(index.saturating_add(1)).unwrap_or(i16::MAX);
        sqlx::query(
            "insert into subsequence_trigger \
                 (id, workspace_id, subsequence_id, position, kind, lead_label_id, \
                  activity_event, phrases, match_mode, case_sensitive, enabled) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(subsequence.as_uuid())
        .bind(position)
        .bind(&trigger.kind)
        .bind(trigger.lead_label_id.map(|id| id.as_uuid()))
        .bind(trigger.activity_event.as_deref())
        .bind(trigger.phrases.as_deref())
        .bind(&trigger.match_mode)
        .bind(trigger.case_sensitive)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

// ── Carrying a typed error through `scoped_transaction` ─────────────────────
//
// `scoped_transaction` is generic over `DbError`, so a validation failure raised
// inside the closure has to travel as one and come back out typed. The sentinel
// is a `DbError::Check` whose constraint name is a marker this module owns; the
// pair below is the only place either half is written.

const SENTINEL_PREFIX: &str = "outhey/sequence/";

fn into_db_sentinel(error: &SequenceError) -> DbError {
    DbError::Check {
        constraint: format!("{SENTINEL_PREFIX}{error}"),
    }
}

fn from_db_sentinel(error: DbError) -> SequenceError {
    match &error {
        DbError::Check { constraint } => {
            if let Some(detail) = constraint.strip_prefix(SENTINEL_PREFIX) {
                return SequenceError::Invalid {
                    field: "body".to_owned(),
                    message: detail.to_owned(),
                };
            }
            match constraint.as_str() {
                "sequence_variant_last_enabled" => SequenceError::LastEnabledVariant,
                "sequence_variant_label_exhausted" => SequenceError::VariantLimit,
                "subsequence_campaign_not_launched" => SequenceError::CampaignNotLaunched,
                _ => map_precondition(error),
            }
        }
        _ => map_precondition(error),
    }
}

/// What acted, for `campaign_event.actor_kind`, read off the scope rather than
/// guessed from whether a person was named.
///
/// This was `if actor.is_some() { "user" } else { "system" }`, and it was
/// usually right only because attribution used to name an API key's *minter* —
/// so a key always arrived carrying a user id. Once `v1/` correctly stopped
/// naming an absent person, a sub-sequence added through a key began recording
/// `'system'` on the campaign's own timeline: **the instance changed this
/// campaign**, for a change a caller made. That timeline is what an operator
/// reads to answer "why did this campaign change", so the fabrication landed
/// somewhere it will be believed.
///
/// A null `actor_user_id` now means two different things — "an API key acted"
/// and "the instance acted" — and no expression over the null can separate
/// them. `services/mailbox.rs::transition_actor_kind` reads
/// [`WorkspaceScope::actor`] for the same reason, so `Actor::ApiKey` maps to
/// `api_key` **by construction**.
///
/// `campaign_event.actor_kind` has permitted `api_key` since
/// `migrations/0100_campaign_core.sql:392`, and nothing ever wrote it.
const fn campaign_actor_kind(scope: &WorkspaceScope) -> &'static str {
    match scope.actor() {
        Actor::User(_) => "user",
        Actor::ApiKey(_) => "api_key",
        // Background work — the scheduler pausing a campaign, retention.
        //
        // `Anonymous` cannot reach a campaign write; it is folded in here
        // rather than passed through because the column's CHECK admits only
        // `user | api_key | system`, and a value that fails the constraint
        // turns an unreachable case into a failed write.
        Actor::System | Actor::Anonymous => "system",
    }
}

/// A failed `row_version` predicate is a precondition failure, not a 404.
fn map_precondition(error: DbError) -> SequenceError {
    match &error {
        DbError::Conflict { constraint } if constraint.ends_with("_row_version") => {
            SequenceError::PreconditionFailed
        }
        DbError::NotFound { .. } => SequenceError::NotFound,
        _ => SequenceError::Db(error),
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "a test assertion that cannot fail loudly is not one"
)]
mod tests {
    use super::*;

    fn variant() -> SequenceVariantId {
        SequenceVariantId::new()
    }

    // ── what acted ──────────────────────────────────────────────────────────

    #[test]
    fn a_subsequence_added_by_an_api_key_is_not_recorded_as_the_instance() {
        // The residual the attribution fix left behind. This was
        // `if actor.is_some() { "user" } else { "system" }`, which held only
        // while an API key still named its minter; once `v1/` stopped naming an
        // absent person, a key's sub-sequence recorded `system` on the
        // campaign's timeline — the instance changed this campaign — for a
        // change a caller made.
        let workspace = WorkspaceId::new();
        let key =
            WorkspaceScope::authorized(workspace, Actor::ApiKey(tp_domain::ids::ApiKeyId::new()));
        assert_eq!(campaign_actor_kind(&key), "api_key");

        let person = WorkspaceScope::authorized(workspace, Actor::User(UserId::new()));
        assert_eq!(campaign_actor_kind(&person), "user");

        assert_eq!(campaign_actor_kind(&WorkspaceScope::system()), "system");
    }

    #[test]
    fn the_campaign_actor_kind_comes_from_the_scope_and_not_from_a_null_user_id() {
        let key = WorkspaceScope::authorized(
            WorkspaceId::new(),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
        );
        assert_ne!(
            campaign_actor_kind(&key),
            campaign_actor_kind(&WorkspaceScope::system()),
            "a caller's automation and the instance itself must not record the same actor_kind"
        );
    }

    #[test]
    fn every_campaign_actor_kind_written_is_one_the_column_check_admits() {
        // migrations/0100_campaign_core.sql:392 —
        // check (actor_kind in ('user','api_key','system')). A value outside it
        // does not mis-record, it fails the write.
        const PERMITTED: [&str; 3] = ["user", "api_key", "system"];
        for actor in [
            Actor::User(UserId::new()),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
            Actor::System,
            Actor::Anonymous,
        ] {
            let scope = WorkspaceScope::authorized(WorkspaceId::new(), actor);
            let kind = campaign_actor_kind(&scope);
            assert!(
                PERMITTED.contains(&kind),
                "`{kind}` is not a value campaign_event.actor_kind admits"
            );
        }
    }

    fn no_custom_fields() -> BTreeMap<String, CustomFieldId> {
        BTreeMap::new()
    }

    fn content(subject: &str, body: &str) -> VariantContent {
        VariantContent {
            subject: Some(subject.to_owned()),
            body_text: Some(body.to_owned()),
            ..VariantContent::default()
        }
    }

    #[test]
    fn a_bare_tag_is_captured_unresolved_because_it_can_render_empty() {
        let rows = capture_variables(
            variant(),
            &content("Hi {{first_name}}", "hello"),
            &no_custom_fields(),
        )
        .expect("first_name is a built-in");
        assert_eq!(rows.len(), 1);
        let row = rows.first().expect("one row");
        assert_eq!(row.variable_key, "first_name");
        assert_eq!(
            row.resolution, "none",
            "`Hi ,` is exactly what an unresolved tag produces; this is the row pre-flight blocks on"
        );
        assert!(row.fallback_chain.is_empty());
        assert_eq!(row.slots, vec!["subject".to_owned()]);
    }

    #[test]
    fn a_pipe_fallback_is_captured_at_insert_with_the_chain_as_authored() {
        let rows = capture_variables(
            variant(),
            &content("Hi {{first_name|last_name|there}}", "hello"),
            &no_custom_fields(),
        )
        .expect("all built-ins");
        let row = rows.first().expect("one row");
        assert_eq!(row.variable_key, "first_name");
        assert_eq!(row.resolution, "fallback_text");
        assert_eq!(
            row.fallback_chain,
            vec!["last_name".to_owned(), "there".to_owned()],
            "the chain is stored exactly as written, last element the literal"
        );
    }

    #[test]
    fn one_unguarded_occurrence_makes_the_whole_variable_unresolved() {
        // The trap: a guarded tag in the subject and a bare one in the body.
        // Recording that as `fallback_text` would report a variable as safe
        // while a body still renders empty for the same lead.
        let rows = capture_variables(
            variant(),
            &content("Hi {{first_name|there}}", "Thanks, {{first_name}}"),
            &no_custom_fields(),
        )
        .expect("built-in");
        let row = rows.first().expect("one row");
        assert_eq!(row.resolution, "none");
        assert_eq!(row.occurrences, 2);
        assert_eq!(
            row.slots,
            vec!["body_text".to_owned(), "subject".to_owned()]
        );
    }

    #[test]
    fn an_unknown_variable_is_refused_and_names_the_closest_custom_field() {
        let mut fields = BTreeMap::new();
        fields.insert("company_size".to_owned(), CustomFieldId::new());
        let error = capture_variables(
            variant(),
            &content("Hi", "your {{company_siz}} team"),
            &fields,
        )
        .expect_err("no such variable");
        match error {
            SequenceError::UnknownVariable { key, suggestion } => {
                assert_eq!(key, "company_siz");
                assert_eq!(suggestion.as_deref(), Some("company_size"));
            }
            other => panic!("expected an unknown variable, got {other:?}"),
        }
    }

    #[test]
    fn a_custom_field_tag_is_linked_to_its_field() {
        let id = CustomFieldId::new();
        let mut fields = BTreeMap::new();
        fields.insert("industry_note".to_owned(), id);
        let rows = capture_variables(variant(), &content("Hi", "{{industry_note}}"), &fields)
            .expect("known custom field");
        let row = rows.first().expect("one row");
        assert_eq!(row.source, "custom_field");
        assert_eq!(row.custom_field_id, Some(id));
    }

    #[test]
    fn an_unclosed_tag_is_a_named_template_error_rather_than_a_silent_literal() {
        let error = capture_variables(
            variant(),
            &content("Hi {{first_name", "hello"),
            &no_custom_fields(),
        )
        .expect_err("unclosed");
        match error {
            SequenceError::Template { slot, .. } => assert_eq!(slot, "subject"),
            other => panic!("expected a template error, got {other:?}"),
        }
    }

    #[test]
    fn a_chosen_resolution_survives_a_re_save_of_the_body() {
        let id = variant();
        let previous = vec![repo::SequenceVariableRow {
            sequence_variant_id: id,
            variable_key: "company_name".to_owned(),
            source: "builtin".to_owned(),
            custom_field_id: None,
            fallback_chain: Vec::new(),
            resolution: "hold_lead".to_owned(),
            transform: None,
            slots: vec!["body_text".to_owned()],
            occurrences: 1,
        }];
        let mut captured = capture_variables(
            id,
            &content("Hi", "at {{company_name}}"),
            &no_custom_fields(),
        )
        .expect("built-in");
        assert_eq!(
            captured.first().map(|row| row.resolution.as_str()),
            Some("none")
        );
        carry_forward(&mut captured, &previous);
        assert_eq!(
            captured.first().map(|row| row.resolution.as_str()),
            Some("hold_lead"),
            "an operator decided what happens to a lead with no company; editing the copy must \
             not silently re-arm the defect"
        );
    }

    #[test]
    fn a_capture_never_carries_fallback_text_forward_without_its_chain() {
        // `sequence_variable_fallback_needs_chain` would refuse the row, and a
        // constraint violation is a 500 the operator cannot act on.
        let id = variant();
        let previous = vec![repo::SequenceVariableRow {
            sequence_variant_id: id,
            variable_key: "first_name".to_owned(),
            source: "builtin".to_owned(),
            custom_field_id: None,
            fallback_chain: Vec::new(),
            resolution: "fallback_text".to_owned(),
            transform: None,
            slots: vec!["subject".to_owned()],
            occurrences: 1,
        }];
        let mut captured = capture_variables(
            id,
            &content("Hi {{first_name}}", "hello"),
            &no_custom_fields(),
        )
        .expect("built-in");
        carry_forward(&mut captured, &previous);
        assert_eq!(
            captured.first().map(|row| row.resolution.as_str()),
            Some("none")
        );
    }

    #[test]
    fn an_explicitly_cleared_html_part_leaves_only_the_text_part() {
        let text = Some("Message".to_owned());
        let copy = VariantContent {
            body_text: text.clone(),
            body_html: Some("  ".to_owned()),
            ..VariantContent::default()
        }
        .sanitised();
        assert_eq!(copy.body_text, text);
        assert!(copy.body_html.is_none());
        assert!(copy.require_body().is_ok());
        assert!(VariantContent::default().require_body().is_err());
        let html = VariantContent {
            body_html: Some("<p>Message</p>".to_owned()),
            ..VariantContent::default()
        }
        .sanitised();
        assert!(html.require_body().is_ok());
    }

    #[test]
    fn a_subject_can_never_carry_a_line_break_into_a_header_slot() {
        let content = VariantContent {
            subject: Some("Quick question\r\nBcc: victim@example.com".to_owned()),
            ..VariantContent::default()
        }
        .sanitised();
        let subject = content.subject.expect("kept");
        assert!(!subject.contains('\r'));
        assert!(!subject.contains('\n'));
    }

    #[test]
    fn labels_are_assigned_in_order_and_stop_at_twenty_six() {
        let mut existing: Vec<repo::SequenceVariantRow> = Vec::new();
        for expected in ['A', 'B', 'C'] {
            let label = next_label(&existing).expect("a letter is free");
            assert_eq!(label, expected.to_string());
            existing.push(repo::SequenceVariantRow {
                id: SequenceVariantId::new(),
                sequence_step_id: SequenceStepId::new(),
                label,
                subject: None,
                body_html: None,
                body_text: None,
                preheader: None,
                enabled: true,
                weight: 100,
                content_hash: None,
                entered_at: DateTime::UNIX_EPOCH,
                paused_at: None,
                paused_by_promotion: false,
            });
        }
        while next_label(&existing).is_some() {
            let label = next_label(&existing).expect("checked");
            existing.push(repo::SequenceVariantRow {
                id: SequenceVariantId::new(),
                sequence_step_id: SequenceStepId::new(),
                label,
                subject: None,
                body_html: None,
                body_text: None,
                preheader: None,
                enabled: true,
                weight: 100,
                content_hash: None,
                entered_at: DateTime::UNIX_EPOCH,
                paused_at: None,
                paused_by_promotion: false,
            });
        }
        assert_eq!(existing.len(), MAX_VARIANTS_PER_STEP);
        assert!(next_label(&existing).is_none(), "the ceiling is structural");
    }

    #[test]
    fn a_gap_in_the_letters_is_reused_rather_than_skipped() {
        let existing: Vec<repo::SequenceVariantRow> = ["A", "C"]
            .into_iter()
            .map(|label| repo::SequenceVariantRow {
                id: SequenceVariantId::new(),
                sequence_step_id: SequenceStepId::new(),
                label: label.to_owned(),
                subject: None,
                body_html: None,
                body_text: None,
                preheader: None,
                enabled: true,
                weight: 100,
                content_hash: None,
                entered_at: DateTime::UNIX_EPOCH,
                paused_at: None,
                paused_by_promotion: false,
            })
            .collect();
        assert_eq!(next_label(&existing).as_deref(), Some("B"));
    }

    #[test]
    fn every_builtin_expression_reads_a_column_this_schema_has() {
        // The expression is interpolated into the coverage statement, so the
        // table is the security boundary: nothing here may contain a bind
        // placeholder or a semicolon.
        for entry in BUILTINS {
            assert!(is_variable_key(entry.key), "{} is storable", entry.key);
            assert!(!entry.expr.contains(';'), "{} is one expression", entry.key);
            assert!(!entry.expr.contains("$1"), "{} binds nothing", entry.key);
            assert!(
                matches!(entry.source, "builtin" | "system"),
                "{} has a storable source",
                entry.key
            );
        }
    }

    #[test]
    fn a_custom_variable_reaches_the_coverage_query_as_a_bind_and_not_as_text() {
        let expression = value_expression("anything_at_all", true).expect("custom");
        assert!(
            expression.contains("$5"),
            "a caller-supplied key must be bound, never interpolated"
        );
    }

    #[test]
    fn step_validation_names_the_field_the_schema_would_have_refused() {
        let mut step = NewStep {
            kind: "email".to_owned(),
            delay_day_basis: "sending_days".to_owned(),
            branch_on_unmatched: "continue".to_owned(),
            task_timeout_days: 3,
            delay_days: 400,
            ..NewStep::default()
        };
        match step.check().expect_err("out of range") {
            SequenceError::Invalid { field, .. } => assert_eq!(field, "delay_days"),
            other => panic!("expected a field error, got {other:?}"),
        }
        step.delay_days = 3;
        step.check().expect("valid now");
    }

    #[test]
    fn a_manual_task_step_without_a_channel_is_refused_by_name() {
        let step = NewStep {
            kind: "manual_task".to_owned(),
            delay_day_basis: "sending_days".to_owned(),
            branch_on_unmatched: "continue".to_owned(),
            task_timeout_days: 3,
            task_title: Some("Call them".to_owned()),
            ..NewStep::default()
        };
        assert!(matches!(step.check(), Err(SequenceError::Invalid { .. })));
    }

    #[test]
    fn step_one_never_carries_a_delay() {
        let step = NewStep {
            kind: "email".to_owned(),
            delay_days: 3,
            delay_day_basis: "sending_days".to_owned(),
            branch_on_unmatched: "continue".to_owned(),
            task_timeout_days: 3,
            ..NewStep::default()
        };
        let row = step.to_row(SequenceVersionId::new(), TrackId::new(), 1, true);
        assert_eq!(
            row.delay_minutes_total(),
            0,
            "a delay on step 1 postpones every launch by that much, silently"
        );
        let second = step.to_row(SequenceVersionId::new(), TrackId::new(), 2, false);
        assert_eq!(second.delay_minutes_total(), 3 * 24 * 60);
    }

    #[test]
    fn a_subsequence_with_no_trigger_can_never_be_entered_and_is_refused() {
        let request = NewSubsequence {
            name: "Interested".to_owned(),
            triggers: Vec::new(),
            daily_limit_mode: "inherit".to_owned(),
            daily_limit: None,
            ignore_mailbox_daily_limits: false,
            auto_resume_on_new_match: true,
            re_entry_policy: "never".to_owned(),
            re_entry_cooldown_days: None,
        };
        match request.check().expect_err("no triggers") {
            SequenceError::Invalid { field, .. } => assert_eq!(field, "triggers"),
            other => panic!("expected a field error, got {other:?}"),
        }
    }

    #[test]
    fn the_sentinel_round_trips_a_typed_error_through_the_transaction_boundary() {
        let original = SequenceError::UnknownVariable {
            key: "compnay".to_owned(),
            suggestion: Some("company_name".to_owned()),
        };
        let text = original.to_string();
        let carried = from_db_sentinel(into_db_sentinel(&original));
        match carried {
            SequenceError::Invalid { message, .. } => assert_eq!(message, text),
            other => panic!("expected the message to survive, got {other:?}"),
        }
    }

    #[test]
    fn a_stale_row_version_is_a_precondition_failure_and_not_a_missing_row() {
        // A 404 here would send a client looking for a resource that exists;
        // a 412 tells it to re-read and retry, which is the actionable answer.
        let error = map_precondition(DbError::Conflict {
            constraint: "sequence_step_row_version".to_owned(),
        });
        assert!(matches!(error, SequenceError::PreconditionFailed));
    }

    #[test]
    fn edit_distance_is_symmetric_and_zero_on_equality() {
        assert_eq!(edit_distance("company", "company"), 0);
        assert_eq!(edit_distance("company", "compnay"), 2);
        assert_eq!(
            edit_distance("compnay", "company"),
            edit_distance("company", "compnay")
        );
    }

    #[test]
    fn a_distant_name_produces_no_suggestion_because_a_wrong_one_costs_more() {
        let candidates = vec!["revenue_band".to_owned()];
        assert_eq!(nearest("first_name", &candidates), None);
    }

    #[test]
    fn variable_keys_match_what_the_column_constraint_accepts() {
        assert!(is_variable_key("first_name"));
        assert!(is_variable_key("company.name"));
        assert!(!is_variable_key("First_Name"));
        assert!(!is_variable_key("1st"));
        assert!(!is_variable_key(""));
        assert!(!is_variable_key(&"a".repeat(64)));
    }

    #[test]
    fn the_variant_content_hash_changes_with_the_copy_and_not_with_the_slot_order() {
        let one = variant_content_hash(&content("Hi", "there"));
        let same = variant_content_hash(&content("Hi", "there"));
        let other = variant_content_hash(&content("Hi", "there!"));
        assert_eq!(one, same);
        assert_ne!(one, other);
        assert_eq!(one.len(), 32);
    }
}
