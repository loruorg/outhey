//! Merge tags, chained fallbacks, and the rule that an empty variable can
//! never be sent.
//!
//! `{{first_name|there}}` is a merge tag with a fallback; `{{first_name|
//! company_name|for you}}` is a chained fallback (F-143, F-144). The resolution
//! rule is deliberately boring:
//!
//! 1. Try each segment left to right as a **variable**.
//! 2. The first one with a non-empty value wins.
//! 3. If nothing resolved, the **last** segment is used as a literal — that is
//!    what makes `there` and `for you` work.
//! 4. If there was only one segment and it did not resolve,
//!    [`render`] returns [`RenderError::MissingVariable`], **naming the lead and
//!    the variable**.
//!
//! # Rule 4 is the whole point
//!
//! SPEC.md §17: "there is no path to sending an empty merge". A tool that
//! renders `Hi ,` is not saving the operator a keystroke, it is spending their
//! domain reputation. So a tag with no fallback and no value is an error at
//! render time and at admission time, not a warning in a log.
//! [`audience_report`] is the same check over a whole audience, run *before*
//! launch so the failure arrives while the campaign is still editable.
//!
//! Its caller is `tp_app::services::campaign::render_checks`, which
//! `evaluate_clearance` runs to produce the `render_check` clearance finding;
//! the audience it renders is read by the pre-flight job. A campaign whose copy
//! cannot render for some lead is *blocked*, with the count and three named
//! leads, rather than discovered one failed row at a time by
//! `SendExecutor::assemble`. That send-time refusal is still there and is still
//! the last word — this is the earlier, louder one.
//!
//! It is not a duplicate of `SequenceService::coverage`. That counts one
//! variable at a time in SQL, over the whole audience, and cannot see a chained
//! fallback resolve: `{{first_name|company_name}}` renders for a lead with
//! either name, and coverage reports a deficit on both. This renders the actual
//! template against the actual lead and answers "how many messages come out with
//! a hole in them", once per lead rather than once per tag.
//!
//! This module decides what happens to an unresolved tag. It does **not** decide
//! which variables a lead has — that is the send path's job, and the argument
//! for blocking rather than blanking, the built-in-versus-custom-field
//! precedence rule, and what an operator sees when a send is held are all
//! written out on `render_context` in `tp_app`'s `services/send.rs`. Start there
//! when the question is "why did this lead not get a value"; start here when it
//! is "what does the renderer do when it has none".
//!
//! # Header injection
//!
//! A variable value containing CR or LF, substituted into a `Subject:`, is
//! header injection — an attacker-controlled lead row adding a `Bcc:`. Values
//! that reach a header slot go through [`render_header`], which strips CR, LF
//! and NUL unconditionally. The property test at the bottom asserts it for
//! arbitrary input; `crate::validate::header_injection` owns the same rule at
//! the MIME boundary, and both holding is the point.

use std::collections::BTreeMap;

use crate::sequence::spintax::{SeedRng, Spintax, SpintaxError};
use crate::validate::header_injection::sanitize_header_value;

/// Characters a rendered value may never carry into a header. RFC 5322 §2.2.
pub const FORBIDDEN_IN_HEADER: [char; 3] = ['\r', '\n', '\0'];

/// Why a template did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// A `{{` with no closing `}}`.
    #[error("unclosed merge tag starting at character {position}")]
    Unclosed {
        /// Character offset of the `{{`.
        position: usize,
    },
    /// `{{}}` — nothing between the braces.
    #[error("empty merge tag at character {position}")]
    EmptyTag {
        /// Character offset of the `{{`.
        position: usize,
    },
    /// `{{first_name|}}` — a fallback the author did not write.
    ///
    /// Refused on purpose. An empty trailing fallback is how "Hi ," ships, and
    /// an author who genuinely wants nothing there can delete the tag.
    #[error("`{tag}` ends with an empty fallback; write the fallback text you mean")]
    EmptyFallback {
        /// The tag as written.
        tag: String,
    },
    /// A segment that is neither a valid variable name nor a plausible literal.
    #[error("`{segment}` in `{tag}` is not a valid variable name")]
    InvalidVariableName {
        /// The tag as written.
        tag: String,
        /// The offending segment.
        segment: String,
    },
    /// The spintax layer rejected the template.
    #[error("spintax: {0}")]
    Spintax(#[from] SpintaxError),
    /// The template parsed, and then a tag had no value and no fallback.
    ///
    /// Its own variant because the two failures need different answers from the
    /// operator and used to arrive wearing the same words. A render failure was
    /// reported as [`TemplateError::InvalidVariableName`] — "`company_size` is
    /// not a valid variable name" — for a name that is perfectly valid and
    /// simply has no value on *this* lead. That sends the author hunting for a
    /// typo instead of at the row with the empty column, and it makes the two
    /// indistinguishable to a caller that wants to code them apart.
    #[error(transparent)]
    Render(#[from] RenderError),
}

/// Why a render failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    /// A tag had no value and no fallback.
    ///
    /// Carries the lead so the operator can go and fix that row, which is the
    /// only actionable form of this message.
    #[error("{lead}: `{tag}` has no value for `{variable}` and no fallback")]
    MissingVariable {
        /// How the lead is identified in the UI — its email, normally.
        lead: String,
        /// The tag as written.
        tag: String,
        /// The variable that resolved to nothing.
        variable: String,
    },
}

/// One piece of a parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Literal text.
    Literal(String),
    /// A merge tag with its fallback chain.
    Tag(MergeTag),
}

/// A merge tag: a chain of variable names ending in an optional literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeTag {
    /// The tag exactly as written, braces included.
    pub raw: String,
    /// The variable names to try, in order.
    pub variables: Vec<String>,
    /// The literal to use when none resolved, if the author supplied one.
    pub literal_fallback: Option<String>,
}

impl MergeTag {
    /// Does this tag guarantee a non-empty rendering for every lead?
    #[must_use]
    pub fn is_safe(&self) -> bool {
        self.literal_fallback
            .as_ref()
            .is_some_and(|fallback| !fallback.trim().is_empty())
    }
}

/// A parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// The template as given.
    pub raw: String,
    segments: Vec<Segment>,
}

/// Is this a plausible variable name rather than fallback prose?
///
/// Identifier-ish: letters, digits, `_`, `.` for namespaced variables like
/// `company.name`. `there` is a valid name and is *tried* as a variable, which
/// is correct — a workspace that really has a `there` custom field gets its
/// value, and everybody else gets the literal.
fn is_variable_name(segment: &str) -> bool {
    !segment.is_empty()
        && segment.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// Every segment except the last.
fn head_names<'a>(parts: &'a [&'a str]) -> &'a [&'a str] {
    parts.split_last().map_or(&[][..], |(_, head)| head)
}

impl Template {
    /// Parse a template.
    pub fn parse(template: &str) -> Result<Self, TemplateError> {
        let chars: Vec<char> = template.chars().collect();
        let mut segments = Vec::new();
        let mut literal = String::new();
        let mut index = 0_usize;

        while index < chars.len() {
            let open = chars.get(index).copied() == Some('{')
                && chars.get(index.saturating_add(1)).copied() == Some('{');
            if !open {
                if let Some(c) = chars.get(index) {
                    literal.push(*c);
                }
                index = index.saturating_add(1);
                continue;
            }

            let start = index;
            let mut end = None;
            let mut scan = index.saturating_add(2);
            while scan < chars.len() {
                if chars.get(scan).copied() == Some('}')
                    && chars.get(scan.saturating_add(1)).copied() == Some('}')
                {
                    end = Some(scan);
                    break;
                }
                scan = scan.saturating_add(1);
            }
            let Some(end) = end else {
                return Err(TemplateError::Unclosed { position: start });
            };

            let inner: String = chars
                .get(start.saturating_add(2)..end)
                .unwrap_or_default()
                .iter()
                .collect();
            let raw: String = chars
                .get(start..end.saturating_add(2))
                .unwrap_or_default()
                .iter()
                .collect();

            if inner.trim().is_empty() {
                return Err(TemplateError::EmptyTag { position: start });
            }

            let parts: Vec<&str> = inner.split('|').map(str::trim).collect();
            if parts.iter().rev().take(1).any(|part| part.is_empty()) {
                return Err(TemplateError::EmptyFallback { tag: raw });
            }
            if parts.iter().any(|part| part.is_empty()) {
                return Err(TemplateError::EmptyFallback { tag: raw });
            }

            // Resolution order, documented at the top of this module: every
            // segment is tried as a variable, and the last segment doubles as
            // the literal fallback when nothing resolved. That is what makes
            // `{{first_name|there}}` and `{{first_name|last_name|for you}}` both
            // behave the way an author expects without a second syntax.
            let (variables, literal_fallback) = match parts.split_last() {
                None => return Err(TemplateError::EmptyTag { position: start }),
                Some((last, head)) => {
                    let mut names: Vec<String> =
                        head.iter().map(|part| (*part).to_owned()).collect();
                    if is_variable_name(last) {
                        names.push((*last).to_owned());
                    }
                    let literal = if head.is_empty() {
                        // A single segment: a bare variable, no fallback. This
                        // is the tag that can fail to render, on purpose.
                        None
                    } else {
                        Some((*last).to_owned())
                    };
                    (names, literal)
                }
            };

            // Every segment before the last must be a variable name; prose
            // there is a typo, not a fallback.
            for name in head_names(&parts) {
                if !is_variable_name(name) {
                    return Err(TemplateError::InvalidVariableName {
                        tag: raw.clone(),
                        segment: (*name).to_owned(),
                    });
                }
            }
            if variables.is_empty() && literal_fallback.is_none() {
                return Err(TemplateError::InvalidVariableName {
                    tag: raw.clone(),
                    segment: parts
                        .first()
                        .map(|part| (*part).to_owned())
                        .unwrap_or_default(),
                });
            }

            if !literal.is_empty() {
                segments.push(Segment::Literal(core::mem::take(&mut literal)));
            }
            segments.push(Segment::Tag(MergeTag {
                raw,
                variables,
                literal_fallback,
            }));
            index = end.saturating_add(2);
        }

        if !literal.is_empty() {
            segments.push(Segment::Literal(literal));
        }

        Ok(Self {
            raw: template.to_owned(),
            segments,
        })
    }

    /// The parsed segments.
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Every merge tag in the template.
    #[must_use]
    pub fn tags(&self) -> Vec<&MergeTag> {
        self.segments
            .iter()
            .filter_map(|segment| match segment {
                Segment::Tag(tag) => Some(tag),
                Segment::Literal(_) => None,
            })
            .collect()
    }

    /// Every distinct variable name referenced, in first-appearance order.
    #[must_use]
    pub fn variables(&self) -> Vec<&str> {
        let mut names: Vec<&str> = Vec::new();
        for tag in self.tags() {
            for variable in &tag.variables {
                if !names.contains(&variable.as_str()) {
                    names.push(variable.as_str());
                }
            }
        }
        names
    }

    /// The tags that could render empty for some lead: a chain with no literal
    /// fallback. These are what the editor highlights while the author types.
    #[must_use]
    pub fn unsafe_tags(&self) -> Vec<&MergeTag> {
        self.tags()
            .into_iter()
            .filter(|tag| !tag.is_safe())
            .collect()
    }

    /// Render for one lead.
    pub fn render(&self, context: &RenderContext<'_>) -> Result<String, RenderError> {
        let mut out = String::with_capacity(self.raw.len());
        for segment in &self.segments {
            match segment {
                Segment::Literal(text) => out.push_str(text),
                Segment::Tag(tag) => out.push_str(&resolve(tag, context)?),
            }
        }
        Ok(out)
    }

    /// Render into a header slot, with CR/LF/NUL removed.
    ///
    /// Every rendered value passes through this on the `Subject:` path,
    /// unconditionally and without a configuration switch: a lead row is
    /// untrusted input, and a `\r\nBcc:` in a company name is a real attack,
    /// not a hypothetical one.
    pub fn render_header(&self, context: &RenderContext<'_>) -> Result<String, RenderError> {
        Ok(sanitize_header_value(&self.render(context)?))
    }
}

fn resolve(tag: &MergeTag, context: &RenderContext<'_>) -> Result<String, RenderError> {
    for variable in &tag.variables {
        if let Some(value) = context.lookup(variable)
            && !value.trim().is_empty()
        {
            return Ok(value.to_owned());
        }
    }
    if let Some(fallback) = &tag.literal_fallback {
        return Ok(fallback.clone());
    }
    Err(RenderError::MissingVariable {
        lead: context.lead.to_owned(),
        tag: tag.raw.clone(),
        variable: tag
            .variables
            .last()
            .cloned()
            .unwrap_or_else(|| "?".to_owned()),
    })
}

/// One lead's variables, plus how to name it in an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderContext<'a> {
    /// How the lead is identified to the operator. Its email address, normally
    /// — an id would make the error unactionable.
    pub lead: &'a str,
    /// The variables available, by name.
    pub variables: BTreeMap<String, String>,
}

impl<'a> RenderContext<'a> {
    /// Build a context.
    #[must_use]
    pub fn new(lead: &'a str) -> Self {
        Self {
            lead,
            variables: BTreeMap::new(),
        }
    }

    /// Add a variable.
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.variables.insert(name.into(), value.into());
        self
    }

    /// Look a variable up. Names are matched case-insensitively, because
    /// `{{First_Name}}` from a pasted template must find `first_name` from a
    /// CSV header.
    #[must_use]
    pub fn lookup(&self, name: &str) -> Option<&str> {
        if let Some(value) = self.variables.get(name) {
            return Some(value.as_str());
        }
        let lowered = name.to_ascii_lowercase();
        self.variables
            .iter()
            .find(|(key, _)| key.to_ascii_lowercase() == lowered)
            .map(|(_, value)| value.as_str())
    }
}

/// One audience row that would fail to render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderFailure {
    /// The lead, as the operator knows it.
    pub lead: String,
    /// The error.
    pub error: RenderError,
}

/// The pre-launch render check over a whole audience.
///
/// Returns one failure per lead that cannot render, capped at `limit` so a
/// 50,000-row audience with a missing column produces a usable report rather
/// than 50,000 identical lines. The count is exact even when the list is
/// truncated — "48,231 leads would produce an empty variable" is the number
/// that stops a launch.
#[must_use]
pub fn audience_report<'a>(
    template: &Template,
    audience: impl IntoIterator<Item = &'a RenderContext<'a>>,
    limit: usize,
) -> AudienceReport {
    let mut failures = Vec::new();
    let mut failed = 0_u64;
    let mut checked = 0_u64;

    for context in audience {
        checked = checked.saturating_add(1);
        if let Err(error) = template.render(context) {
            failed = failed.saturating_add(1);
            if failures.len() < limit {
                failures.push(RenderFailure {
                    lead: context.lead.to_owned(),
                    error,
                });
            }
        }
    }

    AudienceReport {
        checked,
        failed,
        failures,
    }
}

/// The outcome of an audience render check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudienceReport {
    /// How many leads were checked.
    pub checked: u64,
    /// How many would fail to render.
    pub failed: u64,
    /// The first `limit` failures, for display.
    pub failures: Vec<RenderFailure>,
}

impl AudienceReport {
    /// May this campaign launch?
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.failed == 0
    }
}

/// Expand spintax, then merge tags. The order matters and is fixed.
///
/// Spintax runs **first** so variables can live inside spin blocks (F-147).
/// Merge tags run **second**, and their values are never re-scanned for
/// spintax: a lead whose company name is `{a|b}` gets the literal text, not a
/// spin. Data must not be able to inject template syntax.
pub fn render_body(
    template: &str,
    context: &RenderContext<'_>,
    seed: u64,
) -> Result<String, TemplateError> {
    let spun = Spintax::parse(template)?.render(&mut SeedRng::new(seed));
    // `?` and not a flattening `map_err`: [`RenderError`] already names the
    // lead, the tag and the variable in one sentence, and re-dressing it as a
    // parse error threw that sentence away and replaced it with a wrong one.
    Ok(Template::parse(&spun)?.render(context)?)
}

/// Expand spintax, then merge tags, into a header slot.
pub fn render_subject(
    template: &str,
    context: &RenderContext<'_>,
    seed: u64,
) -> Result<String, TemplateError> {
    Ok(sanitize_header_value(&render_body(
        template, context, seed,
    )?))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn lead() -> RenderContext<'static> {
        RenderContext::new("dana@example.com")
            .with("first_name", "Dana")
            .with("company_name", "Northwind")
            .with("title", "")
    }

    #[test]
    fn a_plain_variable_renders() {
        let template = Template::parse("Hi {{first_name}}, quick question").unwrap();
        assert_eq!(template.render(&lead()).unwrap(), "Hi Dana, quick question");
        assert_eq!(template.variables(), vec!["first_name"]);
    }

    #[test]
    fn a_pipe_fallback_is_used_when_the_variable_is_missing() {
        let template = Template::parse("Hi {{first_name|there}}").unwrap();
        assert_eq!(template.render(&lead()).unwrap(), "Hi Dana");
        assert_eq!(
            template
                .render(&RenderContext::new("nobody@example.com"))
                .unwrap(),
            "Hi there"
        );
    }

    #[test]
    fn an_empty_string_counts_as_missing() {
        // `title` is present and empty. "Dear ," is exactly the failure this
        // whole module exists to prevent, so an empty value falls through.
        let template = Template::parse("Dear {{title|friend}}").unwrap();
        assert_eq!(template.render(&lead()).unwrap(), "Dear friend");
    }

    #[test]
    fn chained_fallbacks_try_each_variable_in_turn() {
        let template = Template::parse("{{nickname|first_name|company_name|there}}").unwrap();
        assert_eq!(template.render(&lead()).unwrap(), "Dana");

        let sparse = RenderContext::new("x@example.com").with("company_name", "Contoso");
        assert_eq!(template.render(&sparse).unwrap(), "Contoso");

        let empty = RenderContext::new("y@example.com");
        assert_eq!(template.render(&empty).unwrap(), "there");
    }

    #[test]
    fn a_multi_word_last_segment_is_a_literal() {
        let template = Template::parse("{{first_name|last_name|for you}}").unwrap();
        let tag = template.tags().first().copied().cloned().expect("one tag");
        assert_eq!(tag.variables, vec!["first_name", "last_name"]);
        assert_eq!(tag.literal_fallback.as_deref(), Some("for you"));
        assert_eq!(
            template
                .render(&RenderContext::new("z@example.com"))
                .unwrap(),
            "for you"
        );
    }

    /// The requirement in one test: a missing variable must be impossible to
    /// send, and the error must name the lead and the variable.
    #[test]
    fn a_missing_variable_with_no_fallback_is_an_error_naming_the_lead() {
        let template = Template::parse("Hi {{first_name}}, about {{project_name}}").unwrap();
        let error = template
            .render(&RenderContext::new("dana@example.com").with("first_name", "Dana"))
            .unwrap_err();
        match &error {
            RenderError::MissingVariable {
                lead,
                tag,
                variable,
            } => {
                assert_eq!(lead, "dana@example.com");
                assert_eq!(variable, "project_name");
                assert_eq!(tag, "{{project_name}}");
            }
        }
        let rendered = error.to_string();
        assert!(rendered.contains("dana@example.com"));
        assert!(rendered.contains("project_name"));
    }

    #[test]
    fn unsafe_tags_are_identified_before_launch() {
        let template =
            Template::parse("Hi {{first_name|there}}, about {{project_name}} at {{company_name}}")
                .unwrap();
        let unsafe_names: Vec<String> = template
            .unsafe_tags()
            .iter()
            .map(|tag| tag.raw.clone())
            .collect();
        assert_eq!(
            unsafe_names,
            vec!["{{project_name}}".to_owned(), "{{company_name}}".to_owned()]
        );
    }

    #[test]
    fn the_audience_report_counts_every_failure_and_lists_a_few() {
        let template = Template::parse("Hi {{first_name}}").unwrap();
        let audience: Vec<RenderContext<'_>> = (0..10)
            .map(|index| {
                let context = RenderContext::new("row@example.com");
                if index % 2 == 0 {
                    context.with("first_name", "Dana")
                } else {
                    context
                }
            })
            .collect();

        let report = audience_report(&template, audience.iter(), 3);
        assert_eq!(report.checked, 10);
        assert_eq!(report.failed, 5);
        assert_eq!(
            report.failures.len(),
            3,
            "the list is capped, the count is not"
        );
        assert!(!report.is_clean());

        let safe = Template::parse("Hi {{first_name|there}}").unwrap();
        assert!(audience_report(&safe, audience.iter(), 3).is_clean());
    }

    #[test]
    fn parse_error_table() {
        let cases: &[(&str, bool)] = &[
            ("no tags at all", true),
            ("{{first_name}}", true),
            ("{{ first_name | there }}", true),
            ("{{company.name|our team}}", true),
            ("{{first_name}", false),
            ("{{}}", false),
            ("{{first_name|}}", false),
            ("{{|there}}", false),
            ("{{9lives}}", false),
        ];
        for (template, ok) in cases {
            assert_eq!(
                Template::parse(template).is_ok(),
                *ok,
                "`{template}` -> {:?}",
                Template::parse(template)
            );
        }
    }

    #[test]
    fn lookups_are_case_insensitive() {
        let template = Template::parse("Hi {{First_Name}}").unwrap();
        assert_eq!(template.render(&lead()).unwrap(), "Hi Dana");
    }

    #[test]
    fn a_header_render_strips_crlf() {
        let template = Template::parse("About {{company_name}}").unwrap();
        let hostile = RenderContext::new("attacker@example.com")
            .with("company_name", "Acme\r\nBcc: victim@example.com");
        let rendered = template.render_header(&hostile).unwrap();
        assert!(!rendered.contains('\r'));
        assert!(!rendered.contains('\n'));
        assert!(rendered.contains("Bcc"), "the text stays, the newline goes");
    }

    #[test]
    fn spintax_runs_before_merge_tags() {
        let context = lead();
        for seed in 0..20_u64 {
            let rendered = render_body(
                "{Hi|Hello} {{first_name}}, {quick|short} one",
                &context,
                seed,
            )
            .unwrap();
            assert!(rendered.starts_with("Hi Dana") || rendered.starts_with("Hello Dana"));
            assert!(!rendered.contains('{'));
        }
    }

    #[test]
    fn a_variable_value_is_never_re_scanned_for_template_syntax() {
        let hostile = RenderContext::new("attacker@example.com")
            .with("company_name", "{evil|worse} {{secret}}");
        let rendered = render_body("About {{company_name}}", &hostile, 1).unwrap();
        assert_eq!(
            rendered, "About {evil|worse} {{secret}}",
            "data must not be able to inject template syntax"
        );
    }

    /// A render failure and a parse failure are different variants and say
    /// different things.
    ///
    /// The break it catches: folding the render failure back into
    /// `InvalidVariableName`, which is what it used to do. `company_size` *is* a
    /// valid variable name; telling the operator it is not sends them looking
    /// for a typo that is not there, and leaves a caller no way to code the two
    /// apart — the send path uses exactly this distinction to report a held send
    /// as `send_blocked_missing_variable` rather than as invalid content.
    #[test]
    fn a_render_failure_is_its_own_variant_and_keeps_its_sentence() {
        let error = render_body("Hi {{company_size}}", &lead(), 1).unwrap_err();
        assert!(
            matches!(error, TemplateError::Render(_)),
            "a lead with no value is a render failure, not a parse failure: {error:?}"
        );
        let text = error.to_string();
        assert!(text.contains("has no value"), "{text}");
        assert!(text.contains("company_size"), "{text}");
        assert!(text.contains("dana@example.com"), "{text}");
        assert!(
            !text.contains("not a valid variable name"),
            "the old, wrong sentence: {text}"
        );

        let parse = render_body("Hi {{9lives}}", &lead(), 1).unwrap_err();
        assert!(
            matches!(parse, TemplateError::InvalidVariableName { .. }),
            "an unusable name is still a parse failure: {parse:?}"
        );
    }

    #[test]
    fn render_body_is_deterministic_for_a_seed() {
        let context = lead();
        let first = render_body("{a|b|c|d} {{first_name}}", &context, 12_345).unwrap();
        for _ in 0..10 {
            assert_eq!(
                render_body("{a|b|c|d} {{first_name}}", &context, 12_345).unwrap(),
                first
            );
        }
    }

    proptest! {
        /// The header-injection invariant: no variable value, however hostile,
        /// puts CR or LF into a rendered header.
        #[test]
        fn no_variable_value_can_inject_a_header(value in "[A-Za-z0-9 :@\r\n\t]{0,80}") {
            // A defaulted tag, so the property under test is the sanitiser and
            // not the missing-variable rule.
            let template = Template::parse("Subject about {{company_name|us}}").unwrap();
            let context = RenderContext::new("x@example.com").with("company_name", value);
            let rendered = template.render_header(&context).unwrap();
            for forbidden in FORBIDDEN_IN_HEADER {
                prop_assert!(!rendered.contains(forbidden));
            }
        }

        /// Parsing arbitrary operator input never panics.
        #[test]
        fn parsing_arbitrary_input_never_panics(text in ".{0,200}") {
            let _ = Template::parse(&text);
        }

        /// A template whose every tag carries a literal fallback renders for
        /// *any* lead, including one with no variables at all. This is the
        /// property the editor's "safe template" badge asserts.
        #[test]
        fn a_fully_defaulted_template_always_renders(lead in "[a-z]{1,10}@example\\.com") {
            let template = Template::parse("Hi {{first_name|there}} at {{company_name|your team}}")
                .unwrap();
            prop_assert!(template.unsafe_tags().is_empty());
            let context = RenderContext::new(&lead);
            prop_assert!(template.render(&context).is_ok());
        }

        /// A rendered value never contains a merge tag: every tag resolves or
        /// the render fails. A half-rendered body is not an outcome.
        #[test]
        fn a_successful_render_leaves_no_tags(name in "[A-Za-z]{1,20}") {
            let template = Template::parse("Hi {{first_name}} from {{company_name|us}}").unwrap();
            let context = RenderContext::new("x@example.com").with("first_name", name);
            let rendered = template.render(&context).unwrap();
            prop_assert!(!rendered.contains("{{"));
            prop_assert!(!rendered.contains("}}"));
        }
    }
}
