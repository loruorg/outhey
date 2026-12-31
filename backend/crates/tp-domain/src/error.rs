//! `DomainError` — the pure error type.
//!
//! There is deliberately **no** `Io`, `Db`, `Http` or `Smtp` variant here. This
//! crate has no I/O, so an error that could only come from I/O has nowhere to
//! come from, and a variant for one would invite somebody to add the I/O.
//!
//! The one non-obvious member is [`FieldError`], which carries an RFC 6901 JSON
//! Pointer. It lives here rather than in `tp-api` because the code that knows
//! *which field* is wrong is the pure validation code — a rule like "a schedule
//! window may not cross midnight" belongs in the domain, and the pointer
//! `/schedule/days` it produces should travel to the HTTP edge intact rather
//! than being reconstructed from a prose message (design-api.md §1.11).

use core::fmt;

/// Everything that can go wrong in a pure computation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DomainError {
    /// Input failed a rule. Carries the machine-readable field detail so the
    /// HTTP edge can render `errors[]` without parsing prose.
    #[error("{0}")]
    Validation(#[from] ValidationErrors),

    /// A well-formed value naming something this build does not implement.
    ///
    /// Distinct from `Validation`: the input is not wrong, it is simply not
    /// supported here. A DKIM record using an algorithm we cannot verify is
    /// `Unsupported`; a DKIM record with a broken base64 body is `Validation`.
    #[error("{what} is not supported: {detail}")]
    Unsupported {
        /// The thing that is unsupported, e.g. `"dkim algorithm"`.
        what: &'static str,
        /// Which value, and what would be supported instead.
        detail: String,
    },

    /// An arithmetic operation could not produce a correct answer.
    ///
    /// Overflow, a division whose divisor is zero, a duration that does not fit.
    /// Returned rather than panicked because the workspace denies `panic`,
    /// `integer_division` and `indexing_slicing`: in a product where the
    /// arithmetic decides how many emails go out today, a wrong quota is worse
    /// than a refused one.
    #[error("arithmetic error in {operation}: {detail}")]
    Arithmetic {
        /// The calculation that failed, e.g. `"daily limit apportionment"`.
        operation: &'static str,
        /// Why it could not produce an answer.
        detail: String,
    },

    /// A state machine was asked for a transition it does not have.
    #[error("cannot move {subject} from `{from}` to `{to}`")]
    InvalidTransition {
        /// The entity, e.g. `"campaign"`.
        subject: &'static str,
        /// Current state.
        from: String,
        /// Requested state.
        to: String,
    },

    /// Text that should have parsed did not.
    #[error("could not parse {what}: {detail}")]
    Parse {
        /// What was being parsed, e.g. `"spf record"`.
        what: &'static str,
        /// The parser's complaint. Never contains a secret.
        detail: String,
    },
}

impl DomainError {
    /// A single-field validation failure.
    ///
    /// `pointer` is an RFC 6901 JSON Pointer into the request body — `/name`,
    /// `/schedule/days`, `/steps/2/variants/0/subject`.
    #[must_use]
    pub fn field(
        pointer: impl Into<String>,
        code: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self::Validation(ValidationErrors::single(FieldError::new(
            pointer, code, detail,
        )))
    }

    /// A validation failure that is about the request as a whole rather than
    /// any one field. The pointer is `null` in the rendered problem document.
    #[must_use]
    pub fn whole_request(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Validation(ValidationErrors::single(FieldError::whole_request(
            code, detail,
        )))
    }

    /// Overflow, underflow, or a divisor of zero.
    #[must_use]
    pub fn arithmetic(operation: &'static str, detail: impl Into<String>) -> Self {
        Self::Arithmetic {
            operation,
            detail: detail.into(),
        }
    }

    /// The field errors this carries, empty for non-validation variants.
    #[must_use]
    pub fn field_errors(&self) -> &[FieldError] {
        match self {
            Self::Validation(errors) => &errors.0,
            _ => &[],
        }
    }
}

/// One machine-readable field failure.
///
/// Rendered as one entry of the `errors` array in an RFC 9457 problem document.
///
/// `Serialize` only, deliberately. These are produced by this process and sent
/// outward; nothing in this codebase parses one back, and `code` being a
/// `&'static str` — which is what makes the code catalogue a compile-time set
/// rather than a pile of string literals — is worth more than a `Deserialize`
/// impl nobody would call.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FieldError {
    /// RFC 6901 JSON Pointer into the request body, or `None` when the failure
    /// is not field-shaped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    /// Stable `snake_case` identifier a client can branch on. Never localized.
    pub code: &'static str,
    /// Human-readable explanation. May include the offending value; must never
    /// include a credential.
    pub detail: String,
    /// Error-specific bounds, e.g. `{"max": 1000}`. Flattened into the entry so
    /// the shape matches design-api.md §1.11 exactly.
    #[serde(flatten, skip_serializing_if = "serde_json::Map::is_empty")]
    pub meta: serde_json::Map<String, serde_json::Value>,
}

impl FieldError {
    /// A failure attached to one field.
    #[must_use]
    pub fn new(pointer: impl Into<String>, code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            pointer: Some(pointer.into()),
            code,
            detail: detail.into(),
            meta: serde_json::Map::new(),
        }
    }

    /// A failure about the request as a whole.
    #[must_use]
    pub fn whole_request(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            pointer: None,
            code,
            detail: detail.into(),
            meta: serde_json::Map::new(),
        }
    }

    /// Attach an error-specific bound, e.g. `.with("max", 1000)`.
    #[must_use]
    pub fn with(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        // `pointer`, `code` and `detail` are the entry's own members; letting a
        // bound overwrite one would produce a duplicate key in the JSON object
        // and a confusing client-side failure.
        if !matches!(key, "pointer" | "code" | "detail") {
            self.meta.insert(key.to_owned(), value.into());
        }
        self
    }
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pointer {
            Some(pointer) => write!(f, "{pointer}: {}", self.detail),
            None => f.write_str(&self.detail),
        }
    }
}

/// One or more field failures, collected.
///
/// Validation collects rather than short-circuits: a form with four bad fields
/// should say so once, not four times across four round trips.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
#[serde(transparent)]
pub struct ValidationErrors(Vec<FieldError>);

impl ValidationErrors {
    /// An empty collection to accumulate into.
    #[must_use]
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// A collection holding exactly one failure.
    #[must_use]
    pub fn single(error: FieldError) -> Self {
        Self(vec![error])
    }

    /// Record a failure.
    pub fn push(&mut self, error: FieldError) {
        self.0.push(error);
    }

    /// Record a failure attached to a field.
    pub fn field(
        &mut self,
        pointer: impl Into<String>,
        code: &'static str,
        detail: impl Into<String>,
    ) {
        self.push(FieldError::new(pointer, code, detail));
    }

    /// Merge another collection in, re-basing each pointer under `prefix`.
    ///
    /// This is how a nested value's validation composes: a `Schedule` validates
    /// itself producing `/days`, and its owner folds it in under `/schedule`,
    /// yielding `/schedule/days`. Without it every nested type would have to
    /// know its parent's path.
    pub fn merge_under(&mut self, prefix: &str, other: Self) {
        for mut error in other.0 {
            error.pointer = Some(match error.pointer {
                Some(child) => format!("{prefix}{child}"),
                None => prefix.to_owned(),
            });
            self.0.push(error);
        }
    }

    /// Nothing failed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many failures were collected.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The failures.
    #[must_use]
    pub fn as_slice(&self) -> &[FieldError] {
        &self.0
    }

    /// `Ok(())` when empty, otherwise the collected failures.
    ///
    /// The idiomatic tail of a `validate()` implementation.
    pub fn into_result(self) -> Result<(), DomainError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(DomainError::Validation(self))
        }
    }
}

impl IntoIterator for ValidationErrors {
    type Item = FieldError;
    type IntoIter = std::vec::IntoIter<FieldError>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl FromIterator<FieldError> for ValidationErrors {
    fn from_iter<I: IntoIterator<Item = FieldError>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl std::error::Error for ValidationErrors {}

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.split_first() {
            None => f.write_str("validation failed"),
            Some((first, [])) => write!(f, "{first}"),
            Some((first, rest)) => {
                write!(f, "{first} (and {} more)", rest.len())
            }
        }
    }
}

/// A value that can check itself.
///
/// Implemented by request DTOs and by domain aggregates. The HTTP edge calls it
/// after deserialization, so a handler receives a value that has already been
/// checked rather than checking it again in every handler.
pub trait Validate {
    /// Check `self`, collecting every failure rather than stopping at the first.
    fn validate(&self) -> Result<(), DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_field_error_renders_its_pointer() {
        let err = DomainError::field("/daily_limit", "max_value", "must be <= 1000");
        assert_eq!(err.to_string(), "/daily_limit: must be <= 1000");
        assert_eq!(err.field_errors().len(), 1);
        assert_eq!(
            err.field_errors()
                .first()
                .and_then(|e| e.pointer.as_deref()),
            Some("/daily_limit")
        );
    }

    #[test]
    fn errors_accumulate_rather_than_short_circuiting() {
        let mut errors = ValidationErrors::new();
        errors.field("/name", "required", "a name is required");
        errors.field("/daily_limit", "max_value", "must be <= 1000");
        assert_eq!(errors.len(), 2);
        assert!(errors.to_string().contains("and 1 more"));
        assert!(errors.into_result().is_err());
    }

    #[test]
    fn an_empty_collection_is_success() {
        assert!(ValidationErrors::new().into_result().is_ok());
    }

    #[test]
    fn nested_pointers_compose_under_a_prefix() {
        let mut child = ValidationErrors::new();
        child.field("/days", "required", "at least one day must be selected");
        child.push(FieldError::whole_request(
            "window_crosses_midnight",
            "the window may not span midnight",
        ));

        let mut parent = ValidationErrors::new();
        parent.merge_under("/schedule", child);

        let pointers: Vec<_> = parent
            .as_slice()
            .iter()
            .map(|e| e.pointer.clone())
            .collect();
        assert_eq!(
            pointers,
            vec![
                Some("/schedule/days".to_owned()),
                Some("/schedule".to_owned()),
            ]
        );
    }

    #[test]
    fn bounds_serialize_flattened_beside_the_standard_members() {
        let error =
            FieldError::new("/daily_limit", "max_value", "must be <= 1000").with("max", 1000);
        let json = serde_json::to_value(&error).expect("serialises");
        assert_eq!(json["pointer"], "/daily_limit");
        assert_eq!(json["code"], "max_value");
        assert_eq!(json["max"], 1000);
    }

    #[test]
    fn a_whole_request_error_omits_the_pointer_entirely() {
        let error =
            FieldError::whole_request("conflicting_parameters", "cursor and starting_after");
        let json = serde_json::to_value(&error).expect("serialises");
        assert!(json.get("pointer").is_none());
    }

    #[test]
    fn a_bound_cannot_overwrite_a_standard_member() {
        let error = FieldError::new("/x", "bad", "detail").with("code", "spoofed");
        let json = serde_json::to_value(&error).expect("serialises");
        assert_eq!(json["code"], "bad");
    }

    #[test]
    fn non_validation_variants_carry_no_field_errors() {
        let err = DomainError::arithmetic("daily limit apportionment", "divisor was zero");
        assert!(err.field_errors().is_empty());
        assert!(err.to_string().contains("daily limit apportionment"));
    }

    #[test]
    fn an_invalid_transition_names_both_states() {
        let err = DomainError::InvalidTransition {
            subject: "campaign",
            from: "draft".to_owned(),
            to: "paused".to_owned(),
        };
        assert_eq!(
            err.to_string(),
            "cannot move campaign from `draft` to `paused`"
        );
    }
}
