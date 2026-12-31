//! JSON body extraction, with real JSON Pointers on failure.
//!
//! axum's own `Json` rejection is a prose string. design-api.md §1.11 promises
//! a machine-readable `errors[]` array keyed by RFC 6901 JSON Pointer, so the
//! frontend can attach a message to the field that caused it without parsing
//! English. Reconstructing the pointer from serde's message would be guesswork;
//! `serde_path_to_error` records the path as the deserializer walks it, which
//! is the only way to get `/steps/2/variants/0/subject` right.
//!
//! Four distinct failures, four distinct codes:
//!
//! | Situation | Result |
//! |---|---|
//! | wrong or missing `Content-Type` | `415 unsupported_media_type` |
//! | body is not JSON at all | `400 malformed_json` |
//! | JSON, but the wrong shape | `422 validation_failed` with a pointer |
//! | right shape, breaks a rule | `422 validation_failed` from [`Validate`] |

use axum::extract::{FromRequest, Request};
use bytes::Bytes;
use http::header;
use serde::de::DeserializeOwned;
use tp_domain::error::{FieldError, Validate};

use crate::error::{ApiError, ErrorCode};

/// A JSON request body.
///
/// Rejects with a problem document rather than axum's default plain-text
/// rejection, so every failure on this API has the same shape.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Json<T>(pub T);

impl<T> Json<T> {
    /// Unwrap the deserialized value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T, S> FromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        require_json_content_type(&req)?;
        let bytes = Bytes::from_request(req, state).await.map_err(|rejection| {
            // The only rejection `Bytes` produces is a failure to read the
            // body, which at this point means the body-limit layer cut it off
            // or the connection died.
            if rejection.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::new(ErrorCode::PayloadTooLarge)
            } else {
                ApiError::with_detail(
                    ErrorCode::MalformedJson,
                    "the request body could not be read",
                )
            }
        })?;
        Ok(Self(from_slice(&bytes)?))
    }
}

/// A JSON request body that has also passed [`Validate`].
///
/// Two extractors rather than one, because `Validate` cannot be blanket-implemented
/// alongside a specific impl. Use this wherever the type has rules; use [`Json`]
/// where the shape is the whole contract.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ValidJson<T>(pub T);

impl<T> ValidJson<T> {
    /// Unwrap the validated value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T, S> FromRequest<S> for ValidJson<T>
where
    T: DeserializeOwned + Validate,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await?;
        value.validate()?;
        Ok(Self(value))
    }
}

/// `415` unless the request declares JSON.
///
/// A body with no `Content-Type` is refused rather than assumed: assuming JSON
/// is how a form POST from another origin becomes an API call.
fn require_json_content_type(req: &Request) -> Result<(), ApiError> {
    let Some(value) = req.headers().get(header::CONTENT_TYPE) else {
        return Err(ApiError::with_detail(
            ErrorCode::UnsupportedMediaType,
            "this endpoint requires Content-Type: application/json",
        ));
    };
    let is_json = value
        .to_str()
        .ok()
        .and_then(|text| text.parse::<mime::Mime>().ok())
        .is_some_and(|mime| {
            mime.type_() == mime::APPLICATION
                && (mime.subtype() == mime::JSON || mime.suffix() == Some(mime::JSON))
        });
    if is_json {
        Ok(())
    } else {
        Err(ApiError::with_detail(
            ErrorCode::UnsupportedMediaType,
            "this endpoint requires Content-Type: application/json",
        ))
    }
}

/// Deserialize, turning a failure into a problem document with a pointer.
///
/// Public so route modules can reuse it for bodies they read themselves —
/// multipart parts, for instance — and so the behaviour is testable without
/// building a `Request`.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    match serde_path_to_error::deserialize(&mut deserializer) {
        Ok(value) => Ok(value),
        Err(error) => {
            let pointer = json_pointer(error.path());
            let inner = error.into_inner();
            // Syntax and EOF mean it is not JSON. Data means it is JSON of the
            // wrong shape, which is a validation failure with a field.
            match inner.classify() {
                serde_json::error::Category::Syntax | serde_json::error::Category::Eof => Err(
                    ApiError::with_detail(ErrorCode::MalformedJson, syntax_detail(&inner)),
                ),
                _ => Err(ApiError::validation(vec![field_error(pointer, &inner)])),
            }
        }
    }
}

/// Turn a recorded path into an RFC 6901 JSON Pointer.
///
/// `steps[2].variants[0].subject` becomes `/steps/2/variants/0/subject`. The
/// escaping rules are RFC 6901 §3: `~` is `~0` and `/` is `~1`, and they must
/// be applied in that order or a key containing `~1` round-trips wrong.
fn json_pointer(path: &serde_path_to_error::Path) -> Option<String> {
    use serde_path_to_error::Segment;

    let mut pointer = String::new();
    let mut any = false;
    for segment in path {
        match segment {
            Segment::Seq { index } => {
                pointer.push('/');
                pointer.push_str(&index.to_string());
                any = true;
            }
            Segment::Map { key } => {
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
                any = true;
            }
            // An enum variant is not a location in the document — the value
            // that failed is the one the variant was being read from, and that
            // path is already recorded by the segments around it.
            Segment::Enum { .. } | Segment::Unknown => {}
        }
    }
    any.then_some(pointer)
}

/// Classify a shape failure into a stable field code.
///
/// serde's messages are the only signal available for "missing field" versus
/// "unknown field" versus "wrong type", and they are stable strings in serde
/// itself. The *pointer* — the part a client actually needs — comes from the
/// recorded path, not from this.
fn field_error(pointer: Option<String>, error: &serde_json::Error) -> FieldError {
    let message = error.to_string();
    let (code, detail): (&'static str, String) = if message.starts_with("missing field") {
        ("required", "this field is required".to_owned())
    } else if message.starts_with("unknown field") {
        (
            "unknown_field",
            "this field is not accepted by this endpoint".to_owned(),
        )
    } else if message.starts_with("invalid type") || message.starts_with("invalid value") {
        // Trim serde's trailing " at line N column M": the position is
        // meaningless to a client that sent a serialized object.
        let detail = message
            .split(" at line ")
            .next()
            .unwrap_or(&message)
            .to_owned();
        ("invalid_type", detail)
    } else {
        (
            "invalid",
            message
                .split(" at line ")
                .next()
                .unwrap_or(&message)
                .to_owned(),
        )
    };

    // A "missing field `x`" failure records the path of the *containing*
    // object, so append the field name to point at the field itself.
    let pointer = match (pointer, missing_field_name(&message)) {
        (Some(base), Some(name)) => Some(format!("{base}/{name}")),
        (None, Some(name)) => Some(format!("/{name}")),
        (base, None) => base,
    };

    match pointer {
        Some(pointer) => FieldError::new(pointer, code, detail),
        None => FieldError::whole_request(code, detail),
    }
}

/// Pull `x` out of ``missing field `x` ``.
fn missing_field_name(message: &str) -> Option<&str> {
    let rest = message.strip_prefix("missing field `")?;
    rest.split('`').next()
}

fn syntax_detail(error: &serde_json::Error) -> String {
    format!(
        "the request body is not valid JSON (line {}, column {})",
        error.line(),
        error.column()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use tp_domain::error::{DomainError, ValidationErrors};

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Schedule {
        #[allow(dead_code, reason = "the shape is the subject of these tests")]
        days: Vec<String>,
        #[allow(dead_code, reason = "the shape is the subject of these tests")]
        start: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CampaignInput {
        name: String,
        daily_limit: u32,
        #[allow(dead_code, reason = "the shape is the subject of these tests")]
        schedule: Schedule,
    }

    impl Validate for CampaignInput {
        fn validate(&self) -> Result<(), DomainError> {
            let mut errors = ValidationErrors::new();
            if self.name.trim().is_empty() {
                errors.field("/name", "required", "a name is required");
            }
            if self.daily_limit > 1000 {
                errors.push(
                    FieldError::new("/daily_limit", "max_value", "must be <= 1000")
                        .with("max", 1000),
                );
            }
            errors.into_result()
        }
    }

    fn parse(json: &str) -> Result<CampaignInput, ApiError> {
        from_slice(json.as_bytes())
    }

    #[test]
    fn a_well_formed_body_deserializes() {
        let input = parse(
            r#"{"name":"Q3 agencies","daily_limit":50,
                "schedule":{"days":["mon"],"start":"09:00"}}"#,
        )
        .expect("valid body");
        assert_eq!(input.name, "Q3 agencies");
        assert_eq!(input.daily_limit, 50);
    }

    #[test]
    fn broken_syntax_is_malformed_json_not_a_validation_failure() {
        let error = parse("{not json at all").expect_err("must reject");
        assert_eq!(error.code(), ErrorCode::MalformedJson);
        assert_eq!(error.status(), http::StatusCode::BAD_REQUEST);
        assert!(error.field_errors().is_empty());
    }

    #[test]
    fn an_empty_body_is_malformed_json() {
        assert_eq!(
            parse("").expect_err("must reject").code(),
            ErrorCode::MalformedJson
        );
    }

    #[test]
    fn a_missing_top_level_field_points_at_the_field() {
        let error = parse(r#"{"daily_limit":50,"schedule":{"days":["mon"],"start":"09:00"}}"#)
            .expect_err("must reject");
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        let field = error.field_errors().first().expect("one field error");
        assert_eq!(field.pointer.as_deref(), Some("/name"));
        assert_eq!(field.code, "required");
    }

    #[test]
    fn a_missing_nested_field_points_all_the_way_down() {
        // This is the case a prose message cannot express and a client cannot
        // guess: the pointer has to name the nested location.
        let error = parse(r#"{"name":"x","daily_limit":50,"schedule":{"days":["mon"]}}"#)
            .expect_err("must reject");
        let field = error.field_errors().first().expect("one field error");
        assert_eq!(field.pointer.as_deref(), Some("/schedule/start"));
        assert_eq!(field.code, "required");
    }

    #[test]
    fn a_wrong_type_points_at_the_offending_value() {
        let error = parse(
            r#"{"name":"x","daily_limit":"fifty","schedule":{"days":["mon"],"start":"09:00"}}"#,
        )
        .expect_err("must reject");
        let field = error.field_errors().first().expect("one field error");
        assert_eq!(field.pointer.as_deref(), Some("/daily_limit"));
        assert_eq!(field.code, "invalid_type");
        assert!(
            !field.detail.contains("at line"),
            "a byte offset means nothing to a client: {}",
            field.detail
        );
    }

    #[test]
    fn a_wrong_type_inside_an_array_carries_its_index() {
        let error =
            parse(r#"{"name":"x","daily_limit":1,"schedule":{"days":["mon",7],"start":"09:00"}}"#)
                .expect_err("must reject");
        let field = error.field_errors().first().expect("one field error");
        assert_eq!(field.pointer.as_deref(), Some("/schedule/days/1"));
    }

    #[test]
    fn an_unknown_field_is_named_rather_than_ignored() {
        // A silently ignored field is a data-loss bug: the caller believes it
        // set something.
        let error = parse(
            r#"{"name":"x","daily_limit":1,"stauts":"active",
                "schedule":{"days":["mon"],"start":"09:00"}}"#,
        )
        .expect_err("must reject");
        let field = error.field_errors().first().expect("one field error");
        assert_eq!(field.code, "unknown_field");
        assert_eq!(field.pointer.as_deref(), Some("/stauts"));
    }

    #[test]
    fn validate_runs_after_the_shape_is_right_and_collects_every_failure() {
        let input = parse(
            r#"{"name":"  ","daily_limit":5000,"schedule":{"days":["mon"],"start":"09:00"}}"#,
        )
        .expect("the shape is valid");
        let error = ApiError::from(input.validate().expect_err("rules must fail"));
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        let pointers: Vec<_> = error
            .field_errors()
            .iter()
            .filter_map(|field| field.pointer.as_deref())
            .collect();
        assert_eq!(pointers, vec!["/name", "/daily_limit"]);
    }

    #[test]
    fn a_pointer_escapes_the_two_characters_rfc_6901_reserves() {
        #[derive(Debug, Deserialize)]
        struct Wrapper {
            #[allow(dead_code)]
            fields: std::collections::BTreeMap<String, u32>,
        }
        let mut deserializer = serde_json::Deserializer::from_slice(br#"{"fields":{"a/b~c":"x"}}"#);
        let error: serde_path_to_error::Error<_> =
            serde_path_to_error::deserialize::<_, Wrapper>(&mut deserializer)
                .expect_err("must reject");
        assert_eq!(
            json_pointer(error.path()).as_deref(),
            Some("/fields/a~1b~0c")
        );
    }
}
