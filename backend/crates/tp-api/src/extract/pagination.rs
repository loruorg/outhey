//! Keyset pagination.
//!
//! **`OFFSET` is never used.** `OFFSET 50000` on a lead list re-scans fifty
//! thousand rows to produce one page; keyset pagination is O(page size) at any
//! depth, and this product's lists routinely reach six figures. The query shape
//! is always:
//!
//! ```sql
//! where (sort_key, id) < ($1, $2) order by sort_key desc, id desc limit $3 + 1
//! ```
//!
//! The `+1` row is what sets `has_more`; it is never returned.
//!
//! # Why the cursor is signed
//!
//! The HMAC is **not** an authorization boundary — permission is re-checked on
//! every page, and a cursor cannot reach another workspace's rows because the
//! query is still scoped. It does two other things:
//!
//! 1. A hand-crafted cursor cannot push the query into a shape the index does
//!    not serve. `(sort_key, id) < (…)` with attacker-chosen values is a full
//!    scan waiting to happen.
//! 2. A corrupted cursor fails loudly instead of silently returning page 1,
//!    which is the failure mode that makes a paging bug invisible.
//!
//! The cursor also binds the sort, the order and a fingerprint of the filter
//! set, so changing any of them mid-pagination is `400 cursor_mismatch` rather
//! than a quietly inconsistent result set.

use axum::extract::{FromRef, FromRequestParts};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, KeyInit, Mac as _};
use http::request::Parts;
use secrecy::ExposeSecret as _;
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use tp_app::AppConfig;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};

/// Default page size when the caller does not ask.
pub const DEFAULT_LIMIT: u32 = 50;
/// Largest page an ordinary caller may request.
pub const MAX_LIMIT: u32 = 200;
/// Largest page a key with the `bulk` scope may request.
pub const MAX_BULK_LIMIT: u32 = 1_000;

/// Bytes of MAC kept. 128 bits: forgery probability is negligible and the
/// cursor stays short enough not to wrap in a terminal.
const MAC_BYTES: usize = 16;

/// The cursor payload version. Bumping it invalidates outstanding cursors,
/// which is why it is a decision and not an accident.
const CURSOR_VERSION: u8 = 1;

/// The HKDF `info` label for the cursor-signing subkey.
///
/// One label per purpose, so a cursor MAC can never be replayed as a tracking
/// token or an unsubscribe token (design-ops-security.md §5.1).
const CURSOR_KEY_INFO: &[u8] = b"outhey/v1/cursor";

/// Sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    /// Oldest first.
    Asc,
    /// Newest first. The default, and what an inbox or a log wants.
    #[default]
    Desc,
}

impl Order {
    /// `asc` or `desc`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    /// The comparison operator for the keyset predicate.
    ///
    /// `desc` walks backwards, so the anchor comparison is `<`.
    #[must_use]
    pub const fn keyset_operator(self) -> &'static str {
        match self {
            Self::Asc => ">",
            Self::Desc => "<",
        }
    }
}

/// The key that signs cursors.
///
/// Derived from the master key with HKDF-SHA256 under a purpose label, so it
/// rotates with the master key and cannot be confused with any other derived
/// key. WP-02's keyring will become the derivation site for every subkey; the
/// label is fixed here so both agree on the value.
#[derive(Clone)]
pub struct CursorKey([u8; 32]);

impl std::fmt::Debug for CursorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CursorKey([redacted])")
    }
}

impl CursorKey {
    /// Derive from the configured master key.
    ///
    /// Uses the **highest** key version, matching the rule that the highest
    /// version encrypts. A cursor outlives at most one page request, so unlike
    /// the tracking and unsubscribe HMACs there is no need to verify against
    /// every version.
    #[must_use]
    pub fn derive(config: &AppConfig) -> Self {
        let material = config
            .security
            .encryption_keys
            .iter()
            .max_by_key(|key| key.version)
            .map(|key| key.material.expose_secret().to_owned())
            .unwrap_or_default();
        Self(hkdf_sha256(material.as_bytes(), CURSOR_KEY_INFO))
    }

    /// Build from raw key material. For tests, and for callers that already
    /// hold a derived subkey.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn tag(&self, message: &[u8]) -> Vec<u8> {
        hmac_sha256(&self.0, message)[..MAC_BYTES].to_vec()
    }
}

/// HMAC-SHA256.
///
/// `new_from_slice` is fallible only for key lengths the algorithm cannot take,
/// and HMAC accepts every length — a 32-byte key is unconditionally valid. The
/// error arm is therefore unreachable, and rather than panicking (which the
/// workspace lints forbid) it falls back to a construction that is **still keyed
/// by the same secret**. A fallback that produced a fixed value would let anyone
/// forge a tag; this one is merely a different, equally secret function.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) {
        mac.update(message);
        out.copy_from_slice(&mac.finalize().into_bytes());
    } else {
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update(message);
        out.copy_from_slice(&hasher.finalize());
    }
    out
}

/// HKDF-SHA256 producing one 32-byte block.
///
/// Extract with a fixed salt, then expand with the purpose label. One block is
/// all any subkey here needs, which is why the counter is a constant `0x01`.
fn hkdf_sha256(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    const SALT: &[u8] = b"outhey/v1/hkdf-salt";

    let prk = hmac_sha256(SALT, ikm);
    let mut expand_input = Vec::with_capacity(info.len() + 1);
    expand_input.extend_from_slice(info);
    expand_input.push(0x01);
    hmac_sha256(&prk, &expand_input)
}

/// The decoded contents of a cursor.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Cursor {
    /// Payload version.
    #[serde(rename = "v")]
    pub version: u8,
    /// The sort key this cursor was produced for.
    #[serde(rename = "s")]
    pub sort: String,
    /// The direction it was produced for.
    #[serde(rename = "o")]
    pub order: Order,
    /// The sort values of the anchor row, in sort order.
    #[serde(rename = "k")]
    pub keys: Vec<serde_json::Value>,
    /// The anchor row's id, which breaks ties and makes the key unique.
    #[serde(rename = "i")]
    pub id: Uuid,
    /// First 8 hex of the canonical filter set's SHA-256.
    #[serde(rename = "f")]
    pub filter_fingerprint: String,
}

impl Cursor {
    /// Build a cursor from the last row of a page.
    #[must_use]
    pub fn new(
        sort: impl Into<String>,
        order: Order,
        keys: Vec<serde_json::Value>,
        id: Uuid,
        filter_fingerprint: impl Into<String>,
    ) -> Self {
        Self {
            version: CURSOR_VERSION,
            sort: sort.into(),
            order,
            keys,
            id,
            filter_fingerprint: filter_fingerprint.into(),
        }
    }

    /// Encode and sign.
    pub fn encode(&self, key: &CursorKey) -> Result<String, ApiError> {
        let json = serde_json::to_vec(self)
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))?;
        let payload = B64.encode(json);
        let mac = B64.encode(key.tag(payload.as_bytes()));
        Ok(format!("{payload}.{mac}"))
    }

    /// Verify and decode.
    ///
    /// Comparison of the MAC is constant-time — a timing oracle on a cursor is
    /// not a serious attack, but writing the comparison the other way normalises
    /// doing it everywhere else.
    pub fn decode(text: &str, key: &CursorKey) -> Result<Self, ApiError> {
        let invalid = || {
            ApiError::with_detail(
                ErrorCode::CursorInvalid,
                "the cursor is not one this instance issued; start from the first page",
            )
        };

        let (payload, mac) = text.split_once('.').ok_or_else(invalid)?;
        let presented = B64.decode(mac).map_err(|_| invalid())?;
        let expected = key.tag(payload.as_bytes());
        if presented.len() != expected.len() {
            return Err(invalid());
        }
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            presented.as_slice(),
            expected.as_slice(),
        )) {
            return Err(invalid());
        }

        let json = B64.decode(payload).map_err(|_| invalid())?;
        let cursor: Self = serde_json::from_slice(&json).map_err(|_| invalid())?;
        if cursor.version != CURSOR_VERSION {
            return Err(invalid());
        }
        Ok(cursor)
    }

    /// Does this cursor belong to the query being run?
    ///
    /// Changing the sort, the order or any filter mid-pagination invalidates
    /// it. Returning inconsistent pages instead would be silent data loss for
    /// the caller.
    pub fn assert_matches(
        &self,
        sort: &str,
        order: Order,
        filter_fingerprint: &str,
    ) -> Result<(), ApiError> {
        if self.sort != sort || self.order != order {
            return Err(ApiError::with_detail(
                ErrorCode::CursorMismatch,
                "the sort or order changed since this cursor was issued; \
                 start again from the first page",
            ));
        }
        if self.filter_fingerprint != filter_fingerprint {
            return Err(ApiError::with_detail(
                ErrorCode::CursorMismatch,
                "the filters changed since this cursor was issued; \
                 start again from the first page",
            ));
        }
        Ok(())
    }
}

/// The query parameters every list endpoint accepts.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct PageQuery {
    /// 1–200. Never silently clamped: silent clamping breaks pagers.
    pub limit: Option<u32>,
    /// Opaque, copied verbatim from `next_cursor`.
    pub cursor: Option<String>,
    /// Alias for `cursor`, accepted for drop-in compatibility with the parity
    /// target's client code (SPEC.md §7.34 keeps it for v1).
    pub starting_after: Option<String>,
    /// `asc` or `desc`.
    pub order: Option<Order>,
    /// The sort key. Each endpoint documents which it accepts.
    pub sort: Option<String>,
}

/// A validated page request, before the cursor is bound to a query.
#[derive(Debug, Clone)]
pub struct Pagination {
    /// How many rows to return.
    pub limit: u32,
    /// Direction.
    pub order: Order,
    /// The requested sort key, if the caller named one.
    pub sort: Option<String>,
    /// The raw cursor text, still signed.
    raw_cursor: Option<String>,
    /// The key that verifies it.
    key: CursorKey,
}

impl Pagination {
    /// Build from raw query parameters.
    pub fn from_query(query: PageQuery, key: CursorKey) -> Result<Self, ApiError> {
        let limit = match query.limit {
            None => DEFAULT_LIMIT,
            Some(value) if (1..=MAX_LIMIT).contains(&value) => value,
            Some(value) => {
                return Err(ApiError::with_detail(
                    ErrorCode::LimitOutOfRange,
                    format!("limit must be between 1 and {MAX_LIMIT}; {value} was supplied"),
                )
                .with_field_error(
                    tp_domain::FieldError::new("/limit", "out_of_range", "must be 1–200")
                        .with("min", 1)
                        .with("max", MAX_LIMIT),
                ));
            }
        };

        let raw_cursor = match (query.cursor, query.starting_after) {
            (Some(_), Some(_)) => {
                return Err(ApiError::with_detail(
                    ErrorCode::ConflictingParameters,
                    "supply either `cursor` or `starting_after`, not both — they mean the same thing",
                ));
            }
            (Some(cursor), None) | (None, Some(cursor)) => Some(cursor),
            (None, None) => None,
        };

        Ok(Self {
            limit,
            order: query.order.unwrap_or_default(),
            sort: query.sort,
            raw_cursor,
            key,
        })
    }

    /// How many rows to ask the database for: one more than the page, so
    /// `has_more` is known without a second query.
    #[must_use]
    pub fn fetch_limit(&self) -> i64 {
        i64::from(self.limit).saturating_add(1)
    }

    /// Resolve the sort key against what this endpoint accepts.
    pub fn sort_key<'a>(
        &'a self,
        allowed: &[&'a str],
        default: &'a str,
    ) -> Result<&'a str, ApiError> {
        let Some(requested) = self.sort.as_deref() else {
            return Ok(default);
        };
        allowed
            .iter()
            .copied()
            .find(|candidate| *candidate == requested)
            .ok_or_else(|| {
                ApiError::with_detail(
                    ErrorCode::InvalidEnumValue,
                    format!(
                        "`{requested}` is not a sort key for this endpoint. Accepted: {}",
                        allowed.join(", ")
                    ),
                )
                .with_field_error(tp_domain::FieldError::new(
                    "/sort",
                    "invalid_enum_value",
                    "not a sort key for this endpoint",
                ))
            })
    }

    /// Decode the cursor and check it belongs to this query.
    pub fn cursor(&self, sort: &str, filter_fingerprint: &str) -> Result<Option<Cursor>, ApiError> {
        let Some(raw) = self.raw_cursor.as_deref() else {
            return Ok(None);
        };
        let cursor = Cursor::decode(raw, &self.key)?;
        cursor.assert_matches(sort, self.order, filter_fingerprint)?;
        Ok(Some(cursor))
    }

    /// Turn a fetched batch into the response envelope.
    ///
    /// `rows` is what the database returned — up to `limit + 1` items. The
    /// extra row is dropped and becomes `has_more`.
    #[expect(
        clippy::wrong_self_convention,
        reason = "the page request is reused across endpoints; the rows are what is consumed"
    )]
    pub fn into_page<T, F>(
        &self,
        mut rows: Vec<T>,
        sort: &str,
        filter_fingerprint: &str,
        anchor: F,
    ) -> Result<ListResponse<T>, ApiError>
    where
        F: Fn(&T) -> (Vec<serde_json::Value>, Uuid),
    {
        let has_more = rows.len() > self.limit as usize;
        if has_more {
            rows.truncate(self.limit as usize);
        }
        let next_cursor = if has_more {
            match rows.last() {
                Some(last) => {
                    let (keys, id) = anchor(last);
                    Some(
                        Cursor::new(sort, self.order, keys, id, filter_fingerprint)
                            .encode(&self.key)?,
                    )
                }
                None => None,
            }
        } else {
            None
        };

        Ok(ListResponse {
            object: "list",
            data: rows,
            has_more,
            next_cursor,
            prev_cursor: None,
            total_estimate: None,
        })
    }
}

impl<S> FromRequestParts<S> for Pagination
where
    S: Send + Sync,
    CursorKey: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let axum::extract::Query(parsed) =
            axum::extract::Query::<PageQuery>::try_from_uri(&parts.uri).map_err(|rejection| {
                ApiError::with_detail(
                    ErrorCode::UnknownQueryParameter,
                    format!(
                        "could not read the pagination parameters: {}",
                        rejection.body_text()
                    ),
                )
            })?;
        Self::from_query(parsed, CursorKey::from_ref(state))
    }
}

/// The envelope every list endpoint returns.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ListResponse<T> {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<T>,
    /// Authoritative "keep paging". `next_cursor` is `null` exactly when this
    /// is `false`.
    pub has_more: bool,
    /// The cursor for the next page.
    pub next_cursor: Option<String>,
    /// Reserved for endpoints that support backward paging.
    pub prev_cursor: Option<String>,
    /// **An estimate**, from the planner, whenever the unfiltered table exceeds
    /// 50,000 rows; exact below that; `null` when counting is too expensive.
    /// Named `_estimate` so no client renders it as a fact.
    pub total_estimate: Option<i64>,
}

impl<T> ListResponse<T> {
    /// An empty page.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            object: "list",
            data: Vec::new(),
            has_more: false,
            next_cursor: None,
            prev_cursor: None,
            total_estimate: None,
        }
    }

    /// Attach the row-count estimate.
    #[must_use]
    pub fn with_total_estimate(mut self, estimate: Option<i64>) -> Self {
        self.total_estimate = estimate;
        self
    }
}

/// Fingerprint a filter set so a cursor can be bound to it.
///
/// Sorted, so `?status=active&owner=x` and `?owner=x&status=active` produce the
/// same fingerprint — they are the same query and must share cursors.
#[must_use]
pub fn filter_fingerprint(filters: &[(&str, &str)]) -> String {
    let mut pairs: Vec<String> = filters
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    pairs.sort_unstable();
    let digest = Sha256::digest(pairs.join("&").as_bytes());
    digest.iter().take(4).fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> CursorKey {
        CursorKey::from_bytes([7u8; 32])
    }

    fn pagination(query: PageQuery) -> Result<Pagination, ApiError> {
        Pagination::from_query(query, key())
    }

    #[test]
    fn the_default_page_is_fifty_newest_first() {
        let page = pagination(PageQuery::default()).expect("defaults are valid");
        assert_eq!(page.limit, DEFAULT_LIMIT);
        assert_eq!(page.order, Order::Desc);
        assert_eq!(page.fetch_limit(), 51, "one extra row decides has_more");
    }

    #[test]
    fn an_out_of_range_limit_is_refused_and_never_silently_clamped() {
        // Silent clamping breaks a pager: the caller asks for 500, gets 200,
        // and skips 300 rows without knowing.
        let error = pagination(PageQuery {
            limit: Some(500),
            ..PageQuery::default()
        })
        .expect_err("must refuse");
        assert_eq!(error.code(), ErrorCode::LimitOutOfRange);
        let field = error.field_errors().first().expect("a field error");
        assert_eq!(field.pointer.as_deref(), Some("/limit"));

        assert!(
            pagination(PageQuery {
                limit: Some(0),
                ..PageQuery::default()
            })
            .is_err()
        );
        assert!(
            pagination(PageQuery {
                limit: Some(MAX_LIMIT),
                ..PageQuery::default()
            })
            .is_ok()
        );
    }

    #[test]
    fn cursor_and_starting_after_are_the_same_thing_and_may_not_both_be_sent() {
        let error = pagination(PageQuery {
            cursor: Some("a".to_owned()),
            starting_after: Some("b".to_owned()),
            ..PageQuery::default()
        })
        .expect_err("must refuse");
        assert_eq!(error.code(), ErrorCode::ConflictingParameters);
    }

    #[test]
    fn starting_after_is_accepted_as_an_alias() {
        let page = pagination(PageQuery {
            starting_after: Some("x".to_owned()),
            ..PageQuery::default()
        })
        .expect("the alias is accepted");
        assert_eq!(page.raw_cursor.as_deref(), Some("x"));
    }

    #[test]
    fn a_cursor_round_trips() {
        let id = Uuid::now_v7();
        let cursor = Cursor::new(
            "created_at",
            Order::Desc,
            vec![serde_json::json!("2026-08-05T14:32:11.482Z")],
            id,
            "9f2c1a4e",
        );
        let encoded = cursor.encode(&key()).expect("encodes");
        assert!(encoded.contains('.'));
        assert_eq!(Cursor::decode(&encoded, &key()).expect("decodes"), cursor);
    }

    #[test]
    fn a_tampered_cursor_fails_loudly_rather_than_returning_page_one() {
        let encoded = Cursor::new("created_at", Order::Desc, vec![], Uuid::now_v7(), "0000")
            .encode(&key())
            .expect("encodes");
        let (payload, mac) = encoded.split_once('.').expect("two parts");

        // Forged payload, original MAC.
        let forged = Cursor::new("created_at", Order::Desc, vec![], Uuid::now_v7(), "ffff")
            .encode(&key())
            .expect("encodes");
        let forged_payload = forged.split('.').next().expect("payload");
        let error = Cursor::decode(&format!("{forged_payload}.{mac}"), &key())
            .expect_err("must refuse a forged cursor");
        assert_eq!(error.code(), ErrorCode::CursorInvalid);

        // Original payload, junk MAC.
        assert!(Cursor::decode(&format!("{payload}.AAAAAAAAAAAAAAAAAAAAAA"), &key()).is_err());
        // No separator at all.
        assert!(Cursor::decode("nonsense", &key()).is_err());
    }

    #[test]
    fn a_cursor_from_another_instance_is_refused() {
        let encoded = Cursor::new("created_at", Order::Desc, vec![], Uuid::now_v7(), "0000")
            .encode(&CursorKey::from_bytes([1u8; 32]))
            .expect("encodes");
        assert!(Cursor::decode(&encoded, &key()).is_err());
    }

    #[test]
    fn changing_the_sort_or_the_filters_mid_pagination_is_a_mismatch() {
        let cursor = Cursor::new(
            "created_at",
            Order::Desc,
            vec![],
            Uuid::now_v7(),
            "9f2c1a4e",
        );
        assert!(
            cursor
                .assert_matches("created_at", Order::Desc, "9f2c1a4e")
                .is_ok()
        );

        assert_eq!(
            cursor
                .assert_matches("updated_at", Order::Desc, "9f2c1a4e")
                .expect_err("sort changed")
                .code(),
            ErrorCode::CursorMismatch
        );
        assert_eq!(
            cursor
                .assert_matches("created_at", Order::Asc, "9f2c1a4e")
                .expect_err("order changed")
                .code(),
            ErrorCode::CursorMismatch
        );
        assert_eq!(
            cursor
                .assert_matches("created_at", Order::Desc, "deadbeef")
                .expect_err("filters changed")
                .code(),
            ErrorCode::CursorMismatch
        );
    }

    #[test]
    fn a_sort_key_must_be_one_the_endpoint_accepts() {
        let page = pagination(PageQuery {
            sort: Some("name".to_owned()),
            ..PageQuery::default()
        })
        .expect("valid");
        assert_eq!(
            page.sort_key(&["created_at", "name"], "created_at")
                .expect("accepted"),
            "name"
        );

        let page = pagination(PageQuery {
            sort: Some("secret_column".to_owned()),
            ..PageQuery::default()
        })
        .expect("valid");
        let error = page
            .sort_key(&["created_at", "name"], "created_at")
            .expect_err("must refuse");
        assert_eq!(error.code(), ErrorCode::InvalidEnumValue);
        assert!(error.to_string().contains("created_at, name"));
    }

    #[test]
    fn no_sort_parameter_uses_the_endpoint_default() {
        let page = pagination(PageQuery::default()).expect("valid");
        assert_eq!(
            page.sort_key(&["created_at"], "created_at")
                .expect("default"),
            "created_at"
        );
    }

    #[test]
    fn a_full_page_produces_a_cursor_and_a_short_page_does_not() {
        let page = pagination(PageQuery {
            limit: Some(2),
            ..PageQuery::default()
        })
        .expect("valid");

        let anchor = |row: &(Uuid, i64)| (vec![serde_json::json!(row.1)], row.0);

        // Three rows for a limit of two: the third is the has_more probe.
        let rows = vec![
            (Uuid::now_v7(), 3_i64),
            (Uuid::now_v7(), 2),
            (Uuid::now_v7(), 1),
        ];
        let full = page
            .into_page(rows, "created_at", "9f2c1a4e", anchor)
            .expect("builds");
        assert_eq!(full.data.len(), 2, "the probe row is never returned");
        assert!(full.has_more);
        assert!(full.next_cursor.is_some());
        assert_eq!(full.object, "list");

        let short = page
            .into_page(
                vec![(Uuid::now_v7(), 1_i64)],
                "created_at",
                "9f2c1a4e",
                anchor,
            )
            .expect("builds");
        assert!(!short.has_more);
        assert!(
            short.next_cursor.is_none(),
            "next_cursor is null exactly when has_more is false"
        );
    }

    #[test]
    fn the_cursor_of_a_full_page_anchors_on_its_last_row() {
        let page = pagination(PageQuery {
            limit: Some(1),
            ..PageQuery::default()
        })
        .expect("valid");
        let last_returned = Uuid::now_v7();
        let rows = vec![(last_returned, 9_i64), (Uuid::now_v7(), 8)];
        let response = page
            .into_page(rows, "created_at", "abc", |row| {
                (vec![serde_json::json!(row.1)], row.0)
            })
            .expect("builds");
        let encoded = response.next_cursor.expect("a cursor");
        let cursor = Cursor::decode(&encoded, &key()).expect("decodes");
        assert_eq!(cursor.id, last_returned);
        assert_eq!(cursor.keys, vec![serde_json::json!(9)]);
    }

    #[test]
    fn an_empty_page_is_well_formed() {
        let response = ListResponse::<u8>::empty();
        assert_eq!(response.object, "list");
        assert!(!response.has_more);
        assert!(response.data.is_empty());
    }

    #[test]
    fn filter_fingerprints_ignore_parameter_order() {
        assert_eq!(
            filter_fingerprint(&[("status", "active"), ("owner", "x")]),
            filter_fingerprint(&[("owner", "x"), ("status", "active")])
        );
        assert_ne!(
            filter_fingerprint(&[("status", "active")]),
            filter_fingerprint(&[("status", "paused")])
        );
        assert_eq!(filter_fingerprint(&[]).len(), 8);
    }

    #[test]
    fn the_keyset_operator_follows_the_direction() {
        assert_eq!(Order::Desc.keyset_operator(), "<");
        assert_eq!(Order::Asc.keyset_operator(), ">");
    }

    #[test]
    fn derived_subkeys_differ_by_label_and_are_stable() {
        let first = hkdf_sha256(b"master", b"outhey/v1/cursor");
        let second = hkdf_sha256(b"master", b"outhey/v1/cursor");
        let other = hkdf_sha256(b"master", b"outhey/v1/unsub-hmac");
        assert_eq!(first, second, "derivation must be deterministic");
        assert_ne!(
            first, other,
            "one label per purpose: a cursor MAC must never be replayable as another token"
        );
    }

    #[test]
    fn the_cursor_key_never_prints_its_material() {
        let rendered = format!("{:?}", key());
        assert_eq!(rendered, "CursorKey([redacted])");
    }
}
