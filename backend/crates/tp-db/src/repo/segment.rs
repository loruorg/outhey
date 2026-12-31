//! Saved segments, and **the one filter language** every bulk verb speaks.
//!
//! design-api.md §4.11.4 defines a JSON filter tree; design-ux-flows.md §2.6.2
//! makes it binding: "the same filter vocabulary drives the grid, segments,
//! Discover, bulk-action scoping, the API and campaign lead selection. One
//! language, learned once." So the compiler lives here, once, and `lead.rs`,
//! the bulk verbs and `segment` all call it.
//!
//! # Why a compiler and not string interpolation
//!
//! Every operand becomes a bind parameter. A field name is resolved against a
//! closed table ([`resolve_field`]) and never reaches SQL as caller-supplied
//! text. Those two rules together are what make an operator-authored filter
//! tree safe to run: there is no path from a request body to a SQL token.
//!
//! # The stated bounds
//!
//! Depth ≤ 4 and ≤ 50 conditions, refused with a named error rather than
//! accepted and run slowly (design-api.md §4.11.4). A bound that is stated is
//! a bound an operator can design around; a query that ties up a connection is
//! not.
//!
//! # Placeholders
//!
//! Compilation emits `%%1%%`-style markers, and [`CompiledFilter::renumbered`]
//! turns them into `$n` once the caller knows how many parameters it has
//! already spent. That is what lets one compiled filter be spliced into the
//! grid query, the count query, the export query and the bulk-action query
//! without recompiling.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use sqlx::postgres::PgArguments;
use sqlx::query::{Query, QueryAs};
use sqlx::{Postgres, query, query_as};
use tp_domain::ids::{SegmentId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;

/// Maximum nesting depth of a filter tree.
pub const MAX_FILTER_DEPTH: usize = 4;
/// Maximum number of leaf conditions in a filter tree.
pub const MAX_FILTER_CONDITIONS: usize = 50;

// ─────────────────────────────────────────────────────────────────────────────
// Binds
// ─────────────────────────────────────────────────────────────────────────────

/// One bound parameter, in the small set of shapes this product's predicates
/// need.
///
/// Numbers and timestamps travel as text and are cast in SQL (`$n::numeric`,
/// `$n::timestamptz`). That is deliberate: a custom field holds a *string*, and
/// a filter that compares it numerically has to say so at the SQL level anyway.
/// One representation for both cases means one code path.
#[derive(Debug, Clone, PartialEq)]
pub enum Bind {
    /// A text value.
    Text(String),
    /// A text array, for `= any(...)`.
    TextList(Vec<String>),
    /// A boolean.
    Bool(bool),
    /// A uuid.
    Uuid(Uuid),
    /// A uuid array.
    UuidList(Vec<Uuid>),
    /// A timestamp.
    Time(DateTime<Utc>),
    /// A 64-bit integer.
    Int(i64),
    /// Raw bytes, for `bytea` comparisons (suppression hashes).
    Bytes(Vec<u8>),
    /// A `bytea` array.
    BytesList(Vec<Vec<u8>>),
}

/// Bind a compiled parameter list onto a `query_as`.
pub fn bind_query_as<'q, T>(
    mut statement: QueryAs<'q, Postgres, T, PgArguments>,
    binds: &[Bind],
) -> QueryAs<'q, Postgres, T, PgArguments> {
    for bind in binds {
        statement = match bind.clone() {
            Bind::Text(value) => statement.bind(value),
            Bind::TextList(value) => statement.bind(value),
            Bind::Bool(value) => statement.bind(value),
            Bind::Uuid(value) => statement.bind(value),
            Bind::UuidList(value) => statement.bind(value),
            Bind::Time(value) => statement.bind(value),
            Bind::Int(value) => statement.bind(value),
            Bind::Bytes(value) => statement.bind(value),
            Bind::BytesList(value) => statement.bind(value),
        };
    }
    statement
}

/// Bind a compiled parameter list onto a plain `query`.
pub fn bind_query<'q>(
    mut statement: Query<'q, Postgres, PgArguments>,
    binds: &[Bind],
) -> Query<'q, Postgres, PgArguments> {
    for bind in binds {
        statement = match bind.clone() {
            Bind::Text(value) => statement.bind(value),
            Bind::TextList(value) => statement.bind(value),
            Bind::Bool(value) => statement.bind(value),
            Bind::Uuid(value) => statement.bind(value),
            Bind::UuidList(value) => statement.bind(value),
            Bind::Time(value) => statement.bind(value),
            Bind::Int(value) => statement.bind(value),
            Bind::Bytes(value) => statement.bind(value),
            Bind::BytesList(value) => statement.bind(value),
        };
    }
    statement
}

// ─────────────────────────────────────────────────────────────────────────────
// The filter tree
// ─────────────────────────────────────────────────────────────────────────────

/// How a group combines its children.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupOp {
    /// All children must match.
    And,
    /// Any child must match.
    Or,
}

/// A leaf operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CondOp {
    /// Equal.
    Eq,
    /// Not equal.
    Neq,
    /// Member of a list.
    In,
    /// Not a member of a list.
    Nin,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Gte,
    /// Less than.
    Lt,
    /// Less than or equal.
    Lte,
    /// Earlier than (timestamps).
    Before,
    /// Later than (timestamps).
    After,
    /// Case-sensitive substring.
    Contains,
    /// Case-insensitive substring — the one the grid's text filters use.
    Icontains,
    /// Case-insensitive prefix.
    StartsWith,
    /// Null.
    IsNull,
    /// Not null.
    IsNotNull,
    /// Inclusive range, `value` is a two-element array.
    Between,
}

/// A node of the filter tree.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum FilterNode {
    /// A group of children.
    Group {
        /// How they combine.
        op: GroupOp,
        /// The children.
        conditions: Vec<FilterNode>,
    },
    /// One comparison.
    Condition {
        /// The field, resolved against [`resolve_field`].
        field: String,
        /// The operator.
        op: CondOp,
        /// The operand. Absent for `is_null` / `is_not_null`.
        #[serde(default)]
        value: Option<serde_json::Value>,
        /// Coerce a string-valued custom field for comparison.
        #[serde(default)]
        cast: Option<Cast>,
    },
}

/// How a string-valued custom field is coerced before comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cast {
    /// Compare numerically.
    Number,
    /// Compare as a timestamp.
    Date,
}

/// Why a filter tree was refused.
///
/// Every variant names the offending node, because "that filter is too
/// complex" without a location is an error the operator cannot act on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilterError {
    /// Deeper than [`MAX_FILTER_DEPTH`].
    #[error("the filter nests deeper than {MAX_FILTER_DEPTH} levels")]
    TooDeep,
    /// More than [`MAX_FILTER_CONDITIONS`] leaves.
    #[error("the filter has more than {MAX_FILTER_CONDITIONS} conditions")]
    TooManyConditions,
    /// A group with no children — almost always a UI bug, and silently
    /// matching everything would be the worst possible answer.
    #[error("a filter group has no conditions")]
    EmptyGroup,
    /// A field this product does not expose.
    #[error("`{0}` is not a filterable field")]
    UnknownField(String),
    /// An operator this field kind does not support.
    #[error("`{field}` does not support the `{op}` operator")]
    OperatorNotSupported {
        /// The field.
        field: String,
        /// The operator, as written on the wire.
        op: &'static str,
    },
    /// The operand does not fit the operator.
    #[error("the value for `{field}` is not usable: {detail}")]
    BadValue {
        /// The field.
        field: String,
        /// What was wrong.
        detail: String,
    },
}

impl FilterError {
    /// The JSON Pointer this error is reported at, for the problem document's
    /// `errors[]` array.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "every variant is reported at /filter today; the receiver keeps the \
                  pointer a property of the error so a future variant can move without \
                  changing a single call site"
    )]
    pub fn pointer(&self) -> String {
        "/filter".to_owned()
    }
}

/// What kind of column a filterable field is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Text.
    Text,
    /// Numeric.
    Number,
    /// Timestamp.
    Timestamp,
    /// Boolean.
    Bool,
    /// UUID.
    Uuid,
    /// A `uuid[]` column, compared by containment.
    UuidArray,
    /// A `custom` JSONB key, whose stored form is always a string.
    Custom,
}

/// A resolved field: the SQL expression and the kind that decides which
/// operators are legal.
#[derive(Debug, Clone)]
pub struct FieldSpec {
    /// The SQL expression, already qualified with the `l` alias.
    pub expression: String,
    /// The kind.
    pub kind: FieldKind,
}

/// The closed table of filterable fields.
///
/// A field that is not here is `UnknownField`, never interpolated. Extending
/// this table is the only way to add a filterable field, which is exactly the
/// property that makes the tree safe to accept from a request body.
#[must_use]
pub fn resolve_field(name: &str) -> Option<FieldSpec> {
    let text = |column: &str| FieldSpec {
        expression: format!("l.{column}"),
        kind: FieldKind::Text,
    };
    let number = |column: &str| FieldSpec {
        expression: format!("l.{column}"),
        kind: FieldKind::Number,
    };
    let time = |column: &str| FieldSpec {
        expression: format!("l.{column}"),
        kind: FieldKind::Timestamp,
    };
    let uuid = |column: &str| FieldSpec {
        expression: format!("l.{column}"),
        kind: FieldKind::Uuid,
    };

    if let Some(key) = name.strip_prefix("custom_fields.") {
        if !is_custom_field_key(key) {
            return None;
        }
        return Some(FieldSpec {
            // The key is validated against `custom_field_key_shape_chk`'s own
            // regex before it is embedded, and it is embedded as a quoted SQL
            // literal rather than an identifier.
            expression: format!("(l.custom ->> '{key}')"),
            kind: FieldKind::Custom,
        });
    }

    // `engagement.*` is the API's shape; the storage is a counter, so the
    // boolean form compares against zero.
    if let Some(metric) = name.strip_prefix("engagement.") {
        let column = match metric {
            "sent" => "sent_count",
            "opened" => "open_count",
            "clicked" => "click_count",
            "replied" => "reply_count",
            "bounced" => "bounce_count",
            _ => return None,
        };
        return Some(FieldSpec {
            expression: format!("(l.{column} > 0)"),
            kind: FieldKind::Bool,
        });
    }

    Some(match name {
        "email" => text("email_normalized"),
        "first_name"
        | "last_name"
        | "full_name"
        | "title"
        | "seniority"
        | "department"
        | "company_name"
        | "company_domain"
        | "website"
        | "industry"
        | "city"
        | "state"
        | "country"
        | "timezone_tz"
        | "timezone_source"
        | "phone"
        | "linkedin_url"
        | "source_kind"
        | "consent_basis"
        | "email_status"
        | "email_status_sub"
        | "email_status_source"
        | "delete_reason_code" => text(name),
        "employee_count"
        | "sent_count"
        | "open_count"
        | "click_count"
        | "reply_count"
        | "bounce_count"
        | "active_campaign_count" => number(name),
        "created_at"
        | "updated_at"
        | "last_contacted_at"
        | "first_contacted_at"
        | "last_engaged_at"
        | "email_checked_at"
        | "suppressed_at"
        | "sequence_paused_at"
        | "consent_obtained_at"
        | "consent_expires_at" => time(name),
        "label_id" | "owner_user_id" | "created_by_import_batch_id" | "id" => uuid(name),
        "list_ids" => FieldSpec {
            expression: "l.list_ids".to_owned(),
            kind: FieldKind::UuidArray,
        },
        "suppressed" => FieldSpec {
            expression: "(l.suppressed_at is not null)".to_owned(),
            kind: FieldKind::Bool,
        },
        "paused" => FieldSpec {
            expression: "(l.sequence_paused_at is not null)".to_owned(),
            kind: FieldKind::Bool,
        },
        "in_campaign" => FieldSpec {
            expression: "(l.active_campaign_count > 0)".to_owned(),
            kind: FieldKind::Bool,
        },
        _ => return None,
    })
}

/// `custom_field_key_shape_chk`, in Rust.
#[must_use]
pub fn is_custom_field_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// A filter tree compiled to a SQL fragment and its parameters.
///
/// `PartialEq` is derived so the compiler's tests can assert on a whole
/// `Result<CompiledFilter, FilterError>` in one `assert_eq!`; `Bind` and
/// `FilterError` already carry it.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledFilter {
    sql: String,
    binds: Vec<Bind>,
    /// How many leaf conditions it carries. Reported so a `422` can say how
    /// far over the bound the caller went.
    pub conditions: usize,
    /// How deep it nests.
    pub depth: usize,
}

impl CompiledFilter {
    /// The fragment with its markers replaced by `$n`, numbered after
    /// `already_bound` existing parameters, and the parameters in order.
    #[must_use]
    pub fn renumbered(&self, already_bound: usize) -> (String, Vec<Bind>) {
        let mut sql = self.sql.clone();
        // High indices first, so `%%1%%` never rewrites the head of `%%10%%`.
        for index in (1..=self.binds.len()).rev() {
            sql = sql.replace(
                &format!("%%{index}%%"),
                &format!("${}", already_bound + index),
            );
        }
        (sql, self.binds.clone())
    }

    /// The parameter count, for a caller splicing several fragments.
    #[must_use]
    pub fn bind_count(&self) -> usize {
        self.binds.len()
    }
}

/// Compile a filter tree.
pub fn compile(root: &FilterNode) -> Result<CompiledFilter, FilterError> {
    let mut binds = Vec::new();
    let mut conditions = 0_usize;
    let sql = compile_node(root, 1, &mut binds, &mut conditions)?;
    if conditions > MAX_FILTER_CONDITIONS {
        return Err(FilterError::TooManyConditions);
    }
    Ok(CompiledFilter {
        sql,
        binds,
        conditions,
        depth: depth_of(root),
    })
}

fn depth_of(node: &FilterNode) -> usize {
    match node {
        FilterNode::Condition { .. } => 1,
        FilterNode::Group { conditions, .. } => {
            1 + conditions.iter().map(depth_of).max().unwrap_or(0)
        }
    }
}

fn compile_node(
    node: &FilterNode,
    depth: usize,
    binds: &mut Vec<Bind>,
    conditions: &mut usize,
) -> Result<String, FilterError> {
    if depth > MAX_FILTER_DEPTH {
        return Err(FilterError::TooDeep);
    }
    match node {
        FilterNode::Group {
            op,
            conditions: children,
        } => {
            if children.is_empty() {
                return Err(FilterError::EmptyGroup);
            }
            let joiner = match op {
                GroupOp::And => " and ",
                GroupOp::Or => " or ",
            };
            let parts = children
                .iter()
                .map(|child| compile_node(child, depth + 1, binds, conditions))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!("({})", parts.join(joiner)))
        }
        FilterNode::Condition {
            field,
            op,
            value,
            cast,
        } => {
            *conditions += 1;
            if *conditions > MAX_FILTER_CONDITIONS {
                return Err(FilterError::TooManyConditions);
            }
            compile_condition(field, *op, value.as_ref(), *cast, binds)
        }
    }
}

/// The wire spelling of an operator, for error messages.
const fn op_name(op: CondOp) -> &'static str {
    match op {
        CondOp::Eq => "eq",
        CondOp::Neq => "neq",
        CondOp::In => "in",
        CondOp::Nin => "nin",
        CondOp::Gt => "gt",
        CondOp::Gte => "gte",
        CondOp::Lt => "lt",
        CondOp::Lte => "lte",
        CondOp::Before => "before",
        CondOp::After => "after",
        CondOp::Contains => "contains",
        CondOp::Icontains => "icontains",
        CondOp::StartsWith => "starts_with",
        CondOp::IsNull => "is_null",
        CondOp::IsNotNull => "is_not_null",
        CondOp::Between => "between",
    }
}

fn marker(binds: &mut Vec<Bind>, bind: Bind) -> String {
    binds.push(bind);
    format!("%%{}%%", binds.len())
}

#[allow(
    clippy::too_many_lines,
    reason = "one exhaustive match from (field kind, operator) to SQL; splitting it \
              would scatter the operator table across helpers and make the \
              field-kind/operator matrix harder to audit than it is to read"
)]
fn compile_condition(
    field: &str,
    op: CondOp,
    value: Option<&serde_json::Value>,
    cast: Option<Cast>,
    binds: &mut Vec<Bind>,
) -> Result<String, FilterError> {
    let spec = resolve_field(field).ok_or_else(|| FilterError::UnknownField(field.to_owned()))?;
    let unsupported = || FilterError::OperatorNotSupported {
        field: field.to_owned(),
        op: op_name(op),
    };
    let bad = |detail: &str| FilterError::BadValue {
        field: field.to_owned(),
        detail: detail.to_owned(),
    };

    // Null checks are legal on every kind and need no operand.
    match op {
        CondOp::IsNull => {
            // Every field kind, custom fields included, renders the same way.
            return Ok(format!("({} is null)", spec.expression));
        }
        CondOp::IsNotNull => return Ok(format!("({} is not null)", spec.expression)),
        _ => {}
    }

    let value = value.ok_or_else(|| bad("the operator needs a value"))?;

    // The comparable expression, and the SQL cast a bound parameter needs to
    // sit next to it.
    let (lhs, param_cast) = match (spec.kind, cast) {
        (FieldKind::Custom, Some(Cast::Number)) => (
            // A value that does not cast is excluded, not an error
            // (design-api.md §4.11.4). The guard is the regex, not an
            // exception handler.
            format!(
                "(case when {expr} ~ '^-?[0-9]+(\\.[0-9]+)?$' then ({expr})::numeric end)",
                expr = spec.expression
            ),
            "::numeric",
        ),
        (FieldKind::Custom, Some(Cast::Date)) => (
            format!(
                "(case when {expr} ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}' \
                  then ({expr})::timestamptz end)",
                expr = spec.expression
            ),
            "::timestamptz",
        ),
        (FieldKind::Custom, None) => (spec.expression.clone(), "::text"),
        (FieldKind::Number, _) => (spec.expression.clone(), "::numeric"),
        (FieldKind::Timestamp, _) => (spec.expression.clone(), "::timestamptz"),
        (FieldKind::Uuid, _) => (spec.expression.clone(), "::uuid"),
        (FieldKind::Bool | FieldKind::Text | FieldKind::UuidArray, _) => {
            (spec.expression.clone(), "::text")
        }
    };

    let as_text = |value: &serde_json::Value| -> Option<String> {
        match value {
            serde_json::Value::String(text) => Some(text.clone()),
            serde_json::Value::Number(number) => Some(number.to_string()),
            serde_json::Value::Bool(flag) => Some(flag.to_string()),
            _ => None,
        }
    };

    match spec.kind {
        FieldKind::Bool => {
            let flag = value
                .as_bool()
                .ok_or_else(|| bad("expected true or false"))?;
            match op {
                CondOp::Eq => {
                    let slot = marker(binds, Bind::Bool(flag));
                    Ok(format!("({lhs} = {slot})"))
                }
                CondOp::Neq => {
                    let slot = marker(binds, Bind::Bool(flag));
                    Ok(format!("({lhs} is distinct from {slot})"))
                }
                _ => Err(unsupported()),
            }
        }
        FieldKind::UuidArray => match op {
            CondOp::Eq | CondOp::Contains => {
                let raw = value.as_str().ok_or_else(|| bad("expected a uuid"))?;
                let id = Uuid::parse_str(raw).map_err(|_| bad("expected a uuid"))?;
                let slot = marker(binds, Bind::UuidList(vec![id]));
                Ok(format!("({} @> {slot})", spec.expression))
            }
            CondOp::In => {
                let ids = uuid_list(value, &bad)?;
                let slot = marker(binds, Bind::UuidList(ids));
                Ok(format!("({} && {slot})", spec.expression))
            }
            CondOp::Nin => {
                let ids = uuid_list(value, &bad)?;
                let slot = marker(binds, Bind::UuidList(ids));
                Ok(format!("(not ({} && {slot}))", spec.expression))
            }
            _ => Err(unsupported()),
        },
        FieldKind::Uuid => match op {
            CondOp::Eq | CondOp::Neq => {
                let raw = value.as_str().ok_or_else(|| bad("expected a uuid"))?;
                let id = Uuid::parse_str(raw).map_err(|_| bad("expected a uuid"))?;
                let slot = marker(binds, Bind::Uuid(id));
                Ok(if op == CondOp::Eq {
                    format!("({lhs} = {slot})")
                } else {
                    format!("({lhs} is distinct from {slot})")
                })
            }
            CondOp::In | CondOp::Nin => {
                let ids = uuid_list(value, &bad)?;
                let slot = marker(binds, Bind::UuidList(ids));
                Ok(if op == CondOp::In {
                    format!("({lhs} = any({slot}))")
                } else {
                    format!("({lhs} <> all({slot}) or {lhs} is null)")
                })
            }
            _ => Err(unsupported()),
        },
        _ => {
            // Text, number, timestamp and cast custom fields all share one
            // shape: a scalar comparison, a list membership, or a substring.
            match op {
                CondOp::Eq
                | CondOp::Neq
                | CondOp::Gt
                | CondOp::Gte
                | CondOp::Lt
                | CondOp::Lte
                | CondOp::Before
                | CondOp::After => {
                    let text = as_text(value).ok_or_else(|| bad("expected a scalar value"))?;
                    let slot = marker(binds, Bind::Text(text));
                    let operator = match op {
                        CondOp::Eq => "=",
                        CondOp::Neq => "is distinct from",
                        CondOp::Gt | CondOp::After => ">",
                        CondOp::Gte => ">=",
                        CondOp::Lt | CondOp::Before => "<",
                        _ => "<=",
                    };
                    Ok(format!("({lhs} {operator} {slot}{param_cast})"))
                }
                CondOp::In | CondOp::Nin => {
                    let items = value.as_array().ok_or_else(|| bad("expected an array"))?;
                    if items.is_empty() {
                        return Err(bad("an empty list matches nothing; omit the condition"));
                    }
                    let values = items
                        .iter()
                        .map(|item| as_text(item).ok_or_else(|| bad("expected scalar values")))
                        .collect::<Result<Vec<_>, _>>()?;
                    let slot = marker(binds, Bind::TextList(values));
                    let cast_array = format!("{slot}::text[]{}", array_cast(param_cast));
                    Ok(if op == CondOp::In {
                        format!("({lhs} = any({cast_array}))")
                    } else {
                        format!("({lhs} <> all({cast_array}) or {lhs} is null)")
                    })
                }
                CondOp::Between => {
                    let items = value
                        .as_array()
                        .ok_or_else(|| bad("expected [low, high]"))?;
                    let (Some(low), Some(high)) = (items.first(), items.get(1)) else {
                        return Err(bad("expected [low, high]"));
                    };
                    let low = as_text(low).ok_or_else(|| bad("expected scalar bounds"))?;
                    let high = as_text(high).ok_or_else(|| bad("expected scalar bounds"))?;
                    let low_slot = marker(binds, Bind::Text(low));
                    let high_slot = marker(binds, Bind::Text(high));
                    Ok(format!(
                        "({lhs} between {low_slot}{param_cast} and {high_slot}{param_cast})"
                    ))
                }
                CondOp::Contains | CondOp::Icontains | CondOp::StartsWith => {
                    if !matches!(spec.kind, FieldKind::Text | FieldKind::Custom) {
                        return Err(unsupported());
                    }
                    let text = value.as_str().ok_or_else(|| bad("expected a string"))?;
                    let pattern = match op {
                        CondOp::StartsWith => format!("{}%", escape_like(text)),
                        _ => format!("%{}%", escape_like(text)),
                    };
                    let slot = marker(binds, Bind::Text(pattern));
                    Ok(if op == CondOp::Contains {
                        format!("({lhs} like {slot})")
                    } else {
                        // `ilike` is what the trigram index serves; a
                        // `lower(col) like` would need its own expression index.
                        format!("({lhs} ilike {slot})")
                    })
                }
                CondOp::IsNull | CondOp::IsNotNull => unreachable_null(),
            }
        }
    }
}

/// The null operators return before this point; this keeps the match total
/// without a `panic!` the workspace lints would refuse.
fn unreachable_null() -> Result<String, FilterError> {
    Err(FilterError::BadValue {
        field: String::new(),
        detail: "null operators are handled before this point".to_owned(),
    })
}

/// The element cast for an array comparison: `::numeric[]` and friends.
fn array_cast(param_cast: &str) -> String {
    match param_cast {
        "::numeric" => "::numeric[]".to_owned(),
        "::timestamptz" => "::timestamptz[]".to_owned(),
        "::uuid" => "::uuid[]".to_owned(),
        _ => String::new(),
    }
}

fn uuid_list<F>(value: &serde_json::Value, bad: &F) -> Result<Vec<Uuid>, FilterError>
where
    F: Fn(&str) -> FilterError,
{
    let items = value.as_array().ok_or_else(|| bad("expected an array"))?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .and_then(|raw| Uuid::parse_str(raw).ok())
                .ok_or_else(|| bad("expected uuids"))
        })
        .collect()
}

/// Escape the `LIKE` metacharacters so a search for `50%` is a search for
/// `50%` and not a wildcard.
#[must_use]
pub fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

// ─────────────────────────────────────────────────────────────────────────────
// The `segment` aggregate
// ─────────────────────────────────────────────────────────────────────────────

/// A saved filter.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SegmentRow {
    /// Primary key.
    pub id: SegmentId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Display name, unique per workspace and entity.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// `lead` or `deal`.
    pub entity: String,
    /// The filter tree, as stored.
    pub filter: serde_json::Value,
    /// `private` or `workspace`.
    pub visibility: String,
    /// Last computed count.
    pub cached_count: Option<i64>,
    /// Whether that count is an estimate.
    pub count_is_estimate: bool,
    /// How it was obtained.
    pub count_source: Option<String>,
    /// When.
    pub counted_at: Option<DateTime<Utc>>,
    /// Who created it.
    pub created_by_user_id: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! segment_columns {
    () => {
        "id, workspace_id, name, description, entity, filter, visibility, cached_count, \
         count_is_estimate, count_source, counted_at, created_by_user_id, created_at, updated_at"
    };
}

/// Create a segment.
pub async fn create(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SegmentId,
    name: &str,
    description: Option<&str>,
    filter: &serde_json::Value,
    visibility: &str,
    created_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<SegmentRow, DbError> {
    query_as::<_, SegmentRow>(concat!(
        "insert into segment (id, workspace_id, name, description, entity, filter, visibility, \
             created_by_user_id, created_at, updated_at) \
         values ($1, $2, $3, $4, 'lead', $5, $6, $7, $8, $8) returning ",
        segment_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(name)
    .bind(description)
    .bind(filter)
    .bind(visibility)
    .bind(created_by.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One segment.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SegmentId,
) -> Result<Option<SegmentRow>, DbError> {
    query_as::<_, SegmentRow>(concat!(
        "select ",
        segment_columns!(),
        " from segment where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of live segments, newest change first.
///
/// Keyset, not `OFFSET`: `after` is the `(updated_at, id)` of the last row of
/// the previous page and the pair is a total order because `id` breaks every
/// tie.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    after: Option<(DateTime<Utc>, SegmentId)>,
    limit: i64,
) -> Result<Vec<SegmentRow>, DbError> {
    let (after_time, after_id) = match after {
        Some((time, id)) => (Some(time), Some(id.as_uuid())),
        None => (None, None),
    };
    query_as::<_, SegmentRow>(concat!(
        "select ",
        segment_columns!(),
        " from segment \
          where workspace_id = $1 and entity = 'lead' and deleted_at is null \
            and ($2::timestamptz is null or (updated_at, id) < ($2, $3)) \
          order by updated_at desc, id desc limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(after_time)
    .bind(after_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// A **real** count of the leads a filter matches, stopped at a bound.
///
/// # Why this and not an estimate
///
/// A preview count is the number an operator reads immediately before doing
/// something to those leads — adding them to a campaign, deleting them,
/// exporting them. The planner's row estimate is fine for "how big is this
/// table roughly" and is not fine here: it can be off by an order of magnitude
/// on a selective predicate over `custom`, and an operator has no way to tell
/// which of the two they are looking at.
///
/// So this counts rows. The bound is what keeps that affordable: the inner
/// query stops after `limit` matches, so the work is `O(limit)` no matter how
/// large the workspace is, and the answer comes back with
/// [`BoundedCount::at_least`] set when it was truncated. "At least 50,000" is a
/// true statement. "≈ 61,400" from the planner, presented as a count, is not.
pub async fn count_bounded(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: Option<&CompiledFilter>,
    limit: i64,
) -> Result<BoundedCount, DbError> {
    let limit = limit.clamp(1, 1_000_000);
    // $1 is the workspace; the filter's own parameters follow it.
    let (fragment, binds) = match filter {
        Some(compiled) => compiled.renumbered(1),
        None => ("true".to_owned(), Vec::new()),
    };
    let limit_slot = binds.len() + 2;
    let sql = format!(
        "select count(*) from ( \
             select 1 from lead as l \
              where l.workspace_id = $1 and l.deleted_at is null and ({fragment}) \
              limit ${limit_slot} \
         ) as matched"
    );
    let statement = query_as::<_, (i64,)>(sqlx::AssertSqlSafe(sql)).bind(workspace.as_uuid());
    let (value,) = bind_query_as(statement, &binds)
        .bind(limit)
        .fetch_one(conn)
        .await?;
    Ok(BoundedCount {
        value,
        at_least: value >= limit,
    })
}

/// The default ceiling for [`count_bounded`].
///
/// Matches the grid's exact-count threshold so the two surfaces agree about
/// where "a number" stops and "at least a number" starts.
pub const PREVIEW_COUNT_LIMIT: i64 = 50_000;

/// A counted number and whether the count ran out of budget before the rows ran
/// out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedCount {
    /// Rows counted. Exactly the number of matches when `at_least` is false.
    pub value: i64,
    /// `true` when the count hit its ceiling, so the real total is `value` or
    /// more. Never "approximately `value`" — this number is a floor, and a
    /// floor is a fact.
    pub at_least: bool,
}

impl BoundedCount {
    /// The label that travels with the number, for a response body that must
    /// not let a client render a floor as a total.
    ///
    /// **Not a `segment.count_source` value.** That column's check constraint
    /// (`segment_count_source_chk`) admits only `exact`, `planner_estimate` and
    /// `hll`, and none of those means "a real count stopped at a bound". See
    /// [`Self::storable_source`] for what may be persisted.
    #[must_use]
    pub const fn source(&self) -> &'static str {
        if self.at_least {
            "bounded_floor"
        } else {
            "exact"
        }
    }

    /// The value `set_count` may store, or `None` when the schema has no honest
    /// word for this count.
    ///
    /// A truncated count is deliberately **not** cached: writing it as `exact`
    /// would understate the segment forever, and writing it as
    /// `planner_estimate` would claim a provenance it does not have. So a
    /// segment above the bound keeps a stale-or-absent cached count and reports
    /// its floor live, which is the only one of the three that is true.
    #[must_use]
    pub const fn storable_source(&self) -> Option<&'static str> {
        if self.at_least { None } else { Some("exact") }
    }
}

/// Rename a segment or replace its filter.
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SegmentId,
    name: Option<&str>,
    description: Option<&str>,
    filter: Option<&serde_json::Value>,
    now: DateTime<Utc>,
) -> Result<Option<SegmentRow>, DbError> {
    query_as::<_, SegmentRow>(concat!(
        "update segment set name = coalesce($3, name), description = coalesce($4, description), \
                filter = coalesce($5, filter), \
                cached_count = case when $5 is null then cached_count end, \
                counted_at = case when $5 is null then counted_at end, \
                updated_at = $6 \
          where workspace_id = $1 and id = $2 and deleted_at is null returning ",
        segment_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(name)
    .bind(description)
    .bind(filter)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Soft-delete a segment.
pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SegmentId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = query(
        "update segment set deleted_at = $3, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Record a refreshed count, with the honest label for how it was obtained.
pub async fn set_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SegmentId,
    count: i64,
    source: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    query(
        "update segment set cached_count = $3, count_source = $4, \
                count_is_estimate = ($4 <> 'exact'), counted_at = $5, \
                count_trailing_avg = case \
                    when count_trailing_avg is null then $3::double precision \
                    else count_trailing_avg * 0.7 + $3::double precision * 0.3 end \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(count)
    .bind(source)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(json: serde_json::Value) -> FilterNode {
        serde_json::from_value(json).expect("a filter tree")
    }

    #[test]
    fn the_documented_example_compiles() {
        let node = tree(serde_json::json!({
            "op": "and",
            "conditions": [
                { "field": "email_status", "op": "in", "value": ["valid", "catch_all"] },
                { "op": "or", "conditions": [
                    { "field": "custom_fields.icp_score", "op": "gte", "value": 70, "cast": "number" },
                    { "field": "title", "op": "icontains", "value": "growth" } ] },
                { "field": "engagement.replied", "op": "eq", "value": false },
                { "field": "last_contacted_at", "op": "before", "value": "2026-06-01T00:00:00Z" }
            ]
        }));
        let compiled = compile(&node).expect("compiles");
        // Five *leaf* conditions, not four entries: the second entry is an
        // `or` group holding two of them, and `conditions` counts leaves
        // because that is what MAX_FILTER_CONDITIONS bounds.
        assert_eq!(compiled.conditions, 5);
        let (sql, binds) = compiled.renumbered(1);
        assert_eq!(binds.len(), 5);
        assert!(sql.contains("$2"), "{sql}");
        assert!(sql.contains("$5"), "{sql}");
        assert!(!sql.contains("%%"), "every marker is replaced: {sql}");
        assert!(sql.contains("l.email_status = any"), "{sql}");
        assert!(sql.contains("::numeric"), "{sql}");
        assert!(sql.contains("ilike"), "{sql}");
    }

    #[test]
    fn renumbering_does_not_confuse_marker_1_with_marker_10() {
        let conditions: Vec<serde_json::Value> = (0..12)
            .map(|index| {
                serde_json::json!({ "field": "title", "op": "eq", "value": format!("t{index}") })
            })
            .collect();
        let node = tree(serde_json::json!({ "op": "and", "conditions": conditions }));
        let compiled = compile(&node).expect("compiles");
        let (sql, binds) = compiled.renumbered(0);
        assert_eq!(binds.len(), 12);
        assert!(sql.contains("$10"), "{sql}");
        assert!(!sql.contains("%%"), "{sql}");
        // `$1` must appear exactly once and never as the head of
        // `$10`/`$11`/`$12`. The rendered form is `$N::text`, so the marker is
        // matched with its cast rather than with a closing paren that never
        // directly follows it.
        assert_eq!(sql.matches("$1::text").count(), 1, "{sql}");
        assert_eq!(sql.matches("$10::text").count(), 1, "{sql}");
    }

    #[test]
    fn an_unknown_field_is_named_not_interpolated() {
        let node = tree(serde_json::json!({
            "field": "'; drop table lead; --", "op": "eq", "value": "x"
        }));
        assert_eq!(
            compile(&node),
            Err(FilterError::UnknownField(
                "'; drop table lead; --".to_owned()
            ))
        );
    }

    #[test]
    fn a_custom_field_key_is_validated_against_the_schemas_own_shape() {
        assert!(resolve_field("custom_fields.icp_score").is_some());
        assert!(resolve_field("custom_fields.Bad-Key").is_none());
        assert!(resolve_field("custom_fields.').is_null--").is_none());
        assert!(resolve_field("custom_fields.").is_none());
    }

    #[test]
    fn the_stated_bounds_are_enforced() {
        let mut node = serde_json::json!({ "field": "title", "op": "eq", "value": "x" });
        for _ in 0..MAX_FILTER_DEPTH {
            node = serde_json::json!({ "op": "and", "conditions": [node] });
        }
        assert_eq!(compile(&tree(node)), Err(FilterError::TooDeep));

        let conditions: Vec<serde_json::Value> = (0..=MAX_FILTER_CONDITIONS)
            .map(|_| serde_json::json!({ "field": "title", "op": "eq", "value": "x" }))
            .collect();
        assert_eq!(
            compile(&tree(
                serde_json::json!({ "op": "and", "conditions": conditions })
            )),
            Err(FilterError::TooManyConditions)
        );
    }

    #[test]
    fn an_empty_group_is_refused_rather_than_matching_everything() {
        let node = tree(serde_json::json!({ "op": "and", "conditions": [] }));
        assert_eq!(compile(&node), Err(FilterError::EmptyGroup));
    }

    #[test]
    fn like_metacharacters_in_a_search_term_are_escaped() {
        let node = tree(serde_json::json!({
            "field": "company_name", "op": "icontains", "value": "50%_off"
        }));
        let compiled = compile(&node).expect("compiles");
        assert_eq!(compiled.binds, vec![Bind::Text("%50\\%\\_off%".to_owned())]);
    }

    #[test]
    fn an_operator_a_field_cannot_serve_is_refused_by_name() {
        let node = tree(serde_json::json!({
            "field": "created_at", "op": "icontains", "value": "2026"
        }));
        assert_eq!(
            compile(&node),
            Err(FilterError::OperatorNotSupported {
                field: "created_at".to_owned(),
                op: "icontains",
            })
        );
    }

    #[test]
    fn an_empty_in_list_is_refused_because_it_silently_matches_nothing() {
        let node = tree(serde_json::json!({
            "field": "email_status", "op": "in", "value": []
        }));
        assert!(matches!(compile(&node), Err(FilterError::BadValue { .. })));
    }

    #[test]
    fn a_null_check_needs_no_operand() {
        let node = tree(serde_json::json!({ "field": "company_domain", "op": "is_null" }));
        let compiled = compile(&node).expect("compiles");
        assert_eq!(compiled.bind_count(), 0);
        let (sql, _) = compiled.renumbered(0);
        assert_eq!(sql, "(l.company_domain is null)");
    }

    #[test]
    fn list_membership_uses_the_array_overlap_operator_the_gin_index_serves() {
        let node = tree(serde_json::json!({
            "field": "list_ids", "op": "in",
            "value": ["0192f4c2-0000-7000-8000-000000000001"]
        }));
        let compiled = compile(&node).expect("compiles");
        let (sql, _) = compiled.renumbered(0);
        assert!(sql.contains("l.list_ids && $1"), "{sql}");
    }
}
