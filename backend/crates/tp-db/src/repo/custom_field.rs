//! Custom field **definitions**. The values live in `lead.custom`.
//!
//! # One representation, not two
//!
//! A custom field's value is a string inside the lead's `custom` JSONB column
//! and nowhere else (`0093_lead_label_custom_field.sql`, and
//! `segment::resolve_field` compiles `custom_fields.k` to `l.custom ->> 'k'`).
//! This module declares what those keys *mean* — a label, a type, the option
//! set for a `select` — and never stores a second copy of a value. That is
//! deliberate: the moment a typed value lives in its own table as well, an
//! unmapped CSV column becomes lossy and the filter compiler has two places to
//! look.
//!
//! So there is no `set_value` here. Values are written through
//! [`crate::repo::lead`] with the rest of the lead, in the same statement, and
//! the only value-shaped thing this module does is answer questions *about*
//! stored values: does every one of them cast to a new type
//! ([`uncastable_sample`]), and remove them all when a definition is deleted
//! with `purge_values` ([`purge_values`]).
//!
//! # `key` is immutable
//!
//! The column comment says why: renaming it would orphan every stored value and
//! every prompt template that references it. [`update`] therefore takes a label,
//! an option set, a type and an archive flag — never a key.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, query, query_as};
use tp_domain::ids::{CustomFieldId, WorkspaceId};

use crate::error::DbError;

/// The declared types, exactly as `custom_field_type_chk` spells them.
pub const FIELD_TYPES: &[&str] = &[
    "text", "number", "date", "boolean", "select", "url", "email",
];

/// A custom field definition.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CustomFieldRow {
    /// Primary key.
    pub id: CustomFieldId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The JSONB key inside `lead.custom`. Immutable.
    pub key: String,
    /// Display label.
    pub label: String,
    /// One of [`FIELD_TYPES`].
    pub field_type: String,
    /// `manual` | `provider` | `ai` | `formula` | `lookup`.
    pub kind: String,
    /// The option set, for `select`. Always a JSON array.
    pub options: serde_json::Value,
    /// The value applied when nothing is supplied.
    pub default_value: Option<String>,
    /// An import may never overwrite a protected field.
    pub is_protected: bool,
    /// When it was archived, if it was. Archived definitions keep their key
    /// reserved so a restore cannot resurrect the wrong data.
    pub archived_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! custom_field_columns {
    () => {
        "id, workspace_id, key, label, field_type, kind, options, default_value, is_protected, \
         archived_at, created_at, updated_at"
    };
}

/// Declare a custom field.
pub async fn create(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CustomFieldId,
    key: &str,
    label: &str,
    field_type: &str,
    options: &serde_json::Value,
    default_value: Option<&str>,
    now: DateTime<Utc>,
) -> Result<CustomFieldRow, DbError> {
    query_as::<_, CustomFieldRow>(concat!(
        "insert into custom_field (id, workspace_id, key, label, field_type, kind, options, \
             default_value, created_at, updated_at) \
         values ($1, $2, $3, $4, $5, 'manual', $6, $7, $8, $8) returning ",
        custom_field_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(key)
    .bind(label)
    .bind(field_type)
    .bind(options)
    .bind(default_value)
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One definition.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CustomFieldId,
) -> Result<Option<CustomFieldRow>, DbError> {
    query_as::<_, CustomFieldRow>(concat!(
        "select ",
        custom_field_columns!(),
        " from custom_field where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The definition behind a `custom_fields.<key>` filter term.
pub async fn find_by_key(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    key: &str,
) -> Result<Option<CustomFieldRow>, DbError> {
    query_as::<_, CustomFieldRow>(concat!(
        "select ",
        custom_field_columns!(),
        " from custom_field where workspace_id = $1 and key = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(key)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of definitions, keyset-ordered by `key`.
///
/// `key` is unique per workspace (`custom_field_key_uidx`), so `(key, id)` is a
/// total order and the anchor never skips or repeats a row. `after` is the last
/// key of the previous page.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    include_archived: bool,
    after: Option<&str>,
    limit: i64,
) -> Result<Vec<CustomFieldRow>, DbError> {
    query_as::<_, CustomFieldRow>(concat!(
        "select ",
        custom_field_columns!(),
        " from custom_field \
          where workspace_id = $1 \
            and ($2 or archived_at is null) \
            and ($3::text is null or key > $3) \
          order by key asc, id asc limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(include_archived)
    .bind(after)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Edit a definition. `key` is not editable and is absent on purpose.
///
/// `archived` is a three-state `Option<bool>`: `None` leaves it alone, `true`
/// stamps `archived_at`, `false` clears it.
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CustomFieldId,
    label: Option<&str>,
    field_type: Option<&str>,
    options: Option<&serde_json::Value>,
    default_value: Option<&str>,
    archived: Option<bool>,
    now: DateTime<Utc>,
) -> Result<Option<CustomFieldRow>, DbError> {
    query_as::<_, CustomFieldRow>(concat!(
        "update custom_field set label = coalesce($3, label), \
                field_type = coalesce($4, field_type), \
                options = coalesce($5, options), \
                default_value = coalesce($6, default_value), \
                archived_at = case \
                    when $7::boolean is null then archived_at \
                    when $7 then coalesce(archived_at, $8) \
                    else null end, \
                updated_at = $8 \
          where workspace_id = $1 and id = $2 returning ",
        custom_field_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(label)
    .bind(field_type)
    .bind(options)
    .bind(default_value)
    .bind(archived)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Drop a definition.
///
/// The stored values are **not** touched: see [`purge_values`], which the
/// caller runs first when `?purge_values=true`. Splitting them is what makes
/// "delete the column, keep the data" expressible at all.
pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CustomFieldId,
) -> Result<bool, DbError> {
    let result = query("delete from custom_field where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .execute(conn)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Strip one key from every lead's `custom` object. Returns the rows changed.
///
/// Irreversible, which is why the endpoint spells the parameter out rather than
/// making it the default.
pub async fn purge_values(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    key: &str,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = query(
        "update lead set custom = custom - $2, updated_at = $3 \
          where workspace_id = $1 and custom ? $2",
    )
    .bind(workspace.as_uuid())
    .bind(key)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// How many leads carry a value for this key.
pub async fn value_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    key: &str,
) -> Result<i64, DbError> {
    let (count,): (i64,) = query_as(
        "select count(*) from lead \
          where workspace_id = $1 and deleted_at is null and custom ? $2",
    )
    .bind(workspace.as_uuid())
    .bind(key)
    .fetch_one(conn)
    .await?;
    Ok(count)
}

/// The SQL predicate that says "this stored string is a legal value of
/// `field_type`".
///
/// Closed match on a validated type name — the returned text is a compile-time
/// literal and never carries caller input, which is the same rule
/// `segment::resolve_field` follows. `None` means every string is legal, so the
/// caller can skip the query entirely.
///
/// `pg_input_is_valid` (PostgreSQL 16+, and this product requires 16+) is the
/// honest test for the three types Postgres itself parses: it answers "would
/// this cast succeed" without raising, which a bare `::numeric` cannot do
/// inside a scan.
fn cast_predicate(field_type: &str) -> Option<&'static str> {
    match field_type {
        "number" => Some("pg_input_is_valid(s.v, 'numeric')"),
        "date" => Some("pg_input_is_valid(s.v, 'timestamptz')"),
        "boolean" => Some("pg_input_is_valid(s.v, 'boolean')"),
        "url" => Some("s.v ~ '^[a-zA-Z][a-zA-Z0-9+.-]*://[^[:space:]]+$'"),
        "email" => Some("s.v ~ '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'"),
        "select" => Some("s.v in (select jsonb_array_elements_text($3::jsonb))"),
        // `text` accepts anything, and an unknown type name never reaches here
        // because the column's check constraint and the DTO both close the set.
        _ => None,
    }
}

/// Distinct stored values that would **not** survive a change to `field_type`.
///
/// Empty means the change is safe. A non-empty result is exactly the sample
/// design-api.md §4.11.7 requires alongside `422 type_change_unsafe`: an
/// operator who is told "that would lose values" and not *which* ones cannot
/// act on it.
pub async fn uncastable_sample(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    key: &str,
    field_type: &str,
    options: &serde_json::Value,
    limit: i64,
) -> Result<Vec<String>, DbError> {
    let Some(predicate) = cast_predicate(field_type) else {
        return Ok(Vec::new());
    };
    let selects_options = field_type == "select";
    // `predicate` is one of the literals above; `$1`/`$2`/`$3`/`$4` carry every
    // caller-supplied value. There is no path from a request body to a SQL
    // token here.
    let sql = format!(
        "select distinct s.v from ( \
             select l.custom ->> $2 as v from lead as l \
              where l.workspace_id = $1 and l.deleted_at is null and l.custom ? $2 \
         ) as s \
          where s.v is not null and s.v <> '' and not ({predicate}) \
          order by s.v limit {placeholder}",
        placeholder = if selects_options { "$4" } else { "$3" }
    );
    let statement = query_as::<_, (String,)>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(key);
    let rows = if selects_options {
        statement
            .bind(options)
            .bind(limit.clamp(1, 100))
            .fetch_all(conn)
            .await?
    } else {
        statement.bind(limit.clamp(1, 100)).fetch_all(conn).await?
    };
    Ok(rows.into_iter().map(|(value,)| value).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_has_no_predicate_so_a_type_change_to_text_is_always_safe() {
        assert!(cast_predicate("text").is_none());
    }

    #[test]
    fn every_declared_type_but_text_is_checkable() {
        for field_type in FIELD_TYPES {
            let checkable = cast_predicate(field_type).is_some();
            assert_eq!(
                checkable,
                *field_type != "text",
                "`{field_type}` must have a cast predicate unless it is `text`"
            );
        }
    }

    #[test]
    fn only_select_reads_the_option_set() {
        // The bind arity depends on this: `select` spends $3 on the options and
        // $4 on the limit, everything else spends $3 on the limit. A mismatch
        // is a runtime error from Postgres, not a compile error, so it is
        // pinned here.
        for field_type in FIELD_TYPES {
            let uses_options = cast_predicate(field_type).is_some_and(|sql| sql.contains("$3"));
            assert_eq!(uses_options, *field_type == "select");
        }
    }

    #[test]
    fn an_unknown_type_never_produces_sql() {
        assert!(cast_predicate("'; drop table lead; --").is_none());
    }
}
