//! A PL/pgSQL body may not name a column that does not exist.
//!
//! `classification_tier_guard()` — `0121_classification.sql:76` — ran
//! `select tier into lbl_tier from lead_label where id = new.label_id;` against
//! a table that had no `tier` column. Postgres parses a function body at
//! `CREATE` but does **not** resolve the names in it, so the migration applied
//! cleanly on every database that has ever run it, the whole suite went green,
//! and the guard was set to fail on *first fire* with `column "tier" does not
//! exist` (SQLSTATE 42703) — aborting the classification write it exists to
//! police, on the first reply any workspace ever classified.
//!
//! Nothing in the project could have caught it. "The migrations apply" proves
//! only that the body parsed. There is no Postgres in this environment, so no
//! test can fire the trigger. And the deferred-resolution rule means even a
//! database would stay quiet until the row arrives.
//!
//! So the check is static, and it is a check on the *class* rather than on the
//! one instance: build the column set of every table from the migrations
//! themselves, then resolve every column reference in every function body
//! against it. Two reference forms are resolvable without a full SQL grammar,
//! and between them they cover every column a trigger body in this tree
//! touches:
//!
//! 1. `select <cols> into <vars> from <table> [where <col> = …]` — the table is
//!    named in the statement, so both the select list and the top-level
//!    `where` operands must be its columns. This is the exact shape of the bug.
//! 2. `new.<col>` / `old.<col>` — the row variables of a trigger function,
//!    resolved against the tables of every `create trigger … execute function`
//!    that installs it.
//!
//! Anything it cannot resolve confidently it skips, so a green run is not proof
//! that a body is clean — but it can never be red for a body that is. The
//! parser is deliberately incurious: an unrecognised `from` target (a set-
//! returning function such as `unnest(new.scopes)` in `0010`), a `select *`, or
//! a computed select list all fall through silently rather than guess.
//!
//! Needs no database, and deliberately so: this is the failure mode that only
//! shows up *with* one.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use tp_db::migrate::MIGRATOR;

// ── lexing ──────────────────────────────────────────────────────────────────

/// A maximal run of `[a-z0-9_]`, with its byte span in the source.
#[derive(Debug, Clone)]
struct Tok {
    start: usize,
    end: usize,
    text: String,
}

/// Every word token in `sql`, in order. Punctuation is not tokenised; the byte
/// spans let a caller look at the raw text between two words when it needs to.
fn lex(sql: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    for (i, ch) in sql.char_indices() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.get_or_insert_with(|| (i, String::new())).1.push(ch);
        } else if let Some((start, text)) = cur.take() {
            out.push(Tok {
                start,
                end: start + text.len(),
                text,
            });
        }
    }
    if let Some((start, text)) = cur {
        out.push(Tok {
            start,
            end: start + text.len(),
            text,
        });
    }
    out
}

/// Drop `--` comments, preserving line structure so a reported line number
/// still points into the real file.
///
/// The migrations here carry long prose headers that quote SQL verbatim —
/// including, in `0121`, the very statement under test. Without this the
/// documentation of a bug would read as a second instance of it.
fn strip_line_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    for line in sql.lines() {
        out.push_str(line.split_once("--").map_or(line, |(before, _)| before));
        out.push('\n');
    }
    out
}

/// 1-based line of a byte offset.
fn line_of(sql: &str, offset: usize) -> usize {
    sql[..offset.min(sql.len())].matches('\n').count() + 1
}

/// The contents of the parenthesised group that opens at `open`, and the index
/// of its closing paren.
fn balanced(sql: &str, open: usize) -> Option<(&str, usize)> {
    let mut depth = 0usize;
    for (i, ch) in sql[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&sql[open + 1..open + i], open + i));
                }
            }
            _ => {}
        }
    }
    None
}

/// Split on commas that are not inside parentheses.
fn split_top_level(list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, ch) in list.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&list[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&list[start..]);
    out
}

/// A table-element that introduces a constraint rather than a column.
const NOT_A_COLUMN: &[&str] = &[
    "constraint",
    "primary",
    "unique",
    "check",
    "foreign",
    "exclude",
    "like",
    "partition",
];

fn is_identifier(word: &str) -> bool {
    !word.is_empty()
        && word.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && word
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

// ── the model built from the migrations ─────────────────────────────────────

/// A function body, with enough provenance to point at it.
struct Body {
    file: String,
    /// The owning function's name, when a `create function` precedes the body.
    function: Option<String>,
    sql: String,
    /// 1-based line the body opens on, so a failure points into the real file.
    opening_line: usize,
}

#[derive(Default)]
struct Model {
    /// table -> columns.
    tables: BTreeMap<String, BTreeSet<String>>,
    bodies: Vec<Body>,
    /// trigger function -> the tables it is installed on.
    triggers: BTreeMap<String, BTreeSet<String>>,
}

/// Read the whole embedded migration tree into a column model.
///
/// Statements are applied in migration order, so a column dropped or renamed
/// later is dropped or renamed here too.
fn model() -> Model {
    let mut model = Model::default();
    let mut migrations: Vec<_> = MIGRATOR.iter().collect();
    migrations.sort_by_key(|migration| migration.version);

    for migration in migrations {
        let sql = strip_line_comments(migration.sql.as_str()).to_lowercase();
        let toks = lex(&sql);
        // sqlx turns the filename's `_` into ` `; undo it so the failure
        // message names a path that exists.
        let file = format!(
            "{:04}_{}",
            migration.version,
            migration.description.replace(' ', "_")
        );

        for (i, tok) in toks.iter().enumerate() {
            match tok.text.as_str() {
                "create" => read_create(&sql, &toks, i, &file, &mut model),
                "alter" => read_alter(&toks, i, &mut model),
                _ => {}
            }
        }
    }
    model
}

/// `create table` (columns, or `partition of`) and `create trigger`.
fn read_create(sql: &str, toks: &[Tok], i: usize, file: &str, model: &mut Model) {
    // Skip `or replace`, and `constraint` in `create constraint trigger`.
    let mut j = i + 1;
    while matches!(
        toks.get(j).map(|t| t.text.as_str()),
        Some("or" | "replace" | "constraint")
    ) {
        j += 1;
    }
    match toks.get(j).map(|t| t.text.as_str()) {
        Some("table") => read_create_table(sql, toks, j + 1, model),
        Some("trigger") => read_create_trigger(toks, j + 1, model),
        Some("function") => read_function_body(sql, toks, j + 1, file, model),
        _ => {}
    }
}

fn read_create_table(sql: &str, toks: &[Tok], mut j: usize, model: &mut Model) {
    while matches!(
        toks.get(j).map(|t| t.text.as_str()),
        Some("if" | "not" | "exists")
    ) {
        j += 1;
    }
    let Some(name) = toks.get(j).filter(|t| is_identifier(&t.text)) else {
        return;
    };

    // `create table child partition of parent` — the child has the parent's
    // columns and no list of its own.
    if toks.get(j + 1).map(|t| t.text.as_str()) == Some("partition")
        && toks.get(j + 2).map(|t| t.text.as_str()) == Some("of")
    {
        if let Some(parent) = toks.get(j + 3) {
            let inherited = model.tables.get(&parent.text).cloned().unwrap_or_default();
            model
                .tables
                .entry(name.text.clone())
                .or_default()
                .extend(inherited);
        }
        return;
    }

    // Otherwise the column list must open immediately.
    let rest = &sql[name.end..];
    if !rest.trim_start().starts_with('(') {
        return;
    }
    let open = name.end + rest.find('(').unwrap_or(0);
    let Some((inner, _)) = balanced(sql, open) else {
        return;
    };
    let columns = model.tables.entry(name.text.clone()).or_default();
    for element in split_top_level(inner) {
        let Some(first) = element.split_whitespace().next() else {
            continue;
        };
        let first = first.trim_matches('"');
        if NOT_A_COLUMN.contains(&first) || !is_identifier(first) {
            continue;
        }
        columns.insert(first.to_owned());
    }
}

fn read_create_trigger(toks: &[Tok], j: usize, model: &mut Model) {
    let mut table: Option<&str> = None;
    let mut k = j;
    while let Some(tok) = toks.get(k) {
        match tok.text.as_str() {
            "on" if table.is_none() => {
                table = toks.get(k + 1).map(|t| t.text.as_str());
            }
            "execute" => {
                let mut f = k + 1;
                if matches!(
                    toks.get(f).map(|t| t.text.as_str()),
                    Some("function" | "procedure")
                ) {
                    f += 1;
                }
                if let (Some(function), Some(table)) = (toks.get(f), table) {
                    model
                        .triggers
                        .entry(function.text.clone())
                        .or_default()
                        .insert(table.to_owned());
                }
                return;
            }
            _ => {}
        }
        k += 1;
    }
}

/// The `$$ … $$` body that follows `create function <name>`.
fn read_function_body(sql: &str, toks: &[Tok], j: usize, file: &str, model: &mut Model) {
    let Some(name) = toks.get(j) else { return };
    let Some(open) = sql[name.end..].find("$$").map(|at| name.end + at + 2) else {
        return;
    };
    let Some(close) = sql[open..].find("$$").map(|at| open + at) else {
        return;
    };
    model.bodies.push(Body {
        file: file.to_owned(),
        function: Some(name.text.clone()),
        sql: sql[open..close].to_owned(),
        opening_line: line_of(sql, open),
    });
}

/// `alter table … add / drop / rename column`.
fn read_alter(toks: &[Tok], i: usize, model: &mut Model) {
    if toks.get(i + 1).map(|t| t.text.as_str()) != Some("table") {
        return;
    }
    let mut j = i + 2;
    while matches!(
        toks.get(j).map(|t| t.text.as_str()),
        Some("only" | "if" | "exists")
    ) {
        j += 1;
    }
    let Some(table) = toks.get(j).filter(|t| is_identifier(&t.text)) else {
        return;
    };
    let mut k = j + 1;
    let verb = loop {
        match toks.get(k).map(|t| t.text.as_str()) {
            Some(verb @ ("add" | "drop" | "rename")) => break verb,
            Some(_) => k += 1,
            None => return,
        }
    };
    if toks.get(k + 1).map(|t| t.text.as_str()) != Some("column") {
        return;
    }
    let mut c = k + 2;
    while matches!(
        toks.get(c).map(|t| t.text.as_str()),
        Some("if" | "not" | "exists")
    ) {
        c += 1;
    }
    let Some(column) = toks.get(c).filter(|t| is_identifier(&t.text)) else {
        return;
    };
    let columns = model.tables.entry(table.text.clone()).or_default();
    match verb {
        "add" => {
            columns.insert(column.text.clone());
        }
        "drop" => {
            columns.remove(&column.text);
        }
        "rename" => {
            if toks.get(c + 1).map(|t| t.text.as_str()) == Some("to")
                && let Some(to) = toks.get(c + 2)
            {
                columns.remove(&column.text);
                columns.insert(to.text.clone());
            }
        }
        _ => {}
    }
}

// ── resolution ──────────────────────────────────────────────────────────────

/// One unresolvable column reference.
#[derive(Debug)]
struct Unresolved {
    file: String,
    line: usize,
    function: String,
    detail: String,
}

impl std::fmt::Display for Unresolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "migrations/{}.sql:{} in {}(): {}",
            self.file, self.line, self.function, self.detail
        )
    }
}

/// Is `text` only word characters, commas, `*` and whitespace? A select list or
/// an `into` target list that contains anything else is an expression this
/// parser will not reason about.
fn plain_list(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ',' | '*') || c.is_whitespace())
}

/// Every column reference this parser can resolve, checked against the model.
fn unresolved_references(model: &Model) -> Vec<Unresolved> {
    let mut found = Vec::new();
    for body in &model.bodies {
        let toks = lex(&body.sql);
        check_select_into(model, body, &toks, &mut found);
        check_row_variables(model, body, &toks, &mut found);
    }
    found
}

/// Form 1 — `select <cols> into <vars> from <table> [where …]`.
fn check_select_into(model: &Model, body: &Body, toks: &[Tok], found: &mut Vec<Unresolved>) {
    for (i, tok) in toks.iter().enumerate() {
        if tok.text != "select" {
            continue;
        }
        let Some(into) = toks[i + 1..].iter().position(|t| t.text == "into") else {
            continue;
        };
        let into = i + 1 + into;
        let Some(from) = toks[into + 1..].iter().position(|t| t.text == "from") else {
            continue;
        };
        let from = into + 1 + from;

        // One statement only: a `;` anywhere inside means these three keywords
        // came from different statements and mean nothing together.
        let span = &body.sql[tok.end..toks[from].end];
        if span.contains(';') {
            continue;
        }
        let select_list = &body.sql[tok.end..toks[into].start];
        let targets = &body.sql[toks[into].end..toks[from].start];
        if !plain_list(select_list) || !plain_list(targets) {
            continue;
        }
        // A bare `from` inside the select list means the `into` belongs to a
        // later statement.
        if select_list.split_whitespace().any(|w| w == "from") {
            continue;
        }
        let Some(table) = toks.get(from + 1) else {
            continue;
        };
        let Some(columns) = model.tables.get(&table.text) else {
            continue; // Not a table we know: a set-returning function, a CTE.
        };
        let at = |offset: usize| line_of_body(body, offset);

        for entry in select_list.split(',') {
            let entry = entry.trim();
            if entry == "*" || !is_identifier(entry) {
                continue;
            }
            if !columns.contains(entry) {
                found.push(Unresolved {
                    file: body.file.clone(),
                    line: at(tok.start),
                    function: body.function.clone().unwrap_or_default(),
                    detail: format!(
                        "`select {entry} … from {}` — `{}` has no column `{entry}`",
                        table.text, table.text
                    ),
                });
            }
        }
        check_where_operands(body, toks, from + 1, &table.text, columns, found);
    }
}

/// The top-level `where a = …  and b = …` operands of the statement whose
/// `from` target is at `from_table`. Only depth-0 conjuncts are considered, so
/// a correlated sub-select is left alone.
fn check_where_operands(
    body: &Body,
    toks: &[Tok],
    from_table: usize,
    table: &str,
    columns: &BTreeSet<String>,
    found: &mut Vec<Unresolved>,
) {
    let mut k = from_table + 1;
    // Stop at the statement's `;`.
    let end = body.sql[toks[from_table].end..]
        .find(';')
        .map_or(body.sql.len(), |at| toks[from_table].end + at);

    while toks.get(k).is_some_and(|t| t.start < end) && toks[k].text != "where" {
        k += 1;
    }
    if toks.get(k).is_none_or(|t| t.start >= end) {
        return;
    }

    let mut expect_operand = true;
    let mut depth = 0usize;
    let mut cursor = toks[k].end;
    for tok in &toks[k + 1..] {
        if tok.start >= end {
            break;
        }
        // Punctuation between the previous token and this one.
        let gap = &body.sql[cursor..tok.start];
        depth = depth
            .saturating_add(gap.matches('(').count())
            .saturating_sub(gap.matches(')').count());
        cursor = tok.end;

        if matches!(tok.text.as_str(), "and" | "or") && depth == 0 {
            expect_operand = true;
            continue;
        }
        if !expect_operand || depth != 0 {
            continue;
        }
        expect_operand = false;

        // A qualified reference (`a.name`) belongs to an alias this parser does
        // not track; a non-identifier is a literal or a keyword.
        if body.sql[..tok.start].ends_with('.') || !is_identifier(&tok.text) {
            continue;
        }
        // The operand only reads as a column if a comparison follows it.
        let after = body.sql[tok.end..].trim_start();
        let compared = after.starts_with('=')
            || after.starts_with("<>")
            || after.starts_with("!=")
            || after.starts_with('<')
            || after.starts_with('>')
            || after.starts_with("is ");
        if !compared || columns.contains(&tok.text) {
            continue;
        }
        found.push(Unresolved {
            file: body.file.clone(),
            line: line_of_body(body, tok.start),
            function: body.function.clone().unwrap_or_default(),
            detail: format!(
                "`where {} = …` on `{table}` — `{table}` has no column `{}`",
                tok.text, tok.text
            ),
        });
    }
}

/// Form 2 — `new.<col>` / `old.<col>`, against the trigger's own table(s).
fn check_row_variables(model: &Model, body: &Body, toks: &[Tok], found: &mut Vec<Unresolved>) {
    let Some(function) = body.function.as_deref() else {
        return;
    };
    let Some(tables) = model.triggers.get(function) else {
        return; // Installed dynamically, or not a trigger function.
    };
    // Every table must be known, or the union is not a sound denominator.
    if !tables.iter().all(|t| model.tables.contains_key(t)) {
        return;
    }
    let mut union = BTreeSet::new();
    for table in tables {
        union.extend(model.tables[table].iter().cloned());
    }

    for (i, tok) in toks.iter().enumerate() {
        if !matches!(tok.text.as_str(), "new" | "old") {
            continue;
        }
        let Some(field) = toks.get(i + 1) else {
            continue;
        };
        if &body.sql[tok.end..field.start] != "." || !is_identifier(&field.text) {
            continue;
        }
        if union.contains(&field.text) {
            continue;
        }
        found.push(Unresolved {
            file: body.file.clone(),
            line: line_of_body(body, tok.start),
            function: function.to_owned(),
            detail: format!(
                "`{}.{}` — no column `{}` on {:?}",
                tok.text,
                field.text,
                field.text,
                tables.iter().collect::<Vec<_>>()
            ),
        });
    }
}

fn line_of_body(body: &Body, offset_in_body: usize) -> usize {
    body.opening_line + line_of(&body.sql, offset_in_body) - 1
}

// ── the tests ───────────────────────────────────────────────────────────────

#[test]
fn no_function_body_names_a_column_that_does_not_exist() {
    // The regression that motivated the whole file: `classification_tier_guard`
    // read `lead_label.tier` for as long as `lead_label` had no `tier`, and the
    // only way to observe it was to write a classification in production.
    let model = model();
    assert!(
        model.tables.len() > 200,
        "the migration parser found only {} tables, so it is not reading the \
         tree and every assertion below is vacuous",
        model.tables.len()
    );
    assert!(
        model.bodies.len() > 20,
        "the migration parser found only {} function bodies; a vacuous pass",
        model.bodies.len()
    );

    let unresolved = unresolved_references(&model);
    assert!(
        unresolved.is_empty(),
        "a PL/pgSQL body names {} column(s) that no migration creates. Each one \
         applies cleanly and fails on first fire with SQLSTATE 42703, aborting \
         the write that triggered it:\n  {}",
        unresolved.len(),
        unresolved
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn the_guard_can_read_the_column_it_selects() {
    // The specific dependency, pinned so a later migration cannot drop the
    // column and leave the generic scan as the only thing standing between the
    // guard and a runtime abort.
    let model = model();
    let lead_label = model
        .tables
        .get("lead_label")
        .expect("`lead_label` is created in 0093");
    assert!(
        lead_label.contains("tier"),
        "`classification_tier_guard()` selects `lead_label.tier` (0121:76) and \
         `jobs::inbox_classify::workspace_labels` filters on it; \
         `lead_label` has: {lead_label:?}"
    );
}

#[test]
fn the_tier_two_labels_are_system_keys_that_actually_exist() {
    // 0192 derives `tier` from `system_key`. A typo in that list — say
    // `meeting_complete` for `meeting_completed` — is not a syntax error and
    // not a constraint violation: the label silently becomes tier 1 and the
    // guard waves through the write it exists to refuse. So the keys named in
    // the generated expression must be keys the check constraint admits.
    let sql = MIGRATOR
        .iter()
        .find(|migration| migration.version == 192)
        .map(|migration| strip_line_comments(migration.sql.as_str()).to_lowercase())
        .expect("0192 adds lead_label.tier");

    // The `alter table` is the first statement; the trailing `comment on` also
    // contains quoted prose and must not be mined for keys.
    let alter = sql.split(';').next().unwrap_or_default();
    let mut named: Vec<&str> = alter.split('\'').skip(1).step_by(2).collect();
    named.sort_unstable();
    named.dedup();

    assert_eq!(
        named,
        ["lost", "meeting_booked", "meeting_completed", "won"],
        "0192's generated expression must name exactly the four tier-2 \
         built-ins of design-ux-flows §2.9.7 — `Meeting booked`, \
         `Meeting held`, `Won`, `Lost`"
    );
    for key in &named {
        assert!(
            tp_db::repo::lead_label::SYSTEM_KEYS.contains(key),
            "`{key}` is not one of `lead_label_system_key_chk`'s nine keys, so \
             no row can ever match it and the label it was meant to protect \
             silently stays tier 1 — a `case` arm that never fires is not a \
             syntax error and not a constraint violation"
        );
    }
}
