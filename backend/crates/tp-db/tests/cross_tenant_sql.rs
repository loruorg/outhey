//! The workspace-wide gate on cross-tenant SQL.
//!
//! `repo/mod.rs` states the tenancy rule: a statement that legitimately crosses
//! tenants carries `outhey:cross-tenant-ok <reason>` "so the security pass can
//! review the complete set rather than rediscover it". Until now the only
//! enforcement was `repo/member.rs`, which asserted
//! `source.contains("// outhey:cross-tenant-ok")` over *one file*.
//!
//! # Why presence was not enough
//!
//! Task #62 found `repo::workspace_group::find` shipping
//! `where (true or admin_workspace_id = $1 or ...)`. The tenancy filter was
//! dead, and the statement was **annotated** — the reason claimed the predicate
//! "named both facts" while the predicate had been neutered. A reviewer hunting
//! for un-annotated cross-tenant SQL would have found nothing wrong. The
//! annotation was the disguise.
//!
//! A gate satisfied by writing a sentence catches the honest mistake and misses
//! the one that matters. So this file checks the sentence against the SQL:
//!
//! 1. [`no_repo_statement_short_circuits_its_own_predicate`] — the #62 tautology
//!    scan, promoted from one file's unit test to every SQL literal in every
//!    crate.
//! 2. [`every_annotation_is_attached_to_the_statement_it_describes`] — an
//!    annotation separated from its item by a doc comment is describing
//!    something else.
//! 3. [`every_reason_that_claims_a_predicate_names_it_in_the_sql`] — where a
//!    reason asserts a predicate, that predicate must be in the statement.
//! 4. [`every_rls_exempt_claim_matches_a_migration`] — "registered in
//!    `rls_exempt_table`" is checked against the migrations that register it.
//! 5. [`every_scope_claim_survives_its_statement`] — where a reason asserts a
//!    *scope* rather than a predicate ("visits every tenant", "instance-wide"),
//!    the statement must not be a bounded prefix of the estate.
//!
//! Rules 3 and 5 are the two halves of one question. A reason may justify
//! crossing tenants by naming the predicate that holds the boundary, or by
//! saying the crossing is total and therefore has no boundary to hold. The
//! first was checked from the start; the second was not, and
//! `jobs/retention.rs` shipped "it visits every tenant by definition" over a
//! statement reading the oldest 200 workspaces. Rule 3 found nothing to check
//! there, correctly — there was no predicate claimed — and the annotation read
//! as reviewed.
//!
//! # The false-positive trap, written down before the scan was
//!
//! `repo/workspace.rs`'s `INSERT_SQL` is
//! `insert into workspace (...) select $1, ... where true` followed by
//! `never_system_scoped!()`, which appends `" and not tp_is_system()"`. The
//! `where true` is a **hook point**: it exists so the guard can be appended as
//! `and <guard>` without the concatenation becoming a syntax error. It is the
//! opposite of a disabled filter — it is how the filter is attached.
//!
//! So the scan looks for the *disjunctive* tautologies (`true or`, `or true`,
//! `1=1`, `1 = 1`), which short-circuit a predicate to true, and never for a
//! bare `where true`, which does not. `true and X` is `X`; `true or X` is
//! `true`. Same surface form, opposite meaning.
//! [`the_hook_point_is_a_hook_point_and_not_a_disabled_filter`] pins that
//! distinction so nobody "tightens" the scan into tripping on it.
//!
//! # The bound: this gate audits annotations, it does not find them
//!
//! Every check here starts from [`annotations`], which collects lines matching
//! [`MARKER`]. **A cross-tenant statement nobody annotated is invisible to all
//! five of them**, and a clean run says only "every reason somebody wrote is
//! consistent with the SQL beside it" — never "every statement that crosses
//! tenants has been reviewed". The set is as complete as the discipline in
//! `repo/mod.rs`, and no more.
//!
//! [`every_marker_is_written_in_the_form_the_gate_reads`] closes the narrow
//! version of that hole, where somebody *did* annotate and the spelling made it
//! unreadable. It cannot close the wide one. Nothing mechanical can decide
//! "this predicate does not confine itself to one tenant" for arbitrary SQL —
//! if it could, the annotation would be unnecessary.
//!
//! This is the same shape as the limit `tests/rls_posture.rs` records for the
//! exemption registry, and worth stating in both places because the two are
//! quoted together as if they added up to a proof. They do not:
//!
//! | gate | derived from | blind to |
//! |---|---|---|
//! | this file | annotated statements | un-annotated cross-tenant SQL |
//! | `rls_posture.rs` | `pg_class`, at test time | tables absent from the database it is pointed at, and relations of a kind it does not classify |
//!
//! `rls_posture.rs` has the better shape of the two — its subject list comes
//! from the catalogue rather than from a human — and it was *still* red on
//! every database CI and production have ever built (task #80,
//! `_sqlx_migrations`), because the database it was being measured against was
//! built differently from the ones that matter. Deriving the set mechanically
//! narrows the blind spot; it does not remove it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
#![allow(
    clippy::too_many_lines,
    reason = "`string_literals` is a single lexer state machine; splitting it into \
              helpers would scatter the state that makes it auditable, and this file's \
              whole value is that a reader can check it against Rust's grammar"
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The marker every cross-tenant statement carries.
const MARKER: &str = "outhey:cross-tenant-ok";

/// Predicates that short-circuit whatever they are `or`-ed with.
///
/// Exactly the set the #62 fix named. A bare `where true` is deliberately **not**
/// here — see the module docs.
const TAUTOLOGIES: &[&str] = &["true or", "or true", "1=1", "1 = 1"];

// ─────────────────────────────────────────────────────────────────────────────
// Locating the tree
// ─────────────────────────────────────────────────────────────────────────────

/// `backend/`, derived from this crate's manifest rather than the cwd, so the
/// test behaves the same under `cargo test` from anywhere.
fn backend_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

/// Every `.rs` file under `crates/*/src`. Shipping code only: the `tests/`
/// directories hold assertion strings that quote SQL, and quoting a tautology in
/// order to forbid it must not be reported as committing one.
fn shipping_sources() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let crates = backend_root().join("crates");
    let Ok(entries) = fs::read_dir(&crates) else {
        panic!("cannot read {}", crates.display());
    };
    for entry in entries.flatten() {
        let src = entry.path().join("src");
        if src.is_dir() {
            collect_rs(&src, &mut found);
        }
    }
    found.sort();
    assert!(
        found.len() > 100,
        "expected the whole crate tree, found {} files — the walk is broken, \
         and a scan that reads nothing passes everything",
        found.len()
    );
    found
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| {
        panic!("cannot read {}: {error}", path.display());
    })
}

/// Path as written in a finding: relative to `backend/`, so it can be pasted
/// into an editor.
fn label(path: &Path) -> String {
    path.strip_prefix(backend_root())
        .unwrap_or(path)
        .display()
        .to_string()
}

// ─────────────────────────────────────────────────────────────────────────────
// Pulling SQL out of Rust
// ─────────────────────────────────────────────────────────────────────────────

/// One string literal that looks like SQL.
#[derive(Debug, Clone)]
struct SqlLiteral {
    /// 1-based line the literal opens on.
    line: usize,
    /// Lower-cased, whitespace-collapsed content.
    text: String,
}

/// Every string literal in `source`, with comments and char literals skipped.
///
/// Written as a scanner rather than a regex because the thing being defended
/// against lives *in* the SQL, and a regex over raw source would read a
/// tautology quoted inside a `//` comment — which is how the #62 regression test
/// describes the bug it forbids — as a fresh occurrence of it.
fn string_literals(source: &str) -> Vec<(usize, String)> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut line = 1usize;
    let at = |index: usize| bytes.get(index).copied().unwrap_or(0);

    while cursor < bytes.len() {
        let byte = at(cursor);
        // Line comment.
        if byte == b'/' && at(cursor + 1) == b'/' {
            while cursor < bytes.len() && at(cursor) != b'\n' {
                cursor += 1;
            }
            continue;
        }
        // Block comment, nesting as Rust allows.
        if byte == b'/' && at(cursor + 1) == b'*' {
            let mut depth = 1usize;
            cursor += 2;
            while cursor < bytes.len() && depth > 0 {
                if at(cursor) == b'\n' {
                    line += 1;
                }
                if at(cursor) == b'/' && at(cursor + 1) == b'*' {
                    depth += 1;
                    cursor += 2;
                    continue;
                }
                if at(cursor) == b'*' && at(cursor + 1) == b'/' {
                    depth -= 1;
                    cursor += 2;
                    continue;
                }
                cursor += 1;
            }
            continue;
        }
        // Char literal holding a quote, so `'"'` does not open a string.
        if byte == b'\'' && at(cursor + 1) == b'"' && at(cursor + 2) == b'\'' {
            cursor += 3;
            continue;
        }
        // Raw string: r"…", r#"…"#, r##"…"##.
        if byte == b'r' && (at(cursor + 1) == b'"' || at(cursor + 1) == b'#') {
            let mut hashes = 0usize;
            let mut scan = cursor + 1;
            while at(scan) == b'#' {
                hashes += 1;
                scan += 1;
            }
            if at(scan) == b'"' {
                let start_line = line;
                let mut content = Vec::new();
                scan += 1;
                loop {
                    if scan >= bytes.len() {
                        break;
                    }
                    if at(scan) == b'"' {
                        let mut closing = 0usize;
                        while closing < hashes && at(scan + 1 + closing) == b'#' {
                            closing += 1;
                        }
                        if closing == hashes {
                            scan += 1 + hashes;
                            break;
                        }
                    }
                    if at(scan) == b'\n' {
                        line += 1;
                    }
                    content.push(at(scan));
                    scan += 1;
                }
                out.push((start_line, String::from_utf8_lossy(&content).into_owned()));
                cursor = scan;
                continue;
            }
        }
        // Ordinary string.
        if byte == b'"' {
            let start_line = line;
            let mut content = Vec::new();
            let mut scan = cursor + 1;
            while scan < bytes.len() {
                let ch = at(scan);
                if ch == b'\\' {
                    let escaped = at(scan + 1);
                    if escaped == b'\n' {
                        // Rust eats the newline and the next line's indent.
                        line += 1;
                        scan += 2;
                        while matches!(at(scan), b' ' | b'\t' | b'\r' | b'\n') {
                            if at(scan) == b'\n' {
                                line += 1;
                            }
                            scan += 1;
                        }
                        continue;
                    }
                    content.push(match escaped {
                        b'n' => b'\n',
                        b't' => b'\t',
                        other => other,
                    });
                    scan += 2;
                    continue;
                }
                if ch == b'"' {
                    scan += 1;
                    break;
                }
                if ch == b'\n' {
                    line += 1;
                }
                content.push(ch);
                scan += 1;
            }
            out.push((start_line, String::from_utf8_lossy(&content).into_owned()));
            cursor = scan;
            continue;
        }
        if byte == b'\n' {
            line += 1;
        }
        cursor += 1;
    }
    out
}

/// Lower-case and collapse runs of whitespace, so a predicate split across
/// source lines compares the same as one written inline.
fn normalize(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Whether a literal is SQL — or a fragment of one.
///
/// Statements here are assembled with `concat!`, so a fragment can be as small
/// as `" from workspace where id = $1"`. Bind placeholders are the strongest
/// signal a fragment is SQL, and the structural keywords cover the rest.
fn looks_like_sql(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "select ",
        " from ",
        "where ",
        "insert into",
        "update ",
        "delete from",
        "on conflict",
        "returning ",
    ];
    text.contains("$1") || MARKERS.iter().any(|m| text.contains(m))
}

fn sql_literals(source: &str) -> Vec<SqlLiteral> {
    string_literals(source)
        .into_iter()
        .map(|(line, text)| SqlLiteral {
            line,
            text: normalize(&text),
        })
        .filter(|literal| looks_like_sql(&literal.text))
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. The tautology scan, workspace-wide
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn no_repo_statement_short_circuits_its_own_predicate() {
    let mut findings = Vec::new();
    for path in shipping_sources() {
        let source = read(&path);
        for literal in sql_literals(&source) {
            for tautology in TAUTOLOGIES {
                if literal.text.contains(tautology) {
                    findings.push(format!(
                        "{}:{} disables a predicate with `{tautology}`, so the clause reads \
                         as a boundary and enforces nothing:\n    {}",
                        label(&path),
                        literal.line,
                        literal.text
                    ));
                }
            }
        }
    }
    assert!(
        findings.is_empty(),
        "SQL that short-circuits its own scoping predicate ({}):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

#[test]
fn the_hook_point_is_a_hook_point_and_not_a_disabled_filter() {
    // `repo/workspace.rs` writes `... select $1, $2, $3, $4, $5 where true` and
    // then concatenates `never_system_scoped!()`, which is
    // `" and not tp_is_system()"`. Read as a pattern it looks like the #62 bug;
    // read as code it is the opposite — the `where true` is what lets the guard
    // be appended at all, and deleting it makes the statement a syntax error.
    //
    // This test exists so the next person to harden the scan above finds out
    // here, with an explanation, rather than by "fixing" a false positive into a
    // removed guard.
    let source = read(&backend_root().join("crates/tp-db/src/repo/workspace.rs"));
    let flat = normalize(&source);

    assert!(
        flat.contains(r#"select $1, $2, $3, $4, $5 where true", never_system_scoped!(),"#),
        "workspace::INSERT_SQL no longer appends the guard to its `where true` hook. \
         Either the hook or the guard moved; the scan's exemption for a bare \
         `where true` is only sound while the two stay together."
    );
    assert!(
        source.contains(r#"" and not tp_is_system()""#),
        "never_system_scoped! no longer expands to an `and` clause — if it ever \
         expands to an `or`, the hook point becomes the very tautology the scan \
         above forbids"
    );
    for tautology in TAUTOLOGIES {
        assert!(
            !normalize(&source).contains(&format!("where true {tautology}")),
            "the hook point is followed by `{tautology}`, which makes it a disabled \
             filter rather than an attachment point"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Annotations
// ─────────────────────────────────────────────────────────────────────────────

/// One `outhey:cross-tenant-ok` site.
#[derive(Debug, Clone)]
struct Annotation {
    file: PathBuf,
    /// 1-based line the marker is on.
    line: usize,
    /// The reason, joined across its continuation lines, lower-cased.
    reason: String,
    /// The first line after the annotation's comment block that is not blank
    /// and not part of it.
    next_code: String,
}

/// Every annotation in shipping code.
///
/// The convention's own definition in `repo/mod.rs` and the module note in
/// `repo/billing.rs` quote the marker while describing it, and `repo/member.rs`
/// quotes it inside the assertion that enforces it. Those three are prose about
/// the rule, not applications of it, so they are excluded by requiring the
/// marker to open a `//` comment rather than appear anywhere in the line.
fn annotations() -> Vec<Annotation> {
    let mut found = Vec::new();
    for path in shipping_sources() {
        found.extend(annotations_in(&path, &read(&path)));
    }
    assert!(
        found.len() > 50,
        "expected the full set of cross-tenant annotations, found {} — the \
         collector is broken, and a gate that finds nothing to check passes",
        found.len()
    );
    found
}

/// The annotations in one source, so the rules can be proved end to end.
///
/// Split out from [`annotations`] for [`the_gate_fails_the_claim_it_was_built_for`]:
/// the statement that rule 5 was written for has since been deleted by the fix,
/// and a rule whose only proof is the defect it found stops being proved the
/// moment somebody fixes it. Feeding the shipped text through this collector
/// exercises every stage — comment parsing, continuation joining, the window,
/// the literal scanner, the shape rule — with nothing but the walk of the crate
/// tree stubbed out, and that walk has its own count assertion.
fn annotations_in(path: &Path, source: &str) -> Vec<Annotation> {
    let mut found = Vec::new();
    {
        let lines: Vec<&str> = source.lines().collect();
        for (index, raw) in lines.iter().enumerate() {
            let trimmed = raw.trim_start();
            // An application of the rule opens a plain `//` comment with the
            // marker. `//!` and `///` are documentation *about* the rule, and a
            // marker later in the line is a quotation of it.
            let Some(body) = trimmed.strip_prefix("// ") else {
                continue;
            };
            let Some(reason_head) = body.strip_prefix(MARKER) else {
                continue;
            };
            let mut reason = reason_head.trim().to_owned();
            let mut cursor = index + 1;
            while let Some(next) = lines.get(cursor) {
                let next_trimmed = next.trim_start();
                if next_trimmed.starts_with("///") || next_trimmed.starts_with("//!") {
                    break;
                }
                let Some(continuation) = next_trimmed.strip_prefix("//") else {
                    break;
                };
                if continuation.contains(MARKER) {
                    break;
                }
                reason.push(' ');
                reason.push_str(continuation.trim());
                cursor += 1;
            }
            let next_code = lines
                .get(cursor..)
                .unwrap_or(&[])
                .iter()
                .find(|line| !line.trim().is_empty())
                .map(|line| (*line).trim().to_owned())
                .unwrap_or_default();
            found.push(Annotation {
                file: path.to_path_buf(),
                line: index + 1,
                reason: normalize(&reason),
                next_code,
            });
        }
    }
    found
}

// ─────────────────────────────────────────────────────────────────────────────
// 1b. The marker has one spelling, and a gate cannot check what it cannot see
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn every_marker_is_written_in_the_form_the_gate_reads() {
    // `repo/tracking_domain.rs` carried
    // `/// -- outhey:cross-tenant-ok the re-check sweep is instance-wide…`:
    // the SQL-comment spelling from `repo/mod.rs`'s prose, pasted inside a
    // *doc* comment. It reads exactly like an annotation to a human, and it is
    // invisible to `member.rs`'s `source.contains("// outhey:cross-tenant-ok")`
    // and to every check in this file — the collector below skips `///`.
    //
    // A statement annotated in a spelling the gate does not parse is worse than
    // an unannotated one: the reviewer sees a reason and moves on, and the tool
    // sees nothing and reports clean. So the spelling itself is gated.
    let mut findings = Vec::new();
    for path in shipping_sources() {
        let name = label(&path);
        // `repo/mod.rs` defines the convention and `repo/billing.rs` restates
        // it for its module; both quote the marker in `//!` prose. `member.rs`
        // quotes it inside the assertion that enforces it.
        let describes_the_rule = name.ends_with("repo/mod.rs")
            || name.ends_with("repo/billing.rs")
            || name.ends_with("repo/member.rs");
        for (index, raw) in read(&path).lines().enumerate() {
            if !raw.contains(MARKER) {
                continue;
            }
            let trimmed = raw.trim_start();
            let canonical = trimmed
                .strip_prefix("// ")
                .is_some_and(|body| body.starts_with(MARKER));
            if canonical || describes_the_rule {
                continue;
            }
            findings.push(format!(
                "{}:{} writes the marker in a form no gate reads — it must open a plain \
                 `// ` comment:\n    {}",
                name,
                index + 1,
                trimmed
            ));
        }
    }
    assert!(
        findings.is_empty(),
        "cross-tenant markers the gate cannot see ({}):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. The annotation must describe the statement below it
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn every_annotation_is_attached_to_the_statement_it_describes() {
    // A `///` line between the annotation and the item means the annotation is
    // sitting above *someone else's* documentation. That is not a formatting
    // nit: `repo/workspace.rs` had `list_for_user`'s reason — "the join to
    // `member` restricts the result to the caller's own memberships" — stranded
    // above `all_ids`, which joins nothing and returns every workspace in the
    // instance. Two functions, one of them reading as justified by a predicate
    // it does not have.
    let mut findings = Vec::new();
    for annotation in annotations() {
        if annotation.next_code.starts_with("///") || annotation.next_code.starts_with("//!") {
            findings.push(format!(
                "{}:{} is followed by a doc comment, so it annotates the *next* item's \
                 documentation rather than a statement:\n    reason: {}\n    next:   {}",
                label(&annotation.file),
                annotation.line,
                annotation.reason,
                annotation.next_code
            ));
        }
    }
    assert!(
        findings.is_empty(),
        "cross-tenant annotations detached from their statement ({}):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. A reason that claims a predicate must name it in the SQL
// ─────────────────────────────────────────────────────────────────────────────

/// Whether a line opens a free function, which is where one annotated
/// statement ends and the next one's territory begins.
fn opens_a_function(line: &str) -> bool {
    let trimmed = line.trim_start();
    [
        "fn ",
        "pub fn ",
        "async fn ",
        "pub async fn ",
        "pub(crate) fn ",
        "pub(crate) async fn ",
        "pub(super) fn ",
        "pub(super) async fn ",
    ]
    .iter()
    .any(|opener| trimmed.starts_with(opener))
}

/// A phrase a reason can use, and what the SQL must then contain.
struct ClaimRule {
    /// Matched against the lower-cased, whitespace-collapsed reason.
    claim: &'static str,
    /// The SQL must contain at least one of these.
    needs: &'static [&'static str],
    /// Printed when it does not.
    because: &'static str,
}

/// The claims that carry a checkable predicate.
///
/// Deliberately a table and not a parser: every entry is a promise some reason
/// already makes, and adding a new kind of promise means adding the check that
/// keeps it honest. A reason may say anything; a reason that says one of *these*
/// things has to be able to show it.
const CLAIM_RULES: &[ClaimRule] = &[
    ClaimRule {
        claim: "token digest",
        needs: &["_sha256", "_hash"],
        because: "a pre-authentication read is safe only because the caller must already \
                  hold the secret; the statement has to key on its digest",
    },
    ClaimRule {
        claim: "256-bit hash",
        needs: &["_sha256", "_hash"],
        because: "a pre-authentication read is safe only because the caller must already \
                  hold the secret; the statement has to key on its digest",
    },
    ClaimRule {
        claim: "join to `member`",
        needs: &["join member"],
        because: "the reason rests the whole boundary on a join to `member`",
    },
    ClaimRule {
        claim: "keyed on `user_id`",
        needs: &["user_id = $"],
        because: "the reason rests the boundary on the caller's own user id",
    },
    ClaimRule {
        claim: "named in the predicate",
        needs: &["admin_workspace_id = $"],
        because: "this is the #62 clause: the reason claims both scoping facts are in \
                  the predicate, which is exactly what `true or` left true while keeping \
                  every substring a careless test would look for",
    },
    ClaimRule {
        claim: "predicate names the group",
        needs: &["group_id = $"],
        because: "the reason rests the boundary on the group named in the predicate",
    },
    ClaimRule {
        claim: "definer function this calls",
        needs: &["from tp_warmup_pool_"],
        because: "task #69's blocker 10: the reason says the redaction happens inside the \
                  database, which is true only while the statement calls the `0208` definer \
                  function instead of reading `warmup_pool_member` directly. A later edit \
                  that 'simplifies' the call back into a table read would keep the sentence \
                  and lose the property — and on the deployment that matters it would also \
                  go back to returning half the roster, silently",
    },
    ClaimRule {
        claim: "binds `workspace_id = $2`",
        needs: &["workspace_id = $2"],
        because: "task #75's signed downloads: the reason says the statement is tenant-scoped \
                  in its own text and not only by the GUC the scope sets. Without that \
                  predicate the read leans entirely on row-level security — which is exactly \
                  the thing that is inert on the connection the product ships with, so the \
                  claim would be false on the only deployment where it matters",
    },
];

/// The SQL a given annotation is talking about.
///
/// Everything from the annotation down to the next annotation, capped so a
/// module-level comment cannot adopt a statement three functions away. When the
/// window holds no literal but names a `*_SQL` constant, that constant's own
/// literals are used — `workspace_group::find` and `mailbox_sync::claim_due_folders`
/// both bind their statement to a name so it can be asserted without a database,
/// and a gate that could not follow the name would exempt exactly the statements
/// someone took the trouble to make testable.
fn window_of(annotation: &Annotation, source: &str) -> (usize, usize) {
    const WINDOW: usize = 60;
    let start = annotation.line;
    let lines: Vec<&str> = source.lines().collect();

    // The window stops where the *next* function begins, so a reason cannot
    // borrow the predicate of the function below it. `workspace.rs` is why:
    // the stranded "the join to `member`" reason sat twenty lines above a
    // statement that really does join `member` — `list_for_user`'s — while
    // annotating `all_ids`, which joins nothing. A fixed line window found the
    // join and called the claim honest. Only the attachment rule caught it.
    //
    // If the annotation sits directly above a function it is annotating that
    // one, so the boundary is the function after it; if it sits inside a body
    // the boundary is the next function signature of any kind.
    let mut remaining = usize::from(opens_a_function(&annotation.next_code)) + 1;
    let mut end = start + WINDOW;
    for (offset, line) in lines.iter().enumerate().skip(start) {
        if opens_a_function(line) {
            remaining -= 1;
            if remaining == 0 {
                end = offset;
                break;
            }
        }
    }
    (start, end.min(start + WINDOW))
}

/// The annotation's territory as source text, comments and calls included.
///
/// The same window [`sql_for`] reads, because the scope rule below judges a
/// *call* — `workspace_ids_after(&mut conn, None, …)` — and not only a string
/// literal. Two windows would eventually disagree, and the disagreement would
/// be invisible: one rule judging one statement while the other judged its
/// neighbour is exactly the detachment [`every_annotation_is_attached_to_the_statement_it_describes`]
/// exists to forbid.
fn code_for(annotation: &Annotation, source: &str) -> String {
    let (start, end) = window_of(annotation, source);
    source
        .lines()
        .skip(start.saturating_sub(1))
        .take(end.saturating_sub(start).saturating_add(1))
        .collect::<Vec<_>>()
        .join("\n")
}

fn sql_for(annotation: &Annotation, source: &str, all: &[SqlLiteral]) -> String {
    let (start, end) = window_of(annotation, source);
    let lines: Vec<&str> = source.lines().collect();

    let mut text = all
        .iter()
        .filter(|literal| literal.line >= start && literal.line <= end)
        .map(|literal| literal.text.clone())
        .collect::<Vec<_>>()
        .join(" ");

    if text.is_empty() {
        let window = lines
            .get(start.saturating_sub(1)..end.min(lines.len()))
            .unwrap_or(&[])
            .join(" ");
        for name in window.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if name.len() > 4
                && name.ends_with("_SQL")
                && name.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                && let Some(position) = source.find(&format!("const {name}"))
            {
                let defined_at = source
                    .get(..position)
                    .map_or(1, |before| before.lines().count() + 1);
                text = all
                    .iter()
                    .filter(|literal| literal.line >= defined_at && literal.line <= defined_at + 30)
                    .map(|literal| literal.text.clone())
                    .collect::<Vec<_>>()
                    .join(" ");
                if !text.is_empty() {
                    break;
                }
            }
        }
    }
    text
}

#[test]
fn every_reason_that_claims_a_predicate_names_it_in_the_sql() {
    let mut findings = Vec::new();
    let mut checked = 0usize;
    for annotation in annotations() {
        let source = read(&annotation.file);
        let literals = sql_literals(&source);
        let sql = sql_for(&annotation, &source, &literals);
        for rule in CLAIM_RULES {
            if !annotation.reason.contains(rule.claim) {
                continue;
            }
            checked += 1;
            assert!(
                !sql.is_empty(),
                "{}:{} claims `{}` but no SQL could be found for it — an unverifiable \
                 claim is a finding, not a pass",
                label(&annotation.file),
                annotation.line,
                rule.claim
            );
            if !rule.needs.iter().any(|needle| sql.contains(needle)) {
                findings.push(format!(
                    "{}:{} says `{}` but the statement contains none of {:?}.\n    {}\n    reason: {}\n    sql:    {}",
                    label(&annotation.file),
                    annotation.line,
                    rule.claim,
                    rule.needs,
                    rule.because,
                    annotation.reason,
                    sql
                ));
            }
        }
    }
    assert!(
        checked >= 8,
        "only {checked} predicate claims matched — the rule table has drifted out of \
         step with how the reasons are written, and a table that matches nothing \
         approves everything"
    );
    assert!(
        findings.is_empty(),
        "cross-tenant reasons that claim a predicate the SQL does not have ({}):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. "registered in rls_exempt_table" is checked against the migrations
// ─────────────────────────────────────────────────────────────────────────────

/// The table named first in each `(…)` tuple of one `insert … values …`.
///
/// Quote-aware, and it has to be. The first version of this ended the statement
/// at the first `;` and split tuples on `(`, which looks right until you read
/// the data: `0095_verification.sql` registers
/// `('disposable_domain', 'Instance-level fact about the public internet;
/// contains no tenant data.'), ('domain_mx_cache', …)`. The semicolon **inside
/// the reason** truncated the statement, so `disposable_domain` was collected
/// and `domain_mx_cache` was not — and the only reason anybody noticed is that
/// an honest annotation naming `domain_mx_cache` was then reported as a liar.
/// A parser that reads less than it thinks turns into a gate that fails the
/// truthful and passes the rest.
fn exempt_names_in(statement: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut chars = statement.chars().peekable();
    let mut in_quote = false;
    let mut want_table = false;
    let mut current = String::new();
    while let Some(c) = chars.next() {
        if in_quote {
            if c == '\'' {
                // `''` is an escaped quote inside a SQL string, not the end.
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    if want_table {
                        current.push('\'');
                    }
                    continue;
                }
                in_quote = false;
                if want_table {
                    names.push(std::mem::take(&mut current));
                    want_table = false;
                }
                continue;
            }
            if want_table {
                current.push(c);
            }
            continue;
        }
        match c {
            ';' => break,
            '(' => {
                want_table = true;
                current.clear();
            }
            '\'' => in_quote = true,
            _ => {}
        }
    }
    names
}

/// Every table the migrations register as RLS-exempt.
fn registered_exempt_tables() -> BTreeSet<String> {
    const NEEDLE: &str = "insert into rls_exempt_table";
    let dir = backend_root().join("migrations");
    let mut names = BTreeSet::new();
    let Ok(entries) = fs::read_dir(&dir) else {
        panic!("cannot read {}", dir.display());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "sql") {
            // Collapsed first: the seeds put a newline between `values` and the
            // first tuple, so a parser keyed on `" values "` reads every
            // migration and finds nothing — passing by reading nothing, which
            // is the failure mode the count assertion below exists to catch.
            let sql = normalize(&read(&path));
            // Each statement is `insert into rls_exempt_table (…) values
            // ('table_name', 'reason'), …;` — the table is the first quoted
            // value in each `(…)` tuple of the values list.
            for tail in sql.split(NEEDLE).skip(1) {
                names.extend(exempt_names_in(tail));
            }
        }
    }
    assert!(
        names.len() > 20,
        "found only {} rls_exempt_table registrations — the migration parse is \
         broken, and an empty set would fail every honest annotation",
        names.len()
    );
    // Named positive controls. A count alone would still have passed while the
    // semicolon bug dropped the second table of every multi-row insert; these
    // are the tables the annotations actually cite, including the one that was
    // being lost.
    for required in [
        "domain_mx_cache",
        "disposable_domain",
        "drop_reason",
        "dns_finding_code",
        "dns_resolver",
        "health_signal",
        "readiness_gate",
        "warmup_filter_recipe",
        "instance_suppression_entry",
        "user_notification_preference",
    ] {
        assert!(
            names.contains(required),
            "the migrations register `{required}` but the parse missed it — \
             re-read `exempt_names_in`, not the annotation that cites it"
        );
    }
    names
}

#[test]
fn the_exempt_parser_survives_a_semicolon_inside_a_reason() {
    // The exact shape of `0095_verification.sql`, which broke the first parser.
    let statement = "(table_name, reason) values \
        ('disposable_domain', \
         'Instance-level fact about the public internet; contains no tenant data.'), \
        ('domain_mx_cache', 'Instance-level DNS cache; contains no tenant data.');";
    assert_eq!(
        exempt_names_in(statement),
        vec!["disposable_domain".to_owned(), "domain_mx_cache".to_owned()],
        "a semicolon inside a quoted reason must not end the statement"
    );
    // Adjacent string literals concatenate in SQL; only the first quoted value
    // of a tuple is the table.
    let wrapped = "(table_name, reason) values \
        ('app_user', 'A user is instance-global. ' \
                     'Policy app_user_self_or_comember restricts to self.');";
    assert_eq!(exempt_names_in(wrapped), vec!["app_user".to_owned()]);
    // An escaped quote inside a reason is not a terminator.
    let escaped = "(a, b) values ('metric', 'the instance''s registry; nothing tenant');";
    assert_eq!(exempt_names_in(escaped), vec!["metric".to_owned()]);
}

#[test]
fn every_rls_exempt_claim_matches_a_migration() {
    let registered = registered_exempt_tables();
    let mut findings = Vec::new();
    let mut checked = 0usize;
    for annotation in annotations() {
        if !annotation.reason.contains("rls_exempt_table") {
            continue;
        }
        checked += 1;
        // The table is named in the reason, sometimes in backticks and
        // sometimes bare. Any snake_case word will do as a candidate; the
        // claim is honest if one of them is actually registered.
        let named = annotation
            .reason
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word != "rls_exempt_table" && registered.contains(word));
        if !named {
            findings.push(format!(
                "{}:{} claims a table is registered in `rls_exempt_table`, but names no \
                 table that any migration registers:\n    reason: {}",
                label(&annotation.file),
                annotation.line,
                annotation.reason
            ));
        }
    }
    assert!(
        checked >= 5,
        "only {checked} annotations claimed an rls_exempt_table registration — the \
         match has drifted and the check has stopped checking"
    );
    assert!(
        findings.is_empty(),
        "rls_exempt_table claims no migration supports ({}):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. A reason that claims complete coverage must not sit over a bounded prefix
// ─────────────────────────────────────────────────────────────────────────────

/// Phrases by which a reason claims it covers the estate **completely**.
///
/// Rule 3 above checks a claimed *predicate*; this checks a claimed *scope*.
/// The two are the halves of the same question, and only the first was gated:
/// `jobs/retention.rs` carried "retention is instance housekeeping; it visits
/// every tenant by definition" over
/// `select id from workspace where deleted_at is null order by created_at limit $1`
/// with `limit` bound to 200 and no cursor anywhere in the tick. It visited the
/// oldest 200 workspaces every hour and the 201st never. Every substring rule 3
/// looks for was absent — there was no predicate to claim — so the annotation
/// read as reviewed while saying the opposite of what the statement did.
///
/// Task #77 has since replaced that enumeration with a cursored
/// `repo::sweep::next_page`, so the site this rule was written for is gone from
/// the tree. [`the_gate_fails_the_claim_it_was_built_for`] keeps the statement
/// itself, verbatim, so the rule is still proved by the thing it was built for.
const SCOPE_CLAIMS: &[&str] = &[
    "every tenant",
    "every workspace",
    "all tenants",
    "all workspaces",
    "the whole instance",
    "instance-wide",
    "by definition",
];

/// Evidence, **in the statement**, that a `limit` is a page and not a ceiling.
///
/// A keyset comparison against a bind (`id > $1`, `(created_at, id) < ($3, $4)`,
/// `next_check_at <= $1`) or an `offset` means the next execution can start
/// where this one stopped. Without one, `limit` selects the same rows forever:
/// the statement has no way to express "the ones I have not seen".
const CURSOR_EVIDENCE: &[&str] = &["offset", "> $", ">= $", "< $", "<= $", "> ($", "< ($"];

/// Whether the statement enumerates the tenant registry itself.
///
/// Token-matched on `from workspace`, so `from workspace_group`,
/// `from workspace_subscription` and `join workspace w` are not it. This is the
/// narrow question the gate can actually decide, and the narrowness is the
/// point — see the honesty note on [`every_scope_claim_survives_its_statement`].
fn enumerates_the_estate(sql: &str) -> bool {
    let tokens: Vec<&str> = sql
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|token| !token.is_empty())
        .collect();
    tokens
        .windows(2)
        .any(|pair| matches!(pair, ["from", "workspace"]))
}

fn is_bounded(sql: &str) -> bool {
    sql.contains(" limit ")
}

fn carries_a_cursor(sql: &str) -> bool {
    CURSOR_EVIDENCE
        .iter()
        .any(|evidence| sql.contains(evidence))
}

/// Every function in the tree that offers an `after` cursor to its caller.
///
/// Collected from signatures rather than named here, because the check is
/// "somebody built the door and this caller walked past it" — a list of names
/// would go stale the moment a second paginated enumerator appears, and going
/// stale means passing.
fn functions_offering_a_cursor() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for path in shipping_sources() {
        let source = read(&path);
        let lines: Vec<&str> = source.lines().collect();
        for (index, raw) in lines.iter().enumerate() {
            if !opens_a_function(raw) {
                continue;
            }
            // The signature is however many lines it takes to reach the return
            // type or the opening brace; rustfmt puts one parameter per line
            // for anything this shape.
            let mut signature = String::new();
            for line in lines.iter().skip(index).take(24) {
                signature.push(' ');
                signature.push_str(line.trim());
                if line.contains("-> ") || line.trim_end().ends_with('{') {
                    break;
                }
            }
            if !signature.contains("after: Option<") {
                continue;
            }
            if let Some(name) = function_name(raw) {
                names.insert(name);
            }
        }
    }
    names
}

/// The declared name on a line that [`opens_a_function`] accepted.
fn function_name(line: &str) -> Option<String> {
    let after_fn = line.split("fn ").nth(1)?;
    let name: String = after_fn
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The argument text of **every** call to `name` in `window`.
///
/// Every, not the first: a window that both takes a cursor and declines one —
/// `next_page(conn, cursor)` above a `next_page(conn, None)` in an error path —
/// is the interesting case, and judging only the first call would read the
/// honest one and stop.
fn call_arguments<'a>(window: &'a str, name: &str) -> Vec<&'a str> {
    let needle = format!("{name}(");
    let mut found = Vec::new();
    let mut from = 0usize;
    while let Some(rest) = window.get(from..) {
        let Some(offset) = rest.find(&needle) else {
            break;
        };
        let open = from + offset + needle.len();
        from = open;
        let Some(tail) = window.get(open..) else {
            break;
        };
        let mut depth = 0i32;
        for (index, ch) in tail.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' if depth == 0 => {
                    if let Some(arguments) = tail.get(..index) {
                        found.push(arguments);
                    }
                    break;
                }
                ')' => depth -= 1,
                _ => {}
            }
        }
    }
    found
}

/// The cursor-bearing function this window calls with a bare `None` cursor.
///
/// The other face of the same defect: the statement is perfectly paginated and
/// the caller declines the pagination. `analytics::workspace_ids_after` takes
/// `after: Option<WorkspaceId>`, and when this rule was written every sweep in
/// the tree passed `None` — so an annotation claiming complete coverage over
/// such a call was making the estate-prefix claim through a helper instead of
/// inline SQL. Task #77 fixed the callers; the rule stays, because it is what
/// makes a future one say so out loud rather than quietly.
/// [`only_the_sweep_module_enumerates_the_estate_from_the_beginning`] is the
/// unconditional form — this one only fires on an annotated statement.
fn none_cursor_call(window: &str, cursors: &BTreeSet<String>) -> Option<String> {
    cursors.iter().find_map(|name| {
        call_arguments(window, name)
            .iter()
            .any(|arguments| {
                arguments
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .any(|token| token == "None")
            })
            .then(|| name.clone())
    })
}

/// Why this statement cannot cover what the reason says it covers, or `None`.
fn unbounded_prefix(sql: &str, code: &str, cursors: &BTreeSet<String>) -> Option<String> {
    if let Some(name) = none_cursor_call(code, cursors) {
        return Some(format!(
            "it calls `{name}`, which takes an `after` cursor, and passes `None` — \
             so every execution enumerates the same first page of the estate"
        ));
    }
    if enumerates_the_estate(sql) && is_bounded(sql) && !carries_a_cursor(sql) {
        return Some(
            "it reads `workspace` under a `limit` with no cursor and no offset, so it \
             enumerates a fixed prefix of the estate and never the rest"
                .to_owned(),
        );
    }
    None
}

#[test]
fn every_scope_claim_survives_its_statement() {
    // # What this decides, and what it does not
    //
    // It decides one question: does a reason claiming the *whole estate* sit
    // over a statement that reads the estate register a page at a time with no
    // way to ask for the next page? That is `#76`'s defect and `#77`'s, and it
    // is decidable from the statement alone.
    //
    // It does **not** decide whether a bounded sweep over a work table drains.
    // `notification::pending_digests` reads
    // `where status in (…) and delivered_at is null … limit $1`, and
    // `jobs/retention::live_workspaces` used to read
    // `where deleted_at is null … limit $1`: the same shape, and the first is
    // complete over successive ticks only because the digest stamps
    // `delivered_at` and the row leaves the set, while nothing in the retention
    // tick ever set `deleted_at`. No scan of the statement can tell those apart
    // — the difference is in what the *caller* writes back. Flagging both would
    // make the gate a nuisance that gets suppressed; flagging neither is what
    // shipped. So the gate takes the half it can prove, and the drain question
    // stays a reading job. (`live_workspaces` is gone: task #77 replaced it with
    // `repo::sweep::next_page`, which carries a real cursor, so the example is
    // history rather than a live exception.)
    let cursors = functions_offering_a_cursor();
    assert!(
        cursors.contains("workspace_ids_after"),
        "no function in the tree offers an `after` cursor any more, so the second \
         half of this rule can never fire. If `workspace_ids_after` was renamed, \
         re-anchor this; if its cursor was removed, that is the finding."
    );

    let mut findings = Vec::new();
    let mut checked = 0usize;
    for annotation in annotations() {
        let Some(claim) = SCOPE_CLAIMS
            .iter()
            .find(|phrase| annotation.reason.contains(**phrase))
        else {
            continue;
        };
        checked += 1;
        let source = read(&annotation.file);
        let literals = sql_literals(&source);
        let sql = sql_for(&annotation, &source, &literals);
        let code = code_for(&annotation, &source);
        if let Some(shape) = unbounded_prefix(&sql, &code, &cursors) {
            findings.push(format!(
                "{}:{} claims `{claim}` — complete coverage — but {shape}.\n    \
                 Either the reason is wrong or the code is, and this gate cannot tell \
                 which: fix the one that is.\n    reason: {}\n    sql:    {}",
                label(&annotation.file),
                annotation.line,
                annotation.reason,
                sql
            ));
        }
    }
    assert!(
        checked >= 12,
        "only {checked} reasons claimed complete coverage — the phrase table has \
         drifted out of step with how the reasons are written, and a table that \
         matches nothing approves everything"
    );
    assert!(
        findings.is_empty(),
        "cross-tenant reasons claiming coverage their statement cannot deliver ({}):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

#[test]
fn the_gate_fails_the_claim_it_was_built_for() {
    // `jobs/retention.rs::live_workspaces`, verbatim as it shipped, before
    // task #77 replaced it with `repo::sweep::next_page`. The defect is gone
    // from the tree, which is the problem this test solves: a rule proved only
    // by the statement that provoked it is unproved the day that statement is
    // fixed, and the next person to "simplify" the rule finds nothing failing.
    //
    // Everything below the crate walk runs for real — the comment parser, the
    // continuation join, the window, the literal scanner, the shape rule.
    const SHIPPED: &str = r#"
/// Live workspaces, oldest first, bounded.
async fn live_workspaces(ctx: &AppCtx, limit: i64) -> Result<Vec<WorkspaceId>, RetentionError> {
    let scope = WorkspaceScope::system();
    let ids = scoped_transaction(ctx.pool(), &scope, move |conn| {
        Box::pin(async move {
            // outhey:cross-tenant-ok retention is instance housekeeping; it
            // visits every tenant by definition and acts inside each one's scope.
            let rows: Vec<(uuid::Uuid,)> = sqlx::query_as(
                "select id from workspace where deleted_at is null order by created_at limit $1",
            )
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
            Ok::<_, DbError>(rows)
        })
    })
    .await?;
    Ok(ids)
}
"#;
    let path = PathBuf::from("crates/tp-app/src/jobs/retention.rs");
    let found = annotations_in(&path, SHIPPED);
    assert_eq!(
        found.len(),
        1,
        "the collector no longer reads the annotation this rule is about"
    );
    let annotation = found.first().unwrap();
    let claim = SCOPE_CLAIMS
        .iter()
        .find(|phrase| annotation.reason.contains(**phrase));
    assert_eq!(
        claim,
        Some(&"every tenant"),
        "the claim vocabulary no longer recognises `visits every tenant by \
         definition` as a claim of complete coverage: {}",
        annotation.reason
    );

    let sql = sql_for(annotation, SHIPPED, &sql_literals(SHIPPED));
    assert!(
        sql.contains("order by created_at limit $1"),
        "the window no longer reaches the statement: {sql}"
    );
    let cursors = functions_offering_a_cursor();
    let shape = unbounded_prefix(&sql, &code_for(annotation, SHIPPED), &cursors);
    assert!(
        shape.is_some(),
        "the gate passes the statement it exists to fail:\n    reason: {}\n    sql: {sql}",
        annotation.reason
    );

    // And the negative half: the same statement under a reason that claims no
    // more than it can show is not a finding. A rule that fires on every
    // annotation is a rule that gets deleted.
    let honest = SHIPPED.replace(
        "visits every tenant by definition and acts inside each one's scope.",
        "reads one bounded page of workspace ids and acts inside each one's scope.",
    );
    let honest_found = annotations_in(&path, &honest);
    let honest_annotation = honest_found.first().unwrap();
    assert!(
        !SCOPE_CLAIMS
            .iter()
            .any(|phrase| honest_annotation.reason.contains(*phrase)),
        "the reworded reason still reads as a claim of complete coverage: {}",
        honest_annotation.reason
    );
}

#[test]
fn the_shape_rule_tells_a_page_from_a_ceiling() {
    // The false-positive traps, written down before the scan was — the same
    // discipline the module docs describe for the tautology scan.
    let cursors: BTreeSet<String> = ["workspace_ids_after".to_owned()].into_iter().collect();
    let judge = |sql: &str| unbounded_prefix(sql, "", &cursors).is_some();

    // 1. The defect: the estate, bounded, no cursor. `jobs/retention.rs`.
    assert!(judge(
        "select id from workspace where deleted_at is null order by created_at limit $1"
    ));

    // 2. A genuinely instance-wide read with no `limit` at all is complete, and
    //    must stay green. `repo/workspace.rs::all_ids` and
    //    `services/retention.rs`'s instance floor are both this shape.
    assert!(!judge("select id from workspace order by id"));
    assert!(!judge(
        "select w.id as workspace_id, p.retain_days from workspace w \
         left join retention_policy p on p.workspace_id = w.id where w.deleted_at is null"
    ));

    // 3. A `limit` paired with a cursor is a page, not a ceiling.
    //    `repo/analytics.rs::workspace_ids_after` is the keyset form and
    //    `repo/workspace_group.rs::list` the tuple form.
    assert!(!judge(
        "select id from workspace where deleted_at is null and ($1::uuid is null or id > $1) \
         order by id limit $2"
    ));
    assert!(!judge(
        "from workspace_group where (admin_workspace_id = $1 or ($2::uuid is not null and \
         id = $2)) and deleted_at is null and ($3::timestamptz is null or (created_at, id) \
         < ($3, $4)) order by created_at desc, id desc limit $5"
    ));

    // 4. `where true` is `repo/workspace.rs`'s hook point for
    //    `never_system_scoped!()` — see the module docs and
    //    `the_hook_point_is_a_hook_point_and_not_a_disabled_filter`. The scope
    //    rule must not develop its own opinion about it: the statement is an
    //    insert of one row and has no `limit` to be a prefix of.
    assert!(!judge(
        "insert into workspace (id, name, slug, timezone, language) \
         select $1, $2, $3, $4, $5 where true and not tp_is_system()"
    ));

    // 5. A table that is not the estate is not judged here at all, bounded or
    //    not — see the honesty note on the gate above.
    assert!(!judge(
        "select workspace_id, user_id from notification_delivery \
         where delivered_at is null group by workspace_id, user_id limit $1"
    ));

    // The estate is matched on the whole token: neighbouring tables that merely
    // start with `workspace` are different tables.
    assert!(enumerates_the_estate(
        "select id from workspace where x limit $1"
    ));
    assert!(!enumerates_the_estate(
        "select id from workspace_subscription where x limit $1"
    ));
    assert!(!enumerates_the_estate(
        "select w.id from member m join workspace w on w.id = m.workspace_id limit $1"
    ));
}

#[test]
fn a_scope_claim_over_a_declined_cursor_is_a_prefix_too() {
    // No annotation in the tree sits over one of these today, so the rule is
    // proved here rather than by the tree. It is not hypothetical: until task
    // #77 there were seven `workspace_ids_after(&mut conn, None, …)` call sites
    // in `jobs/` and `scheduler/`, exactly this call, and the first of them to
    // acquire a "sweeps every workspace" comment would have been the next
    // `retention.rs:187`. They now take their page from `repo::sweep`, and
    // `only_the_sweep_module_enumerates_the_estate_from_the_beginning` is what
    // keeps it that way.
    let cursors = functions_offering_a_cursor();
    let declined = "let ids = tp_db::repo::analytics::workspace_ids_after(\
                    &mut conn, None, WORKSPACES_PER_TICK).await?;";
    let taken = "let ids = tp_db::repo::analytics::workspace_ids_after(\
                 &mut conn, cursor, WORKSPACES_PER_TICK).await?;";
    assert_eq!(
        none_cursor_call(declined, &cursors).as_deref(),
        Some("workspace_ids_after")
    );
    assert_eq!(none_cursor_call(taken, &cursors), None);
    // The window is code, so a call with no cursor argument at all is not one
    // of these — `None` has to be inside *this* call's parentheses.
    assert_eq!(
        none_cursor_call(
            "let x = something(None); workspace_ids_after(&mut conn, c, 5)",
            &cursors
        ),
        None
    );
    assert!(unbounded_prefix("select 1 from thing", declined, &cursors).is_some());
    // An honest call earlier in the same window does not excuse a `None` later
    // in it — the scan reads every call, not the first.
    let both = format!("{taken}\n    if retry {{ {declined} }}");
    assert_eq!(
        none_cursor_call(&both, &cursors).as_deref(),
        Some("workspace_ids_after")
    );

    // `after: Option<…>` is what makes a function cursor-bearing, and the
    // signature scan has to find it across the line breaks rustfmt inserts.
    assert!(!functions_offering_a_cursor().is_empty());
}

#[test]
fn both_halves_of_the_shape_rule_meet_real_annotations() {
    // Rule 1 of this repository: a scan proved only by its own fixtures is a
    // scan that has stopped reading the tree. These counts say the live
    // annotations still exercise both outcomes — a claim over an unbounded
    // statement, and a claim over a bounded one that carries its cursor — so a
    // refactor that removes the last of either says so here instead of quietly
    // reducing the gate to its unit tests.
    let mut unbounded = 0usize;
    let mut paged = 0usize;
    for annotation in annotations() {
        if !SCOPE_CLAIMS
            .iter()
            .any(|phrase| annotation.reason.contains(*phrase))
        {
            continue;
        }
        let source = read(&annotation.file);
        let literals = sql_literals(&source);
        let sql = sql_for(&annotation, &source, &literals);
        if !is_bounded(&sql) {
            unbounded += 1;
        } else if carries_a_cursor(&sql) {
            paged += 1;
        }
    }
    assert!(
        unbounded >= 3 && paged >= 3,
        "scope claims over unbounded statements: {unbounded}, over paged ones: {paged} \
         — both shapes must still be present for the exemptions to be worth anything"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The gate's own positive controls
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn the_scanner_reads_sql_and_ignores_prose_about_sql() {
    // Rule 1 of this repository: prove the scan with a positive control. A
    // scanner that silently reads nothing reports a clean tree.
    let sample = r#"
        // a comment mentioning true or 1=1 must not count
        /// nor a doc comment naming 1 = 1
        const A: &str = "select id from workspace \
                          where deleted_at is null";
        const B: &str = "select id from thing where (true or owner = $1)";
        let msg = "plain prose with no statement in it";
    "#;
    let literals = sql_literals(sample);
    let joined = literals
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join(" | ");

    assert!(
        joined.contains("select id from workspace where deleted_at is null"),
        "the continuation-joined statement was not recovered: {joined}"
    );
    assert!(
        literals.iter().any(|l| l.text.contains("true or")),
        "the planted tautology was not seen: {joined}"
    );
    assert!(
        !literals.iter().any(|l| l.text.contains("prose with no")),
        "a non-SQL literal was treated as SQL: {joined}"
    );
    // The negative half: the tautologies written in the comments above are not
    // reachable, because comments are not literals.
    assert_eq!(
        literals
            .iter()
            .filter(|l| TAUTOLOGIES.iter().any(|t| l.text.contains(t)))
            .count(),
        1,
        "expected exactly the one planted tautology, comments included themselves: {joined}"
    );
}

#[test]
fn the_annotation_collector_sees_the_known_sites() {
    let found = annotations();
    let has = |needle: &str| found.iter().any(|a| label(&a.file).ends_with(needle));
    // Files chosen because their annotations are **structural**: each one is
    // cross-tenant for a reason no refactor can remove.
    //
    // `scheduler/mailbox_sync.rs` used to be on this list and is deliberately
    // off it. Its annotation was removed by task #71, not lost: the due-folder
    // claim now names its workspace in the predicate and runs under
    // `WorkspaceScope::system_for`, so it no longer crosses tenants and an
    // annotation saying it did would be exactly the false claim this file
    // exists to catch. A positive control has to be anchored to something that
    // cannot legitimately go away, or fixing a defect breaks the control and
    // the next person deletes the assertion instead of the entry.
    //
    // `repo/user.rs` replaces it: a pre-authentication lookup keyed on a token
    // digest has no workspace *by construction* — the caller has not
    // authenticated yet — so it can never be scoped and its annotation can
    // never become false.
    for file in [
        "repo/workspace_group.rs",
        "repo/billing.rs",
        "repo/warmup.rs",
        "repo/mailbox.rs",
        "jobs/export.rs",
        "repo/user.rs",
    ] {
        assert!(
            has(file),
            "{file} carries annotations but the collector missed it"
        );
    }
    // The three prose mentions of the marker — the rule's definition, the
    // billing module note, and member.rs's own assertion — are descriptions of
    // the convention, not uses of it.
    for annotation in &found {
        assert!(
            !annotation.reason.starts_with("<reason>"),
            "the collector picked up the rule's definition in repo/mod.rs as a site"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. Exactly one caller may enumerate the estate from the beginning
// ─────────────────────────────────────────────────────────────────────────────

/// The module that owns the estate cursor, relative to `crates/*/src`.
///
/// Every other caller has to come through it. This is the whole of task #77 as
/// a one-line rule: `workspace_ids_after(conn, None, …)` is a *fixed prefix* of
/// the estate, because workspace ids are UUIDv7 and sort oldest-first, so a
/// sweep that asks for it visits the same workspaces on every tick for ever and
/// never the rest. Eight sweeps did exactly that.
const ESTATE_CURSOR_OWNER: &str = "repo/sweep.rs";

/// The enumerator whose cursor argument this rule is about.
const ESTATE_ENUMERATOR: &str = "workspace_ids_after";

#[test]
fn only_the_sweep_module_enumerates_the_estate_from_the_beginning() {
    // # Why this is a source rule and not only a database test
    //
    // `tests/sweep_rotation.rs` proves the rotation at 5 000+ workspaces, and it
    // needs a database, several seconds and an estate larger than one page. This
    // needs a text editor. The defect it guards against is a one-token
    // regression — `page.workspaces()` back to `workspace_ids_after(&mut conn,
    // None, …)` — that is invisible on every small database, which is every
    // developer's database.
    let cursors = functions_offering_a_cursor();
    assert!(
        cursors.contains(ESTATE_ENUMERATOR),
        "`{ESTATE_ENUMERATOR}` no longer takes an `after` cursor, so this rule cannot \
         fire. If it was renamed, re-anchor this; if its cursor was removed, that is \
         the finding."
    );

    let mut offenders = Vec::new();
    let mut owner_calls = 0usize;
    for path in shipping_sources() {
        let source = read(&path);
        let label = label(&path);
        // Every call in the file, not the first: an honest call above does not
        // excuse a bare `None` below it, which is the shape `repo/sweep.rs`
        // itself has.
        for arguments in call_arguments(&source, ESTATE_ENUMERATOR) {
            let passes_none = arguments
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|token| token == "None");
            if !passes_none {
                continue;
            }
            if label.ends_with(ESTATE_CURSOR_OWNER) {
                owner_calls += 1;
            } else {
                offenders.push(format!("{label}  {ESTATE_ENUMERATOR}({arguments})"));
            }
        }
    }

    // The positive control. This scan is a string search, and a string search
    // that has stopped matching reports a clean tree. `repo/sweep.rs` wraps to
    // the start of the estate with a literal `None` when the cursor runs past
    // the newest workspace, so there is exactly one legitimate site and the
    // scan must be able to see it.
    assert!(
        owner_calls > 0,
        "the scan found no `{ESTATE_ENUMERATOR}(…, None, …)` anywhere, not even the \
         wrap in `{ESTATE_CURSOR_OWNER}` — so it is matching nothing and would approve \
         a tree that had gone back to enumerating a fixed prefix everywhere"
    );

    assert!(
        offenders.is_empty(),
        "{} caller(s) enumerate the estate from the beginning instead of resuming at \
         their sweep's cursor:\n  {}\n\
         Workspace ids are UUIDv7, so `order by id limit N` with a null cursor is the \
         same N oldest workspaces on every tick and the rest of the estate is never \
         swept — silently, with the tick reporting success. Take the page from \
         `repo::sweep::next_page(conn, SWEEP)` and commit it. Only \
         `{ESTATE_CURSOR_OWNER}` may pass `None`, and only to wrap.",
        offenders.len(),
        offenders.join("\n  ")
    );
}
