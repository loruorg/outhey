//! **The binding rule, as an acceptance test.**
//!
//! No number shrinks without a named, clickable, recoverable reason. When 25
//! imported rows become 20 usable leads, the five are named, the reason is
//! given, and they can be recovered — and all of it is computable *before* the
//! write commits, which is the whole difference from a tool that reports the
//! shortfall afterwards as a smaller number.
//!
//! Every assertion here runs against the same pure planner the import job runs,
//! with no database: the reconciliation is a function of the staged rows and
//! the world the planner was handed, and that is exactly what makes it
//! computable before anything is written.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Utc};
use tp_app::jobs::lead_import::{
    DropBucket, DropReasonMeta, DuplicatePolicy, ExistingLead, ImportRules, MappedRow, PlanContext,
    REJECT_COLUMNS, Reconciliation, RowPlan, catalogue_code, default_role_locals, detect_delimiter,
    lead_source_kind, map_row, plan_rows, rejects_csv, stage_csv, suggest_mapping, to_input,
};
use tp_db::repo::import_batch::ImportRowRecord;
use tp_db::repo::lead::{LeadIdentity, WriteMode, normalize_email};
use tp_db::repo::suppression::Hit;
use tp_domain::ids::{ImportBatchId, LeadId};
use uuid::Uuid;

fn at(day: u32) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&format!("2026-06-{day:02}T09:00:00Z"))
        .expect("a fixed instant")
        .with_timezone(&Utc)
}

fn context() -> PlanContext {
    PlanContext {
        role_locals: default_role_locals(),
        now: at(10),
        ..PlanContext::default()
    }
}

fn row(row_number: i64, email: &str) -> MappedRow {
    let mut raw = BTreeMap::new();
    raw.insert("Email".to_owned(), email.to_owned());
    let mut mapping = BTreeMap::new();
    mapping.insert("Email".to_owned(), "email".to_owned());
    map_row(row_number, &raw, &mapping)
}

fn suppression_hit(key: &str, reason: &str, code: &'static str) -> Hit {
    Hit {
        key: key.to_owned(),
        entry_id: None,
        entry_type: "email".to_owned(),
        reason: reason.to_owned(),
        drop_reason_code: code,
        value: None,
        instance_level: false,
    }
}

/// The 25-row file used by most of the assertions below.
fn twenty_five_rows() -> (Vec<MappedRow>, PlanContext) {
    let mut rows: Vec<MappedRow> = (1..=20)
        .map(|index| row(index, &format!("person{index}@target.com")))
        .collect();
    rows.push(row(21, "person1@target.com")); // already in this file
    rows.push(row(22, "mailto:broken@@target.com")); // syntax
    rows.push(row(23, "info@target.com")); // role address
    rows.push(row(24, "jo@throwaway.example")); // disposable
    rows.push(row(25, "gone@target.com")); // unsubscribed

    let mut context = context();
    context
        .disposable_domains
        .insert("throwaway.example".to_owned());
    context.suppressed.insert(
        "25".to_owned(),
        suppression_hit("25", "unsubscribe", "SUPPRESSED_UNSUB"),
    );
    (rows, context)
}

// ─────────────────────────────────────────────────────────────────────────────
// The headline
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn twenty_five_rows_become_twenty_leads_and_the_other_five_are_named() {
    let (rows, context) = twenty_five_rows();
    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
    let sheet = Reconciliation::from_plans(&plans, 25, 0);

    assert_eq!(sheet.rows_in_file, 25);
    assert_eq!(sheet.will_import(), 20);
    assert_eq!(sheet.total_dropped(), 5);

    let named: BTreeMap<&str, i64> = sheet
        .dropped
        .iter()
        .map(|bucket| (bucket.reason_code, bucket.count))
        .collect();
    assert_eq!(
        named,
        [
            ("DISPOSABLE_DOMAIN", 1),
            ("DUPLICATE_IN_FILE", 1),
            ("EMAIL_SYNTAX", 1),
            ("ROLE_ADDRESS", 1),
            ("SUPPRESSED_UNSUB", 1),
        ]
        .into_iter()
        .collect(),
        "every lost row is named, and none is anonymous"
    );
}

#[test]
fn the_sheet_balances_before_anything_is_written() {
    let (rows, context) = twenty_five_rows();
    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
    let sheet = Reconciliation::from_plans(&plans, 25, 0);

    // The arithmetic the database also checks, with two CHECK constraints.
    assert!(sheet.balances());
    assert_eq!(
        sheet.will_create + sheet.will_update + sheet.total_dropped(),
        sheet.rows_parsed
    );
    assert_eq!(
        sheet.rows_parsed + sheet.rows_unparseable,
        sheet.rows_in_file
    );

    // And a sheet that does not balance is detectable rather than plausible.
    let broken = Reconciliation {
        rows_in_file: 30,
        ..sheet
    };
    assert!(!broken.balances());
}

#[test]
fn every_drop_points_at_the_row_it_came_from_so_the_bucket_is_clickable() {
    let (rows, context) = twenty_five_rows();
    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);

    let dropped: Vec<(i64, &str)> = plans
        .iter()
        .filter_map(|plan| plan.reason_code().map(|code| (plan.row_number(), code)))
        .collect();
    assert_eq!(
        dropped,
        vec![
            (21, "DUPLICATE_IN_FILE"),
            (22, "EMAIL_SYNTAX"),
            (23, "ROLE_ADDRESS"),
            (24, "DISPOSABLE_DOMAIN"),
            (25, "SUPPRESSED_UNSUB"),
        ]
    );
}

#[test]
fn every_reason_this_planner_emits_exists_in_the_seeded_catalogue() {
    // `import_row.reason_code` has a foreign key to `drop_reason`; a code the
    // planner invented would be a runtime constraint violation on a live
    // import. Catching it here is cheaper.
    let (rows, context) = twenty_five_rows();
    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
    for plan in &plans {
        if let Some(code) = plan.reason_code() {
            assert_eq!(catalogue_code(code), Some(code), "{code} is not seeded");
        }
    }
    assert_eq!(catalogue_code("SOMETHING_WE_MADE_UP"), None);
}

// ─────────────────────────────────────────────────────────────────────────────
// Recoverable
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn the_policy_buckets_are_the_flippable_ones_and_suppression_is_not() {
    // An operator can decide role addresses are worth mailing. They cannot
    // decide an unsubscribe was a mistake.
    let (rows, context) = twenty_five_rows();

    let permissive = ImportRules {
        exclude_role_addresses: false,
        exclude_disposable: false,
        ..ImportRules::default()
    };
    let plans = plan_rows(&rows, &context, &permissive, "csv_import", None);
    let sheet = Reconciliation::from_plans(&plans, 25, 0);

    assert_eq!(sheet.will_import(), 22, "the two policy buckets came back");
    let named: Vec<&str> = sheet
        .dropped
        .iter()
        .map(|bucket| bucket.reason_code)
        .collect();
    assert!(named.contains(&"SUPPRESSED_UNSUB"), "{named:?}");
    assert!(!named.contains(&"ROLE_ADDRESS"), "{named:?}");
    assert!(sheet.balances());
}

#[test]
fn suppression_cannot_be_switched_off_by_any_rule() {
    let stored = ImportRules::from_stored(
        "fill_empty",
        &serde_json::json!({
            "skip_suppressed": false,
            "exclude_role_addresses": false,
            "exclude_disposable": false,
            "recency_window_days": null
        }),
    );
    assert!(stored.skip_suppressed());
    assert!(!stored.exclude_role_addresses);
    assert_eq!(stored.recency_window_days, None);
}

#[test]
fn a_suppressed_role_address_reports_as_suppressed_not_as_a_flippable_bucket() {
    // Ordering matters: if ROLE_ADDRESS won, flipping that bucket back on would
    // quietly re-include an unsubscribed recipient.
    let rows = vec![row(1, "info@target.com")];
    let mut context = context();
    context.suppressed.insert(
        "1".to_owned(),
        suppression_hit("1", "complaint", "SUPPRESSED_COMPLAINT"),
    );
    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
    assert_eq!(plans[0].reason_code(), Some("SUPPRESSED_COMPLAINT"));
}

// ─────────────────────────────────────────────────────────────────────────────
// Duplicates
// ─────────────────────────────────────────────────────────────────────────────

fn with_existing(last_contacted: Option<DateTime<Utc>>) -> (Vec<MappedRow>, PlanContext, LeadId) {
    let rows = vec![row(1, "jo@target.com")];
    let existing = LeadId::new();
    let email = normalize_email("jo@target.com").expect("valid");
    let mut context = context();
    let mut map = HashMap::new();
    map.insert(
        LeadIdentity::Email(email.sha256),
        ExistingLead {
            id: existing,
            last_contacted_at: last_contacted,
            in_active_campaign: true,
            suppressed: false,
        },
    );
    context.existing = map;
    (rows, context, existing)
}

#[test]
fn a_duplicate_is_an_update_by_default_and_a_named_drop_under_skip() {
    let (rows, context, existing) = with_existing(None);

    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
    match &plans[0] {
        RowPlan::Update { lead_id, mode, .. } => {
            assert_eq!(*lead_id, existing);
            assert_eq!(*mode, WriteMode::FillEmpty);
        }
        other => panic!("expected an update, got {other:?}"),
    }

    let rules = ImportRules {
        duplicate_policy: DuplicatePolicy::Skip,
        ..ImportRules::default()
    };
    let plans = plan_rows(&rows, &context, &rules, "csv_import", None);
    match &plans[0] {
        RowPlan::Drop {
            reason_code,
            existing_lead_id,
            ..
        } => {
            assert_eq!(*reason_code, "DUPLICATE_EXISTING");
            // Clickable: the drop names the lead it collided with.
            assert_eq!(*existing_lead_id, Some(existing));
        }
        other => panic!("expected a drop, got {other:?}"),
    }
}

#[test]
fn recency_never_drops_the_rows_a_refresh_import_exists_to_update() {
    // design-ux-flows §2.6.3: re-importing an updated export of a list you are
    // actively working must not drop exactly the rows it was meant to update —
    // a reconciliation that balanced while doing the opposite of what the
    // operator asked for is the failure this scoping fix prevents.
    let (rows, context, _) = with_existing(Some(at(10) - Duration::days(3)));
    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
    assert!(matches!(plans[0], RowPlan::Update { .. }));

    // Under `allow_duplicate` the same row would create a *new* lead, and there
    // the recency window does apply.
    let rules = ImportRules {
        duplicate_policy: DuplicatePolicy::AllowDuplicate,
        ..ImportRules::default()
    };
    let plans = plan_rows(&rows, &context, &rules, "csv_import", None);
    assert_eq!(plans[0].reason_code(), Some("SUPPRESSED_RECENT_CONTACT"));
}

// ─────────────────────────────────────────────────────────────────────────────
// Staging, mapping, and the rejects file
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn an_unparseable_line_becomes_a_ledger_entry_and_never_fails_the_import() {
    let body = "email,name\njo@target.com,Jo\n\"unterminated,quote\n";
    let (header, staged, unparseable) = stage_csv(body, b',', &BTreeMap::new());
    assert_eq!(header, vec!["email".to_owned(), "name".to_owned()]);
    assert!(unparseable >= 1);
    let parse_errors = staged
        .iter()
        .filter(|row| row.reason_code.as_deref() == Some("PARSE_ERROR"))
        .count();
    assert_eq!(i64::try_from(parse_errors).unwrap_or_default(), unparseable);
    assert!(
        staged
            .iter()
            .all(|row| row.outcome == "pending" || row.reason_code.is_some()),
        "a dropped staging row always carries a reason"
    );
}

#[test]
fn the_detected_delimiter_is_reported_rather_than_assumed() {
    // A mis-detected delimiter is the single most common reason a whole file
    // lands in one column, which is why it is an editable control.
    assert_eq!(detect_delimiter("a,b\n1,2\n"), b',');
    assert_eq!(detect_delimiter("a;b\n1;2\n"), b';');
    assert_eq!(detect_delimiter("a\tb\n1\t2\n"), b'\t');
    assert_eq!(detect_delimiter("a|b\n1|2\n"), b'|');
}

#[test]
fn an_unmapped_column_becomes_a_custom_field_and_is_never_silently_dropped() {
    let headers = vec![
        "Email".to_owned(),
        "First".to_owned(),
        "ICP Score".to_owned(),
        "Work Email".to_owned(),
    ];
    let mapping = suggest_mapping(&headers);
    assert_eq!(mapping.get("Email").map(String::as_str), Some("email"));
    assert_eq!(mapping.get("First").map(String::as_str), Some("first_name"));
    assert_eq!(
        mapping.get("ICP Score").map(String::as_str),
        Some("custom_fields.icp_score")
    );
    // A second column claiming a field already taken becomes a custom field
    // rather than overwriting the first.
    assert_eq!(
        mapping.get("Work Email").map(String::as_str),
        Some("custom_fields.work_email")
    );
}

#[test]
fn a_broken_address_carries_a_one_click_fix_when_there_is_one() {
    let refusal = to_input(&row(1, "mailto:jo@target.com"), "csv_import", None)
        .expect_err("mailto is not an address");
    assert_eq!(refusal.reason_code, "EMAIL_SYNTAX");
    assert_eq!(refusal.suggested_fix.as_deref(), Some("Strip `mailto:`"));

    let refusal = to_input(&row(2, "jo@target.com, sam@target.com"), "csv_import", None)
        .expect_err("two addresses in one cell");
    assert!(
        refusal
            .suggested_fix
            .as_deref()
            .is_some_and(|fix| fix.contains("separate rows"))
    );
}

#[test]
fn the_rejects_file_preserves_every_original_column_byte_for_byte() {
    let batch = ImportBatchId::new();
    let record = ImportRowRecord {
        id: Uuid::now_v7(),
        import_batch_id: batch,
        row_number: 23,
        raw: Some(serde_json::json!({
            "Email": "info@target.com",
            "Notes": "quoted, with a comma",
            "Weird Header": "  spaced  "
        })),
        mapped: None,
        outcome: "dropped".to_owned(),
        reason_code: Some("ROLE_ADDRESS".to_owned()),
        reason_detail: Some("`info@` is a shared mailbox".to_owned()),
        suggested_fix: None,
        lead_id: None,
        existing_lead_id: None,
        repaired_at: None,
        restored_at: None,
        resolved_at: None,
        created_at: at(10),
    };
    let mut catalogue = BTreeMap::new();
    catalogue.insert(
        "ROLE_ADDRESS".to_owned(),
        DropReasonMeta {
            label: "Role address".to_owned(),
            explanation: "Shared mailboxes generate complaints, not replies.".to_owned(),
            is_policy_choice: true,
            is_recoverable: true,
        },
    );

    let header = vec![
        "Email".to_owned(),
        "Notes".to_owned(),
        "Weird Header".to_owned(),
    ];
    let csv = rejects_csv(&header, &[record], &catalogue, batch).expect("renders");
    let mut lines = csv.lines();

    let header_line = lines.next().expect("a header");
    for column in &header {
        assert!(header_line.contains(column), "{header_line}");
    }
    for column in REJECT_COLUMNS {
        assert!(header_line.contains(column), "{header_line}");
    }

    let data = lines.next().expect("one row");
    assert!(data.contains("info@target.com"), "{data}");
    assert!(data.contains("\"quoted, with a comma\""), "{data}");
    assert!(data.contains("  spaced  "), "whitespace survives: {data}");
    assert!(data.contains("23,ROLE_ADDRESS,"), "{data}");
    assert!(data.ends_with(&batch.as_uuid().to_string()), "{data}");
}

// ─────────────────────────────────────────────────────────────────────────────
// After the write
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_loss_that_lands_after_the_write_is_still_a_named_drop() {
    // Verification resolves after the import, so the batch page carries a
    // post-verification delta rather than the operator discovering a smaller
    // number later.
    let projected = Reconciliation {
        rows_in_file: 2_500,
        rows_parsed: 2_494,
        rows_unparseable: 6,
        will_create: 2_313,
        dropped: vec![DropBucket {
            reason_code: "DUPLICATE_EXISTING",
            count: 181,
        }],
        ..Reconciliation::default()
    };
    assert!(projected.balances());

    let resolved = Reconciliation {
        will_create: 2_270,
        dropped: vec![
            DropBucket {
                reason_code: "DUPLICATE_EXISTING",
                count: 181,
            },
            DropBucket {
                reason_code: "VERIFY_INVALID",
                count: 43,
            },
        ],
        ..projected.clone()
    };

    let delta = projected.delta_against(&resolved);
    assert_eq!(
        delta,
        vec![DropBucket {
            reason_code: "VERIFY_INVALID",
            count: 43
        }],
        "the post-write loss is attributed, not absorbed"
    );
}

#[test]
fn chunked_reconciliations_add_up_to_the_whole_file() {
    // The job plans in chunks; the sheet the operator sees is the sum, and it
    // has to balance exactly as a single-pass sheet would.
    let mut whole = Reconciliation::default();
    for chunk in 0..5 {
        let rows: Vec<MappedRow> = (1..=10)
            .map(|index| row(index, &format!("p{chunk}x{index}@target.com")))
            .collect();
        let plans = plan_rows(
            &rows,
            &context(),
            &ImportRules::default(),
            "csv_import",
            None,
        );
        let mut sheet = Reconciliation::from_plans(&plans, 10, 0);
        sheet.rows_in_file = 10;
        whole.absorb(&sheet);
    }
    assert_eq!(whole.rows_in_file, 50);
    assert_eq!(whole.will_import(), 50);
    assert_eq!(whole.total_dropped(), 0);
    assert!(whole.balances());
}

#[test]
fn the_balance_sheet_lines_carry_the_catalogues_own_wording() {
    let (rows, context) = twenty_five_rows();
    let plans = plan_rows(&rows, &context, &ImportRules::default(), "csv_import", None);
    let sheet = Reconciliation::from_plans(&plans, 25, 0);

    let mut catalogue = BTreeMap::new();
    catalogue.insert(
        "ROLE_ADDRESS".to_owned(),
        DropReasonMeta {
            label: "Role address".to_owned(),
            explanation: "Shared mailboxes generate complaints, not replies.".to_owned(),
            is_policy_choice: true,
            is_recoverable: true,
        },
    );
    catalogue.insert(
        "SUPPRESSED_UNSUB".to_owned(),
        DropReasonMeta {
            label: "Unsubscribed".to_owned(),
            explanation: "This recipient unsubscribed.".to_owned(),
            is_policy_choice: false,
            is_recoverable: true,
        },
    );

    let lines = sheet.lines(&catalogue);
    let role = lines
        .iter()
        .find(|line| line.reason_code.as_deref() == Some("ROLE_ADDRESS"))
        .expect("the role bucket");
    assert_eq!(role.label, "Role address");
    assert!(role.is_policy_choice, "the operator can flip this one");

    let unsub = lines
        .iter()
        .find(|line| line.reason_code.as_deref() == Some("SUPPRESSED_UNSUB"))
        .expect("the unsubscribe bucket");
    assert!(
        !unsub.is_policy_choice,
        "an unsubscribe is not the operator's to flip"
    );

    let last = lines.last().expect("a last line");
    assert_eq!(last.section, "will_import");
    assert_eq!(last.row_count, 20);
}

// ─────────────────────────────────────────────────────────────────────────────
// Two closed vocabularies that must be translated, not shared
// ─────────────────────────────────────────────────────────────────────────────

/// The migration that owns `import_batch.source_kind`.
const IMPORT_SQL: &str = include_str!("../migrations/0094_import.sql");
/// The migration that owns `lead.source_kind`.
const LEAD_SQL: &str = include_str!("../migrations/0091_lead.sql");

/// Pull the quoted values out of a named `check (... in ('a','b',...))`.
///
/// Anchored on the constraint name rather than the column, because both files
/// declare the column tens of lines above the constraint and a scan from the
/// declaration would run into some other column's `in (` on the way.
fn permitted(sql: &str, constraint: &str) -> Vec<String> {
    let Some((_, at)) = sql.split_once(constraint) else {
        panic!("`{constraint}` is not in this migration");
    };
    let open = at
        .find(" in (")
        .unwrap_or_else(|| panic!("`{constraint}` has no `in (...)` list"));
    let body = at.get(open..).unwrap_or_default();
    let close = body.find(')').unwrap_or(body.len());
    let list = body.get(..close).unwrap_or_default();
    list.split('\'')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_batch_source_kind_maps_onto_a_source_kind_a_lead_may_hold() {
    // These are two closed vocabularies in two migrations. Six values coincide
    // in spelling and three do not, and `plan_rows` used to be handed the
    // batch's word and pass it straight into `LeadInput`. A CSV upload is
    // `file`; `lead.source_kind` has never permitted `file`; so every CSV
    // import died on `lead_source_kind_chk` at the first row it tried to write
    // and the batch stopped in `applying` having created nothing.
    //
    // This fails the moment a tenth batch source kind is added without a
    // mapping — the fallback keeps the write legal, but the provenance would
    // be wrong and silently so, and this says which value is missing.
    let batch_kinds = permitted(IMPORT_SQL, "import_batch_source_kind_chk");
    let lead_kinds = permitted(LEAD_SQL, "lead_source_kind_chk");
    assert!(
        batch_kinds.len() >= 9 && lead_kinds.len() >= 10,
        "the vocabularies were not parsed out of the migrations: {batch_kinds:?} / \
         {lead_kinds:?}"
    );

    for kind in &batch_kinds {
        let mapped = lead_source_kind(kind);
        assert!(
            lead_kinds.iter().any(|permitted| permitted == mapped),
            "a batch with source_kind `{kind}` maps to `{mapped}`, which \
             `lead_source_kind_chk` does not permit; the apply pass would fail on \
             its first row. Permitted: {lead_kinds:?}"
        );
    }

    // The three that differ, named so a rename cannot quietly re-point them.
    assert_eq!(lead_source_kind("file"), "csv_import");
    assert_eq!(lead_source_kind("url"), "url_source");
    assert_eq!(lead_source_kind("sql"), "sql_source");
}
