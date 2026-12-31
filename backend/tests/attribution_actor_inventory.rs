//! Every `user_id()` in `v1/`, classified — so a new one cannot arrive unread.
//!
//! # The bug class this exists to stop
//!
//! `Principal::user_id()` returns, for an API key, the id of the person who
//! *minted* it (`ApiKeyPrincipal::created_by_user_id`). That is the right answer
//! to "which account is this request answerable to", which is what the audit log
//! records — the credential that acted, and its owner.
//!
//! It is the wrong answer to "who did this", and writing it into a column that
//! means "who did this" manufactures a record of a person acting. A key minted
//! in March pausing a mailbox in August records a pause by someone who may have
//! left the company in April. PRODUCT.md forbids inventing facts about people,
//! and README carries it as a design principle: **"Never record a person who was
//! not there."** Twenty modules have now been fixed, and `v1/` has **no**
//! [`Verdict::FlaggedPersonColumn`] site left:
//!
//! - `incidents.rs` — an API key acknowledging an incident under its creator's
//!   name (`incident.acknowledged_by` is a foreign key into `app_user`);
//! - `notifications.rs` — `require_person`, where a key resolved through
//!   `user_id()` read and overwrote its creator's quiet hours, and the in-app
//!   feed, which served every user-minted key its creator's own notifications;
//! - `mailboxes.rs` — pause, resume, retire and add-alias;
//! - `provider_tenants.rs` — the blast-radius acknowledgement;
//! - `messages.rs` — `composed_by_user_id` on send/reply/forward and the
//!   canceller of a scheduled message: a sequence sending through a key had
//!   stamped the key's minter as the author of text they never saw;
//! - `leads.rs` — lead and list-member authorship, import-batch authorship and
//!   the reconciliation bucket flip;
//! - `domains.rs`, `webhooks.rs`, `verification.rs`, `warmup.rs` — `created_by`
//!   on the enrolled domain, the webhook, the verification batch and the warmup
//!   pool, plus the redelivery job's `enqueued_by`;
//! - `suppression.rs` — add, bulk-add and remove now record a key as nobody,
//!   with who may call those routes deliberately unchanged;
//! - `gdpr.rs` — the one **refusal** rather than a null, because
//!   `erasure_certificate` has no column that can say a credential asked and no
//!   `update` grant to correct one later. That is a permission change, and it is
//!   documented in that module, on its `require_person`, and in its OpenAPI
//!   responses.
//!
//! The last ten sites, across the eight modules that were reported here rather
//! than fixed, are now closed too — each through the same module-local
//! `acting_person`:
//!
//! - `files.rs` — `file.uploaded_by_user_id`, which is **rendered**:
//!   `FileView` serialises it, so the null reaches a screen and the schema field
//!   says to render it as "Unknown" rather than as a blank that reads "nobody
//!   uploaded this";
//! - `exports.rs` — `job.enqueued_by` on a whole-workspace export, the field
//!   that answers "who took a copy of everything";
//! - `imports.rs` — two different tables, `import_batch.created_by_user_id` and
//!   `import_template.created_by_user_id`;
//! - `lead_lists.rs` — `lead_list.created_by_user_id` and, once per lead,
//!   `lead_list_member.added_by_user_id`;
//! - `providers.rs` — `provider.created_by_user_id`, i.e. who connected the
//!   vendor and set its spend cap;
//! - `segments.rs` — `segment.created_by_user_id`, which is **ownership** and
//!   not merely authorship, because `visibility = 'private'` is private to
//!   whoever it names. That module therefore also refuses `visibility:
//!   "private"` from an API key (`422 visibility_needs_a_person`) and defaults a
//!   key's omitted visibility to `workspace`. **That narrows what a key may do
//!   on `POST /segments`**, and it is stated in that module's docs, on its
//!   handler and in that route's OpenAPI `422`;
//! - `subsequences.rs` — `subsequence.created_by_user_id` on the copy and
//!   `sequence_version.created_by_user_id` on the draft the duplicate opens;
//! - `tags.rs` — `tag.created_by_user_id`.
//!
//! So the honest answer to "can a stored row in `v1/` still claim a person did
//! something an API key did" is now **no**. `FlaggedPersonColumn` is kept, and
//! kept empty, for the same reason [`Verdict::FlaggedPersonalScope`] is: an
//! empty severity class is a finding, and deleting it would silently reclassify
//! the next instance as something milder.
//!
//! # How the two are told apart
//!
//! Not by the accessor's name, which is identical in both cases. By the
//! **destination**:
//!
//! - a column that is a foreign key into `app_user` and is named for an act
//!   (`acknowledged_by`, `created_by`, `composed_by_user_id`,
//!   `actor_user_id`) is a claim that a **person** did the thing, and must be
//!   filled from a `Principal::Session` match — `acting_person` in
//!   `mailboxes.rs`, `require_person` in `incidents.rs`, `notifications.rs`,
//!   `provider_tenants.rs` and `workspace_groups.rs`;
//! - the audit log's actor, and any "which account is this answerable to"
//!   field, wants the credential's owner, and `user_id()` is exactly right;
//! - a lookup of **whose personal data to read or write** (a feed, a policy,
//!   `GET /users/me`) is a third question again: for a key it must resolve to
//!   nobody, because the key's bearer is not its minter.
//!
//! [`Verdict`] is that judgement, recorded per site. Judgement cannot be derived
//! from the source text, so it is written down here — but *which sites exist*
//! is derived from the source on every run, and a site that is not in
//! [`INVENTORY`] fails the build. That is the part that rots otherwise: the
//! idempotency inventory in `tests/idempotency_routes.rs` caught eight
//! unregistered routes the day it started counting against the source, and this
//! file is built the same way for the same reason.
//!
//! This file **asserts no verdict is wrong**, only that none is missing. A site
//! marked [`Verdict::FlaggedPersonColumn`] would be a reported finding in a
//! module this package does not own, recorded rather than fixed here, with a
//! note saying what is at stake — there are none today.
//!
//! Nothing here touches a database: it reads `.rs` files and asserts on text.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// What the site's answer is *for* — the judgement the source cannot carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// `WorkspaceScope::actor().user_id()`, i.e. [`tp_db::Actor::user_id`],
    /// which is `None` for `Actor::ApiKey` **by construction**. Safe whatever
    /// the destination is: a key cannot name a person through it.
    ScopeActor,
    /// `Principal::user_id()`, where the credential's owner is the answer the
    /// destination wants — the audit trail, or an explicit, documented decision
    /// in the owning module that the field records answerability rather than
    /// presence.
    CredentialOwner,
    /// `Principal::user_id()` inside a unit test that pins the accessor still
    /// naming the minter. These are the fix's own regression guards, and they
    /// must keep passing.
    TestPin,
    /// `Principal::user_id()` written into a person column, with no stated
    /// rationale: the shape this file exists to stop, which has now been found
    /// and fixed in twenty modules. Reported rather than fixed **here** — this
    /// is a census, not a patch.
    ///
    /// **Currently empty, and that is the point**, exactly as with
    /// [`Verdict::FlaggedPersonalScope`]: twenty-six sites of this shape have
    /// been found and fixed, the last ten of them in `files.rs`, `exports.rs`,
    /// `imports.rs`, `lead_lists.rs`, `providers.rs`, `segments.rs`,
    /// `subsequences.rs` and `tags.rs`. A site belongs in this class only until
    /// someone decides per column whether the destination asserts a human act.
    #[allow(
        dead_code,
        reason = "an empty severity class is meaningful; deleting it would demote the next instance"
    )]
    FlaggedPersonColumn,
    /// `Principal::user_id()` used to decide **whose** personal data to read or
    /// write. Worse than a fabricated attribution: for a minted key it hands
    /// the bearer another person's data.
    ///
    /// **Currently empty, and that is the point.** Three sites of this shape have
    /// been found and fixed — `incidents.rs`, `notifications.rs`'s policy routes,
    /// and its feed — so the category holds none today. It is kept because an
    /// empty category is a finding ("none outstanding"), whereas a deleted one
    /// silently reclassifies the next instance as something milder.
    #[allow(
        dead_code,
        reason = "an empty severity class is meaningful; deleting it would demote the next instance"
    )]
    FlaggedPersonalScope,
}

/// One line of `v1/` source that calls `.user_id()`, and how many times that
/// exact line appears in that file.
#[derive(Debug)]
struct Site {
    file: &'static str,
    line: &'static str,
    count: usize,
    verdict: Verdict,
    /// Why this verdict. Never empty — a classification with no reason is a
    /// guess, and the next reader cannot tell it from a decision.
    note: &'static str,
}

/// Every `.user_id()` call site in `crates/tp-api/src/v1`, as of this commit.
///
/// Keyed on (file, exact trimmed source line) with a count, rather than on line
/// numbers, so an unrelated edit above a site does not churn this list while a
/// genuinely new site still fails the check.
const INVENTORY: &[Site] = &[
    // ── Safe by construction: Actor::user_id() is None for a key ────────────
    Site {
        file: "agents.rs",
        line: "created_by: scoped.tenant.scope.actor().user_id(),",
        count: 1,
        verdict: Verdict::ScopeActor,
        note: "agent.created_by_user_id is left null for a key rather than borrowing a name",
    },
    Site {
        file: "ai.rs",
        line: "let reviewer = scope.actor().user_id();",
        count: 1,
        verdict: Verdict::ScopeActor,
        note: "a review is a person's act; a key reviews as nobody",
    },
    Site {
        file: "ai.rs",
        line: "scoped.tenant.scope.actor().user_id(),",
        count: 2,
        verdict: Verdict::ScopeActor,
        note: "prompt version authorship",
    },
    Site {
        file: "briefs.rs",
        line: "scoped.tenant.scope.actor().user_id()",
        count: 1,
        verdict: Verdict::ScopeActor,
        note: "`actor_user`, documented as leaving the authorship columns null for a key",
    },
    Site {
        file: "inbox.rs",
        line: "created_by: scoped.tenant.scope.actor().user_id(),",
        count: 1,
        verdict: Verdict::ScopeActor,
        note: "classification rule authorship",
    },
    Site {
        file: "tracking_domains.rs",
        line: "created_by: scoped.tenant.scope.actor().user_id(),",
        count: 1,
        verdict: Verdict::ScopeActor,
        note: "tracking domain authorship",
    },
    Site {
        file: "threads.rs",
        line: "let filter = query.to_filter(actor.user_id())?;",
        count: 2,
        verdict: Verdict::ScopeActor,
        note: "`actor` is `scope.actor()`, and this is a filter (\"assigned to me\"), not a \
               written record",
    },
    // ── The credential's owner is the right answer ──────────────────────────
    Site {
        file: "users.rs",
        line: ".user_id()",
        count: 1,
        verdict: Verdict::CredentialOwner,
        note: "`GET /users/me` answers for the account the key belongs to, and 404s for a key \
               with no creator — it describes the credential's owner rather than claiming they \
               acted",
    },
    Site {
        file: "provider_tenants.rs",
        line: "created_by: scoped.principal().user_id(),",
        count: 1,
        verdict: Verdict::CredentialOwner,
        note: "an explicit decision, written out above `require_person` in that module: \
               `created_by` on a tenant records answerability, and the presence claim \
               (`blast_radius_ack_by`) is checked separately",
    },
    Site {
        file: "warmup.rs",
        line: "let actor = scoped.principal().user_id();",
        count: 3,
        verdict: Verdict::CredentialOwner,
        note: "an explicit decision, stated in a comment at the enable site: `opt_in_by` records \
               which account the enrolment is answerable to. Re-read it if warmup enrolment ever \
               starts being rendered as \"X enrolled this mailbox\"",
    },
    // ── The fix's own regression guards ─────────────────────────────────────
    Site {
        file: "gdpr.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for the subject-request fix. `gdpr.rs` now takes `require_person`: \
               `erasure_certificate.requested_by_user_id` is the requester on a signed compliance \
               document and the table has no `actor_kind`, so a key can neither be named nor \
               honestly nulled — it is refused. That is a permission change, stated in that \
               module's docs and in its OpenAPI responses",
    },
    Site {
        file: "suppression.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for the add/bulk/remove fix: attribution goes through `acting_person`, \
               so `created_by_user_id` and `removed_by_user_id` are null for a key rather than \
               naming its minter. Who may call these routes is deliberately unchanged — a machine \
               maintaining a do-not-contact list is the designed use, and `suppression:unsuppress` \
               already exists to grant removal to a key on purpose",
    },
    Site {
        file: "incidents.rs",
        line: "api_key_principal(Some(minter)).user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "pins that attribution still names the minter, which is what the audit log wants",
    },
    Site {
        file: "notifications.rs",
        line: "assert_eq!(key.user_id(), Some(minter), \"attribution is unchanged\");",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for the notification policy fix",
    },
    Site {
        file: "provider_tenants.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for the blast-radius acknowledgement fix",
    },
    Site {
        file: "mailboxes.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for the pause/resume/retire/alias fix: the accessor still names the \
               minter, and `acting_person` still answers None for the same key",
    },
    Site {
        file: "messages.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for the `composed_by_user_id` fix: an API key sending through the API \
               no longer stamps the key's minter as the author of the email",
    },
    Site {
        file: "leads.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for lead create, import batch authorship and the bucket flip",
    },
    Site {
        file: "domains.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for domain.created_by",
    },
    Site {
        file: "webhooks.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for webhook.created_by and the redelivery job's enqueued_by",
    },
    Site {
        file: "warmup.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for warmup_pool.created_by — it pins the other half too, that \
               `opt_in_by` in the same module deliberately keeps naming the credential's owner",
    },
    Site {
        file: "verification.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for provider_batch.created_by_user_id",
    },
    // ── The last ten flagged sites, now fixed: their pins ───────────────────
    //
    // Each of the eight modules below carried a `Verdict::FlaggedPersonColumn`
    // entry until this pass. Every one is now attributed through a module-local
    // `acting_person`, and what is left in each is the unit test that pins the
    // difference between the two accessors — the regression guard, not the
    // regression.
    Site {
        file: "files.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for file.uploaded_by_user_id (0020_platform_file.sql:23). This one is \
               rendered: `FileView` serialises the column, so the schema field now says to show \
               null as \"Unknown\" — a blank beside \"Uploaded by\" would read as \"nobody \
               uploaded this\", which is false",
    },
    Site {
        file: "exports.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for job.enqueued_by on a whole-workspace export — the schema itself \
               calls that column \"user.id when operator-triggered, else NULL\" \
               (0060_queue_job.sql:32), so null is the value it was designed to hold for a \
               non-operator enqueue",
    },
    Site {
        file: "imports.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for two different tables: import_batch.created_by_user_id \
               (0094_import.sql:43) and import_template.created_by_user_id (0094_import.sql:9). \
               Neither has an `actor_kind` column, so the null understates — it says no person \
               acted, not which credential did — and the audit log is where the credential is \
               named. Understating is the survivable half; the previous value asserted something \
               false. Adding `actor_kind` to those two tables is the schema fix that would let \
               the row say what the audit log says",
    },
    Site {
        file: "lead_lists.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for lead_list.created_by_user_id (0092_lead_list_segment.sql:13) and \
               lead_list_member.added_by_user_id (line 36). The membership row is the sharper \
               of the two — it is written per lead, so one sync wrote thousands of rows each \
               naming the minter as having added that lead by hand. `added_via = 'api'` still \
               records that a machine did it",
    },
    Site {
        file: "providers.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for provider.created_by_user_id (0096_provider.sql:48) — who connected \
               the vendor and set its spend cap. The column is written on insert only (the \
               upsert's `do update` set does not touch it), so a key reconfiguring an existing \
               provider does not erase the original configurer",
    },
    Site {
        file: "segments.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for segment.created_by_user_id (0092_lead_list_segment.sql:72) — and \
               this one was ownership, not only authorship: `visibility = 'private'` is private \
               to whoever that column names, so a key was manufacturing its minter's private \
               segment. The module now also refuses `visibility: \"private\"` from a key (422 \
               `visibility_needs_a_person`) and gives a key's omitted visibility `workspace` \
               rather than the session default. That narrows what a key may do on POST \
               /segments, and it is declared in that module's docs, on its handler and in that \
               route's OpenAPI 422",
    },
    Site {
        file: "subsequences.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for duplicating a sub-sequence: subsequence.created_by_user_id \
               (0105_subsequence.sql:33) on the copy and sequence_version.created_by_user_id \
               (0101_sequence.sql:376) on the draft the duplicate opens through `ensure_draft`. \
               The second is what a campaign's history renders as \"who opened this draft\"",
    },
    Site {
        file: "tags.rs",
        line: "key.user_id(),",
        count: 1,
        verdict: Verdict::TestPin,
        note: "same pin, for tag.created_by_user_id (0021_platform_tag.sql:16) — tags are the \
               vocabulary a whole workspace then argues about, and its author is a claim about \
               a person",
    },
    // ── Reported: whose data, decided from a credential ─────────────────────
    //
    // `GET /notifications` was here, and is now FIXED: it takes `require_person`,
    // the same guard the policy routes in that module already used. It had asked
    // `Principal::user_id()`, which returns an API key's *minter*, so the `404`
    // arm fired only for instance-provisioned keys and every user-minted key was
    // served its creator's own feed.
    //
    // The entry is deleted rather than marked resolved, because this inventory is
    // checked in **both** directions — a site the source no longer has fails the
    // build. That is how this fix was caught: the removal broke the test, with a
    // message naming the stale line. Keep it that way.
];

/// Read every `.rs` under `v1/` and count the `.user_id()` lines, as text.
///
/// Deliberately textual, like the idempotency census: what is being guarded is
/// that a human classified each site, and a type-aware scan would still not
/// know what a column *means*.
fn census() -> BTreeMap<(String, String), usize> {
    let v1 = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/tp-api/src/v1");
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut stack: Vec<PathBuf> = vec![v1];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("v1/ is readable") {
            let path = entry.expect("a readable entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let file = path
                .file_name()
                .expect("a named file")
                .to_string_lossy()
                .into_owned();
            let source = std::fs::read_to_string(&path).expect("a readable module");
            for line in source.lines() {
                let trimmed = line.trim();
                // Doc comments and prose discuss `user_id()` constantly — the
                // fixes are all documented in place — and none of that is a
                // call site.
                if trimmed.starts_with("//") {
                    continue;
                }
                if trimmed.contains(".user_id()") {
                    *found.entry((file.clone(), trimmed.to_owned())).or_default() += 1;
                }
            }
        }
    }
    found
}

#[test]
fn every_user_id_call_site_in_v1_is_classified() {
    let found = census();
    assert!(
        !found.is_empty(),
        "the scan found no `.user_id()` anywhere in v1/, which means the scan is broken — and a \
         broken scan passes this file while proving nothing"
    );

    let expected: BTreeMap<(String, String), usize> = INVENTORY
        .iter()
        .map(|site| ((site.file.to_owned(), site.line.to_owned()), site.count))
        .collect();

    let mut unregistered = Vec::new();
    for ((file, line), count) in &found {
        match expected.get(&(file.clone(), line.clone())) {
            None => unregistered.push(format!("{file}: {line}   (x{count}) — NEW, unclassified")),
            Some(known) if known != count => unregistered.push(format!(
                "{file}: {line}   — inventory says x{known}, source has x{count}"
            )),
            Some(_) => {}
        }
    }
    let mut vanished = Vec::new();
    for (file, line) in expected.keys() {
        if !found.contains_key(&(file.clone(), line.clone())) {
            vanished.push(format!(
                "{file}: {line}   — in the inventory, gone from the source"
            ));
        }
    }

    assert!(
        unregistered.is_empty(),
        "a `.user_id()` call site in v1/ is not in this file's inventory.\n\nBefore adding it, \
         answer the question this file exists to ask: does the destination record WHO DID IT (a \
         person — then match on `Principal::Session`, as `acting_person` and `require_person` do, \
         because for an API key `user_id()` names whoever minted it and they were not there), or \
         WHICH ACCOUNT IS ANSWERABLE (the audit log — then `user_id()` is right)?\n\nThen add it \
         with a verdict and a note:\n  {}",
        unregistered.join("\n  ")
    );
    assert!(
        vanished.is_empty(),
        "the inventory lists a call site the source no longer has. If it was fixed, delete the \
         entry; if it moved, update it — a stale inventory is how the next one gets \
         missed:\n  {}",
        vanished.join("\n  ")
    );
}

#[test]
fn every_classification_says_why() {
    for site in INVENTORY {
        assert!(
            !site.note.trim().is_empty(),
            "{}: `{}` is classified {:?} with no reason given",
            site.file,
            site.line,
            site.verdict
        );
    }
}

#[test]
fn mailboxes_attributes_through_acting_person_and_not_through_the_credential() {
    // The specific regression this file was written for. `pause`, `resume`,
    // `retire` and `add_alias` each took `scoped.principal().user_id()` and
    // wrote it into `mailbox_status_transition.actor_user_id` /
    // `mailbox_alias.created_by`, both foreign keys into `app_user`: an API key
    // pausing a mailbox recorded its minter as having paused it.
    //
    // The module is now held at zero `.user_id()` call sites in shipping code —
    // every attribution it writes goes through `acting_person`, which matches
    // on `Principal::Session` and answers `None` for a key. The one site left is
    // the unit test that pins the difference between the two accessors, which is
    // why the rule is "classified `TestPin`" rather than "absent": a stricter
    // rule would forbid the regression guard along with the regression.
    let found = census();
    let pinned: BTreeMap<(String, String), Verdict> = INVENTORY
        .iter()
        .map(|site| ((site.file.to_owned(), site.line.to_owned()), site.verdict))
        .collect();
    let offenders: Vec<String> = found
        .iter()
        .filter(|((file, _), _)| file == "mailboxes.rs")
        .filter(|((file, line), _)| {
            pinned.get(&(file.clone(), line.clone())) != Some(&Verdict::TestPin)
        })
        .map(|((_, line), count)| format!("{line}   (x{count})"))
        .collect();
    assert!(
        offenders.is_empty(),
        "`mailboxes.rs` calls `.user_id()` in shipping code again. Every attribution in that \
         module must go through `acting_person(scoped.principal())`, which is `None` for an API \
         key — an API key acting is legitimate, recording it as a person is not:\n  {}",
        offenders.join("\n  ")
    );
}
