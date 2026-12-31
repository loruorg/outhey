-- ---------------------------------------------------------------------------
-- Privacy directives: the standing instructions a data subject attaches to
-- themselves that are NOT erasure.
--
-- WHY THIS TABLE EXISTS AT ALL
--
-- `0170_data_lifecycle.sql` gave this instance a real right to erasure — a job,
-- a tombstone, a suppression hash and a signed certificate. Erasure is one
-- right out of two statutes' worth, and it is the only one the schema could
-- express. Everything else a subject may demand has, until now, had nowhere to
-- be recorded:
--
--   * GDPR Art. 18 — restriction of processing. "Do not use my data, but do not
--     delete it either." Erasure is the wrong answer and refusing is not an
--     answer.
--   * GDPR Art. 21(2) — objection to direct marketing. Absolute: there is no
--     balancing test, and the controller must stop.
--   * CPRA §1798.120 — opt out of the SALE or SHARING of personal information.
--   * CPRA §1798.121 — limit the use and disclosure of SENSITIVE personal
--     information.
--
-- The CPRA pair have no GDPR equivalent, and that is the point of a separate
-- `regime` column rather than one undifferentiated "privacy flag": conflating
-- the two statutes would let an instance report a §1798.120 opt-out as though
-- it discharged an Art. 21 objection, which it does not, or honour an Art. 18
-- restriction by ceasing a "sale" it never made. They are different laws with
-- different triggers and different consequences, and the register has to be
-- able to say which one it is holding.
--
-- WHAT IS DELIBERATELY NOT HERE
--
-- The address. `subject_sha256` is the same sha256(normalised address) that
-- `lead.email_sha256`, `suppression_entry.value_sha256`, `lead_tombstone` and
-- `erasure_certificate` already carry. A register of everyone who has objected
-- to marketing is itself a marketing list, and this one cannot be enumerated:
-- the only way in is to hash an address you already have.
--
-- WHAT ENFORCES IT
--
-- Two of the four kinds are enforced by an existing mechanism and two are not,
-- and the difference is stated in a column (`enforcement`) rather than in a
-- comment somebody will contradict:
--
--   * `processing_restriction` and `marketing_objection` cause the recording
--     path to write a hash-only `suppression_entry`, which
--     `tp_db::repo::suppression::check` already consults on every enqueue and
--     every send. Those two stop mail leaving.
--   * `sale_opt_out` and `sensitive_pi_limit` are recorded and readable and
--     nothing in this build consults them automatically, because this build
--     ships no code that sells or shares personal information — the operator's
--     own enrichment provider, CRM sync or exported CSV is where a disclosure
--     would happen, and none of those is a path this instance controls. The
--     register is the mechanism; consulting it is the operator's obligation,
--     and `docs/self-host/privacy.md` says so in those words.
--
-- Numbered 0190 rather than 0185: several packages are landing in the 0180s and
-- a distinctive number is a merge that does not have to be resolved.
-- ---------------------------------------------------------------------------

create table privacy_directive (
    id             uuid        primary key,
    workspace_id   uuid        not null references workspace(id) on delete cascade,

    -- sha256 of the normalised address. The only identifier, by design.
    subject_sha256 bytea       not null check (octet_length(subject_sha256) = 32),

    -- Which standing instruction this is.
    kind           text        not null check (kind in (
        'processing_restriction',  -- GDPR Art. 18
        'marketing_objection',     -- GDPR Art. 21(2)
        'sale_opt_out',            -- CPRA §1798.120 (sale OR sharing)
        'sensitive_pi_limit'       -- CPRA §1798.121
    )),

    -- The statute the subject invoked. Not derivable from `kind` in every case:
    -- a subject in California may object to marketing, and a subject in the EU
    -- may demand a sale opt-out contractually. Recorded as asserted.
    regime         text        not null check (regime in ('gdpr', 'ccpa', 'other')),

    -- Whether this build makes the directive bite, and how. A directive whose
    -- enforcement is 'register_only' is a record the operator must act on; one
    -- that is 'suppression' has already stopped mail leaving.
    enforcement    text        not null check (enforcement in ('suppression', 'register_only')),

    -- How the instruction arrived. 'gpc' is the Global Privacy Control signal,
    -- which CPRA §1798.135(b) requires be treated as a valid opt-out request.
    source         text        not null check (source in (
        'web_form', 'email', 'phone', 'api', 'operator', 'gpc'
    )),

    -- When the subject asked, which may predate when it was recorded.
    requested_at   timestamptz not null,
    recorded_at    timestamptz not null,

    -- WHO recorded it. Unlike `erasure_certificate`, this table has BOTH an
    -- actor kind and both credential columns — deliberately, because a CPRA
    -- opt-out must be accepted from an unattended intake form and a schema that
    -- can only name a person would force either a refusal or a lie. `system` is
    -- reserved for an instance-initiated record; neither id is set for it.
    actor_kind     text        not null check (actor_kind in ('user', 'api_key', 'system')),
    recorded_by_user_id    uuid references app_user(id) on delete set null,
    recorded_by_api_key_id uuid references api_key(id)  on delete set null,

    -- The intake reference: a form submission id, a ticket, a message id.
    -- Free text, and it must not be an address — see the CHECK below.
    evidence_ref   text        check (evidence_ref is null or position('@' in evidence_ref) = 0),

    -- Withdrawal. A subject may opt back in; the row is kept so the register
    -- can show that the instruction existed and when it stopped applying.
    revoked_at        timestamptz,
    revoked_by_user_id uuid     references app_user(id) on delete set null,
    revocation_reason text,

    -- An actor kind and its credential must agree. The failure this prevents is
    -- the one `erasure_certificate` had no way to prevent: a row that names a
    -- person while claiming the instance acted.
    constraint privacy_directive_actor_agrees check (
        (actor_kind = 'user'    and recorded_by_user_id is not null
                                and recorded_by_api_key_id is null)
     or (actor_kind = 'api_key' and recorded_by_api_key_id is not null)
     or (actor_kind = 'system'  and recorded_by_user_id is null
                                and recorded_by_api_key_id is null)
    ),
    -- A withdrawal carries its reason, so the register never shows an
    -- instruction that stopped applying for no stated cause.
    constraint privacy_directive_revocation_reasoned check (
        (revoked_at is null) = (revocation_reason is null)
    )
);

-- One live directive of each kind per subject. The partial unique index is what
-- makes `POST /gdpr/directives` idempotent by construction rather than by an
-- Idempotency-Key: a form that double-submits records one opt-out.
create unique index privacy_directive_live_uidx
    on privacy_directive (workspace_id, subject_sha256, kind)
    where revoked_at is null;

-- "Has this person opted out?" — one indexed probe on a hash.
create index privacy_directive_subject_idx
    on privacy_directive (workspace_id, subject_sha256);

-- The register screen, newest first.
create index privacy_directive_ws_idx
    on privacy_directive (workspace_id, recorded_at desc);

alter table privacy_directive enable row level security;
alter table privacy_directive force  row level security;
create policy privacy_directive_tenant on privacy_directive
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

-- No DELETE grant. A withdrawn directive is revoked, never removed: "we have no
-- record of your opt-out" must not be reachable by a successful DELETE.
grant select, insert, update on privacy_directive to outhey_app;

comment on table privacy_directive is
    'Standing privacy instructions that are not erasure: GDPR Art. 18 restriction and '
    'Art. 21(2) marketing objection, CPRA 1798.120 sale/sharing opt-out and 1798.121 '
    'sensitive-PI limit. The subject is a sha256, never an address. Two kinds are '
    'enforced by a suppression entry; two are a register the operator must consult.';

comment on column privacy_directive.regime is
    'The statute the subject invoked. Separate from `kind` because GDPR and CCPA are '
    'not the same law and a register that flattened them would let a sale opt-out be '
    'reported as though it discharged an Art. 21 objection.';

comment on column privacy_directive.enforcement is
    'suppression = this build already stops mail for it. register_only = nothing in '
    'this build consults it automatically, because no code here sells or shares; the '
    'operator must gate their own disclosure paths on it.';

comment on column privacy_directive.evidence_ref is
    'Intake reference. Constrained to carry no `@` so a register of people who opted '
    'out cannot become a list of their addresses by way of a free-text column.';


-- ── No event type is seeded here, and that is a decision ───────────────────
--
-- The obvious next move is a `privacy_directive_recorded` webhook, so an
-- operator's CRM learns that a disclosure must stop. It is not taken, because
-- `event.type` is a foreign key into `webhook_event_type` and the catalogue has
-- two halves that `tests/webhook_catalog.rs` holds equal: the seeded rows and
-- `tp_app::services::webhook::EVENT_CATALOG`. Seeding a row without the Rust
-- entry publishes a subscribable event nothing emits and nothing validates —
-- the "complete work nothing can reach" failure, in its subscription-shaped
-- form. Adding the Rust entry means editing a module this change does not own.
--
-- So the register is polled, not pushed: `GET /gdpr/directives` and
-- `GET /gdpr/directives/check`. `docs/self-host/privacy.md` says exactly that,
-- rather than implying a notification that does not exist.

-- Harden anything the statements above touched (see 0001). Idempotent.
select tp_harden_all_partitions();
