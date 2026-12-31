-- Confirmed available on the target image (HANDOFF.md): pgcrypto, uuid-ossp, citext, pg_trgm, btree_gin.
create extension if not exists pg_trgm;
create extension if not exists pgcrypto;   -- digest() for suppression hashes computed in-database

-- The one native enum in this slice. SPEC.md §3.2: fixed at creation, immutable, exactly three.
create type lead_label_polarity as enum ('positive', 'neutral', 'negative');

create table drop_reason (
    code              text        primary key,
    phase             text        not null,
    label             text        not null,
    explanation       text        not null,
    -- Can the operator flip this bucket back on from the reconciliation screen?
    is_policy_choice  boolean     not null default false,
    -- Is a row dropped for this reason restorable from retained staging data?
    is_recoverable    boolean     not null default true,
    -- Ordering in the reconciliation balance sheet.
    display_order     integer     not null,
    added_in_version  text        not null default 'v1',
    constraint drop_reason_code_shape_chk check (code ~ '^[A-Z][A-Z0-9_]{2,47}$'),
    constraint drop_reason_phase_chk check (phase in (
        'parse', 'identity', 'suppression', 'policy', 'verification', 'provider', 'lifecycle'
    )),
    constraint drop_reason_display_order_chk check (display_order > 0)
);

create unique index drop_reason_display_order_idx on drop_reason (display_order);

comment on table drop_reason is
  'Closed, versioned reason vocabulary shared by import reconciliation, campaign admission, '
  'the rejects CSV, the API and webhooks. Adding a row is a versioned API change (flow-leads §3.7). '
  'Never write free text here; free text goes in the accompanying reason_detail column.';

insert into drop_reason (code, phase, label, explanation, is_policy_choice, is_recoverable, display_order) values
 ('PARSE_ERROR',               'parse',        'Unparseable row',                'The row could not be parsed with the detected delimiter, quote character and encoding.', false, true,  10),
 ('MISSING_REQUIRED',          'parse',        'No email, no finder configured',  'The row has no email address and no find.email chain is configured to derive one.',      false, true,  20),
 ('FIELD_TYPE_MISMATCH',       'parse',        'Value does not fit the field',    'A mapped value could not be cast to the declared type of its target field.',             false, true,  30),
 ('CUSTOM_FIELD_LIMIT',        'parse',        'Custom field limit reached',      'Creating this column would exceed the workspace custom field limit.',                    false, true,  40),
 ('EMAIL_SYNTAX',              'identity',     'Email syntax invalid',            'The address is not a syntactically valid RFC 5322 mailbox.',                             false, true,  50),
 ('EMAIL_MX_MISSING',          'identity',     'Domain has no mail exchanger',    'The registrable domain publishes no MX and no A/AAAA fallback, so no mail can be delivered.', false, true, 60),
 ('DUPLICATE_IN_FILE',         'identity',     'Duplicate within this file',      'The same identity appears earlier in this file; the first occurrence was kept.',         false, true,  70),
 ('DUPLICATE_EXISTING',        'identity',     'Already in this workspace',       'A lead with this identity already exists and the duplicate policy is skip.',             true,  true,  80),
 ('SUPPRESSED_BLOCKLIST',      'suppression',  'On the suppression list',         'This address, its domain or its company is on the workspace suppression list.',          false, true,  90),
 ('SUPPRESSED_UNSUB',          'suppression',  'Unsubscribed',                    'This recipient unsubscribed. The decision is theirs and is not reversible by the operator.', false, true, 100),
 ('SUPPRESSED_BOUNCE',         'suppression',  'Hard bounced previously',         'A previous send to this address hard bounced.',                                          false, true, 110),
 ('SUPPRESSED_COMPLAINT',      'suppression',  'Filed a spam complaint',          'This recipient filed a complaint. Not reversible by the operator.',                      false, true, 120),
 ('SUPPRESSED_RECENT_CONTACT', 'suppression',  'Contacted recently',              'Contacted within the recency window. Applies only to rows that would be created new or newly added to a campaign.', true, true, 130),
 ('ROLE_ADDRESS',             'policy',        'Role address',                    'Shared mailboxes such as info@ or sales@ generate complaints more often than replies.',   true,  true,  140),
 ('DISPOSABLE_DOMAIN',        'policy',        'Disposable domain',               'The domain is on the disposable/throwaway provider list.',                               true,  true,  150),
 ('VERIFY_INVALID',           'verification',  'Verification says invalid',       'Sending here bounces. Bounces are the fastest way to lose a sending domain.',             false, true,  160),
 ('VERIFY_RISKY_HELD',        'verification',  'Verification says risky',         'Accepted but flagged. Opting in raises bounce risk.',                                     true,  true,  170),
 ('VERIFY_UNKNOWN_HELD',      'verification',  'Verification inconclusive',       'A failed check is not a pass.',                                                          true,  true,  180),
 ('PROVIDER_ERROR',           'provider',      'Provider error',                  'The provider returned an error that is not an answer. No cost was recorded.',             false, true,  190),
 ('BUDGET_STOP',              'provider',      'Stopped by a budget cap',         'A spend cap stopped the run. Completed rows were kept; raise the cap and resume.',        true,  true,  200),
 ('RATE_LIMIT_DEFERRED',      'provider',      'Deferred by rate limiting',       'The provider rate-limited us. The row is deferred, not dropped.',                        false, true,  210),
 ('CANCELLED',                'lifecycle',     'Cancelled by an operator',        'The run was cancelled before this row was processed.',                                   false, true,  220),
 ('MERGED',                   'lifecycle',     'Merged into another lead',        'This lead was merged into a surviving lead; its values live on in provenance.',          false, true,  230),
 ('RECYCLED',                 'lifecycle',     'Deleted to the recycle bin',      'Deleted by an operator. Restorable until the recycle window expires.',                   false, true,  240),
 ('ERASED',                   'lifecycle',     'Erased on request',               'Erased under a data-subject request. Only a suppression hash remains.',                  false, false, 250);

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('drop_reason',
     'Seeded, additively extensible reason catalogue, FK-referenced from three slices.');
