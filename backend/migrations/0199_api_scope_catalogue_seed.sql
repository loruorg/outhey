-- 0199_api_scope_catalogue_seed.sql
-- ---------------------------------------------------------------------------
-- Seed `api_scope`. Nothing ever did, and the consequence was total.
--
-- `0010_access_api_key.sql` creates the table, then hangs a constraint trigger
-- (`tp_api_key_scopes_are_known`) off `api_key.scopes` that raises `23514` for
-- any name the table does not carry. The table has been empty on every instance
-- since that migration shipped, so the trigger refused *every* scope in the
-- documented vocabulary: `POST /api_keys` could not mint a key with any scope at
-- all, and `GET /api_keys/scopes` — which reads this table on purpose, so that
-- drift is visible — answered with an empty list.
--
-- `tp_domain::auth::scope::CATALOGUE` (crates/tp-domain/src/auth/scope.rs) has
-- always claimed in its own module doc that it "is also seeded into the
-- `api_scope` table". This migration makes that sentence true. The 47 rows below
-- are generated from that `const`, in its order, and
-- `tests/catalogue_seeding.rs::the_api_scope_table_matches_the_compiled_catalogue`
-- fails the build if the two ever disagree in either direction.
--
-- # Why a migration and not a boot-time seeder
--
-- `plan` / `plan_price` took the other road in `0195`: a boot-time upsert on the
-- application pool. The difference is where the source of truth lives.
--
--   * The plan catalogue is **configuration**. `rls_exempt_table` calls it the
--     "Editable plan catalogue (deploy/plans.toml, SPEC s7.27)" — an operator
--     changes prices without rebuilding, so the seed must run every boot and
--     must therefore run as the application.
--   * The scope vocabulary is **compiled**. It is a `const` slice; there is no
--     file, no environment variable and no admin endpoint that can add a scope.
--     A new scope requires a new binary, and a new binary can carry a new
--     migration. Seeding it at boot would buy nothing and cost a permanently
--     write-capable application role over an authorization vocabulary.
--
-- It also fixes the failure at the only moment that helps: a database that has
-- been migrated can mint keys, whether or not a server has booted against it
-- yet. That is what the two `tests/workspace_group_api_scope.rs` cases needed —
-- they insert an `api_key` directly and never start the boot sequence.
--
-- # Why `no force row level security`, and why that is not a weakening
--
-- 0010 left `api_scope` as the only instance catalogue with `force row level
-- security` **and** a `with check (false)` policy. Forced RLS applies policies
-- to the table owner too, so that pair makes the table writable by *nobody*: not
-- the application, not the migrator, not even the role that created it. Measured
-- on a fresh 94-migration database — as a non-superuser owner,
-- `insert into api_scope` answers "new row violates row-level security policy".
-- The seed only appeared to work in development because the bundled compose
-- connects as a superuser, which bypasses RLS and hides the fault, exactly as
-- 0195 described for the grant it fixed.
--
-- `0089_mail_rls_grants_maintenance.sql` already states the intended posture for
-- this class of table, under the heading "instance catalogues": "readable by
-- tenants and writable only by migrations and the owner." That is precisely what
-- dropping FORCE gives, and it is what the other eight catalogues named in that
-- block already have. So this restores `api_scope` to the documented rule rather
-- than carving an exception out of it.
--
-- Nothing gains write access that did not have it:
--
--   * `outhey_app` is granted `select` and only `select` (0010:21), it is not
--     the owner, and with FORCE dropped the `with check (false)` policy still
--     applies to it. Verified directly: a non-owner role holding an explicit
--     `insert` grant is still refused by the policy. This is a *stronger* gate
--     than the plan catalogue's, where a GRANT is the only lock.
--   * `outhey_analytics_ro` likewise holds `select` only.
--   * The RLS coverage check (scripts/check-rls.sh, WP-02) enumerates tables
--     carrying a `workspace_id` column. `api_scope` has none — it is exempt by
--     construction and registered in `rls_exempt_table` as such — so this does
--     not move the check's answer.
--
-- # Idempotent, and never destructive
--
-- `on conflict (name) do update` so a re-run and a re-applied schema converge,
-- and so a description reworded in a later build lands. No `delete`: a scope
-- withdrawn from the vocabulary must be retired deliberately, because a live
-- `api_key` row may still carry it and `tp_api_key_scopes_are_known` fires on
-- `update of scopes` — removing a row here would turn every future edit of such
-- a key into a `23514`.
-- ---------------------------------------------------------------------------

alter table api_scope no force row level security;

insert into api_scope (name, resource, action, description, implies, is_dangerous, sort_order)
values
    ('workspaces:read', 'workspaces', 'read',
     'Workspace object, preferences, branding, groups.',
     '{}', false, 10),
    ('workspaces:write', 'workspaces', 'write',
     'Change workspace settings, preferences and branding.',
     array['workspaces:read'], false, 20),
    ('members:read', 'members', 'read',
     'Members, invites and roles.',
     '{}', false, 30),
    ('members:write', 'members', 'write',
     'Invite, change roles and remove members.',
     array['members:read'], true, 40),
    ('mailboxes:read', 'mailboxes', 'read',
     'Mailboxes, aliases, per-mailbox settings and health.',
     '{}', false, 50),
    ('mailboxes:write', 'mailboxes', 'write',
     'Per-mailbox settings, pause and resume, test connection.',
     array['mailboxes:read'], false, 60),
    ('mailboxes:connect', 'mailboxes', 'connect',
     'Connect a mailbox. The one scope that introduces new sending capability.',
     '{}', true, 70),
    ('warmup:read', 'warmup', 'read',
     'Warmup settings, pool membership and warmup analytics.',
     '{}', false, 80),
    ('warmup:write', 'warmup', 'write',
     'Change warmup settings and pool membership.',
     array['warmup:read'], false, 90),
    ('domains:read', 'domains', 'read',
     'Domains, DNS checks, tracking domains and deliverability reports.',
     '{}', false, 100),
    ('domains:write', 'domains', 'write',
     'Add domains, rotate DKIM keys, manage tracking domains.',
     array['domains:read'], false, 110),
    ('campaigns:read', 'campaigns', 'read',
     'Campaigns, steps, variants, schedules and subsequences.',
     '{}', false, 120),
    ('campaigns:write', 'campaigns', 'write',
     'Build and edit campaigns. Does not start sending.',
     array['campaigns:read'], false, 130),
    ('campaigns:launch', 'campaigns', 'launch',
     'Activate, resume or stop a campaign, and send test emails.',
     '{}', true, 140),
    ('leads:read', 'leads', 'read',
     'Leads, lists, segments, custom fields and labels.',
     '{}', false, 150),
    ('leads:write', 'leads', 'write',
     'Create, edit, import, move, merge and assign leads.',
     array['leads:read'], false, 160),
    ('leads:export', 'leads', 'export',
     'Emit lead PII in bulk. The scope an auditor asks about.',
     '{}', true, 170),
    ('suppression:read', 'suppression', 'read',
     'Suppression entries.',
     '{}', false, 180),
    ('suppression:write', 'suppression', 'write',
     'Add suppression entries.',
     array['suppression:read'], false, 190),
    ('suppression:unsuppress', 'suppression', 'unsuppress',
     'Remove a suppression entry. Never permitted for complaints or unsubscribes.',
     '{}', true, 200),
    ('inbox:read', 'inbox', 'read',
     'Threads, messages, read state, notes, assignment and reminders.',
     '{}', false, 210),
    ('inbox:write', 'inbox', 'write',
     'Classify, label, note, assign and snooze.',
     array['inbox:read'], false, 220),
    ('inbox:send', 'inbox', 'send',
     'Reply, forward, compose and schedule. Sends mail in the operator''s name.',
     '{}', true, 230),
    ('crm:read', 'crm', 'read',
     'Pipelines, deals and tasks.',
     '{}', false, 240),
    ('crm:write', 'crm', 'write',
     'Create and edit deals and tasks.',
     array['crm:read'], false, 250),
    ('analytics:read', 'analytics', 'read',
     'Every analytics and activity-stream endpoint.',
     '{}', false, 260),
    ('webhooks:read', 'webhooks', 'read',
     'Webhook endpoints and deliveries.',
     '{}', false, 270),
    ('webhooks:write', 'webhooks', 'write',
     'Create, edit and replay webhooks.',
     array['webhooks:read'], false, 280),
    ('automations:read', 'automations', 'read',
     'Automation workflows and runs.',
     '{}', false, 290),
    ('automations:write', 'automations', 'write',
     'Create and edit automations.',
     array['automations:read'], false, 300),
    ('integrations:read', 'integrations', 'read',
     'Third-party connections and field mappings.',
     '{}', false, 310),
    ('integrations:write', 'integrations', 'write',
     'Connect and disconnect third-party integrations.',
     array['integrations:read'], true, 320),
    ('agents:read', 'agents', 'read',
     'AI agents, knowledge bases and approvals.',
     '{}', false, 330),
    ('agents:write', 'agents', 'write',
     'Configure agents and approve their drafts.',
     array['agents:read'], false, 340),
    ('ai:invoke', 'ai', 'invoke',
     'The generation endpoints. Consumes AI credits on a billed instance.',
     '{}', false, 350),
    ('enrichment:invoke', 'enrichment', 'invoke',
     'Lead search, enrichment and verification. Consumes credits or third-party spend.',
     '{}', false, 360),
    ('placement:read', 'placement', 'read',
     'Inbox-placement tests.',
     '{}', false, 370),
    ('placement:write', 'placement', 'write',
     'Run an inbox-placement test.',
     array['placement:read'], false, 380),
    ('billing:read', 'billing', 'read',
     'Subscription, usage and invoices.',
     '{}', false, 390),
    ('billing:write', 'billing', 'write',
     'Change the plan and start a checkout.',
     array['billing:read'], true, 400),
    ('audit:read', 'audit', 'read',
     'The workspace audit log.',
     '{}', false, 410),
    ('jobs:read', 'jobs', 'read',
     'Job list, queue depth and the dead-letter queue.',
     '{}', false, 420),
    ('jobs:write', 'jobs', 'write',
     'Cancel and retry jobs.',
     array['jobs:read'], false, 430),
    ('system:read', 'system', 'read',
     'Instance information, doctor output and queue depth.',
     '{}', false, 440),
    ('api_keys:read', 'api_keys', 'read',
     'List API keys. Never the secret.',
     '{}', false, 450),
    ('api_keys:write', 'api_keys', 'write',
     'Mint, roll and revoke API keys — never with a scope the caller lacks.',
     array['api_keys:read'], true, 460),
    ('config:apply', 'config', 'apply',
     'Apply a configuration-as-code plan.',
     '{}', true, 470)
on conflict (name) do update set
    resource     = excluded.resource,
    action       = excluded.action,
    description  = excluded.description,
    implies      = excluded.implies,
    is_dangerous = excluded.is_dangerous,
    sort_order   = excluded.sort_order;
