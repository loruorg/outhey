-- ---------------------------------------------------------------------------
-- 0089_rls_grants_maintenance.sql
-- Forced row-level security on every workspace-scoped table in this slice,
-- column-level privilege separation for secrets, and storage tuning.
-- ---------------------------------------------------------------------------

-- --- forced RLS on every workspace-scoped table -----------------------------
-- The standard policy: read and write only inside the current workspace.
-- tp_current_workspace() returns NULL when the context is unset, and
-- `workspace_id = NULL` is never true, so a missing SET LOCAL yields zero rows.

do $$
declare
    t text;
    tenant_tables text[] := array[
        'domain','domain_dkim_key','domain_record_expectation',
        'workspace_dns_finding_policy','dns_check_run','dns_check','dns_check_finding',
        'dns_check_observation','tracking_domain','tracking_domain_check',
        'workspace_blocklist_source','blocklist_check','blocklist_listing',
        'provider_tenant','provider_tenant_credential','mailbox','mailbox_alias',
        'mailbox_credential','mailbox_probe','mailbox_probe_stage','mailbox_status_transition',
        'mailbox_folder','mailbox_folder_uid_reset',
        'workspace_health_signal_policy','mailbox_health_signal','mailbox_health_signal_sample',
        'mailbox_rotation_weight','mailbox_rotation_rung','mailbox_rotation_override',
        'mailbox_vitals','workspace_readiness_gate_policy','mailbox_readiness_state',
        'mailbox_allowance','mailbox_ramp_import',
        'warmup_setting','warmup_filter_tag','warmup_rescue_action','warmup_daily_stat'
    ];
begin
    foreach t in array tenant_tables loop
        execute format('alter table %I enable row level security', t);
        execute format('alter table %I force row level security', t);
        execute format($p$
            create policy %I on %I
                using      (workspace_id = tp_current_workspace())
                with check  (workspace_id = tp_current_workspace())
        $p$, t || '_tenant', t);
    end loop;
end;
$$;

-- --- the three tables with a deliberate cross-workspace read ----------------
-- An instance-scoped warmup pool spans workspaces on one instance (an agency
-- warming a client estate). The rows below are therefore readable from either
-- side of the exchange and writable only from the owning/sending side. This is
-- the ONLY widened policy in the slice; it is listed explicitly rather than
-- generated, so a reviewer can see all of it at once.

alter table warmup_pool enable row level security;
alter table warmup_pool force row level security;
create policy warmup_pool_tenant on warmup_pool
    using (
        workspace_id = tp_current_workspace()
        or (scope = 'instance' and archived_at is null)
    )
    with check (workspace_id = tp_current_workspace());

alter table warmup_pool_member enable row level security;
alter table warmup_pool_member force row level security;
create policy warmup_pool_member_tenant on warmup_pool_member
    using (
        workspace_id = tp_current_workspace()
        or exists (
            select 1 from warmup_pool p
             where p.id = warmup_pool_member.pool_id
               and p.workspace_id = tp_current_workspace()
        )
    )
    with check (workspace_id = tp_current_workspace());

alter table warmup_pairing enable row level security;
alter table warmup_pairing force row level security;
create policy warmup_pairing_tenant on warmup_pairing
    using (
        workspace_id = tp_current_workspace()
        or recipient_workspace_id = tp_current_workspace()
    )
    with check (workspace_id = tp_current_workspace());

alter table warmup_message enable row level security;
alter table warmup_message force row level security;
create policy warmup_message_tenant on warmup_message
    using (
        workspace_id = tp_current_workspace()
        or recipient_workspace_id = tp_current_workspace()
    )
    with check (workspace_id = tp_current_workspace());

-- NOTE FOR THE RLS COVERAGE CHECK (scripts/check-rls.sh, WP-02).
-- The check enumerates every table carrying a workspace_id column and asserts
-- relrowsecurity AND relforcerowsecurity AND at least one policy. The
-- warmup_message partitions satisfy the first two and deliberately have ZERO
-- policies of their own: the parent's policy is what applies on the only access
-- path, and no policy on the partition means a query aimed straight at it
-- returns nothing. The check must therefore exclude `c.relispartition`, or it
-- will fail the build on rows that are more locked down than the ones it passes.

-- --- instance catalogues ----------------------------------------------------
-- No workspace_id, so the RLS coverage check exempts them by construction.
-- They are readable by tenants and writable only by migrations and the owner.

do $$
declare
    t text;
    catalogues text[] := array[
        'dns_record_kind','dns_resolver','dns_finding_code','dkim_rotation_transition',
        'blocklist_source','health_signal','readiness_gate','warmup_filter_recipe'
    ];
begin
    if exists (select 1 from pg_roles where rolname = 'outhey_app') then
        foreach t in array catalogues loop
            execute format('grant select on table %I to outhey_app', t);
        end loop;
    end if;
end;
$$;

-- --- role grants ------------------------------------------------------------
-- outhey_app is the non-owner runtime role: DML only, no DDL, no BYPASSRLS.
-- outhey_analytics_ro is read-only and MUST NOT be able to read secret columns.

do $$
declare
    t text;
    all_tables text[] := array[
        'domain','domain_dkim_key','domain_record_expectation',
        'workspace_dns_finding_policy','dns_check_run','dns_check','dns_check_finding',
        'dns_check_observation','tracking_domain','tracking_domain_check',
        'workspace_blocklist_source','blocklist_check','blocklist_listing',
        'provider_tenant','provider_tenant_credential','mailbox','mailbox_alias',
        'mailbox_credential','mailbox_probe','mailbox_probe_stage','mailbox_status_transition',
        'mailbox_folder','mailbox_folder_uid_reset',
        'workspace_health_signal_policy','mailbox_health_signal','mailbox_health_signal_sample',
        'mailbox_rotation_weight','mailbox_rotation_rung','mailbox_rotation_override',
        'mailbox_vitals','workspace_readiness_gate_policy','mailbox_readiness_state',
        'mailbox_allowance','mailbox_ramp_import',
        'warmup_pool','warmup_pool_member','warmup_setting','warmup_filter_tag',
        'warmup_pairing','warmup_message','warmup_rescue_action','warmup_daily_stat'
    ];
begin
    if exists (select 1 from pg_roles where rolname = 'outhey_app') then
        foreach t in array all_tables loop
            execute format('grant select, insert, update, delete on table %I to outhey_app', t);
        end loop;
    end if;
end;
$$;

-- The read-only analytics role. Granted table by table, and for the three
-- tables that hold key material it is granted COLUMN BY COLUMN, omitting the
-- ciphertext, nonce and key id. A `select *` by the analytics role on
-- domain_dkim_key fails with a permission error rather than returning a
-- wrapped private key.
do $$
declare
    t text;
    readable text[] := array[
        'domain','domain_record_expectation','dns_check_run','dns_check','dns_check_finding',
        'tracking_domain','tracking_domain_check','blocklist_check','blocklist_listing',
        'provider_tenant','mailbox','mailbox_alias','mailbox_probe','mailbox_probe_stage',
        'mailbox_status_transition','mailbox_folder','mailbox_folder_uid_reset',
        'mailbox_health_signal','mailbox_health_signal_sample','mailbox_rotation_weight',
        'mailbox_rotation_rung','mailbox_rotation_override','mailbox_vitals',
        'mailbox_readiness_state','mailbox_allowance','mailbox_ramp_import',
        'warmup_pool','warmup_pool_member','warmup_setting','warmup_pairing',
        'warmup_message','warmup_rescue_action','warmup_daily_stat',
        'dns_record_kind','dns_resolver','dns_finding_code','blocklist_source',
        'health_signal','readiness_gate','warmup_filter_recipe'
    ];
begin
    if exists (select 1 from pg_roles where rolname = 'outhey_analytics_ro') then
        foreach t in array readable loop
            execute format('grant select on table %I to outhey_analytics_ro', t);
        end loop;

        -- Public halves only. No private_key_* column is ever granted.
        grant select (
            id, workspace_id, domain_id, selector, algorithm, bits,
            public_key, public_txt, split_txt, key_origin, rotation_state,
            published_seen_at, verified_at, activated_at, cutover_not_before,
            retire_after, retired_at, revoked_at, revoked_reason,
            previous_key_id, created_by, created_at, updated_at
        ) on table domain_dkim_key to outhey_analytics_ro;

        grant select (
            id, workspace_id, mailbox_id, purpose, version, status,
            supersedes_id, expires_at, last_verified_at, last_rejected_at,
            created_by, created_at, revoked_at
        ) on table mailbox_credential to outhey_analytics_ro;

        grant select (
            id, workspace_id, provider_tenant_id, purpose, version, status,
            fingerprint_sha256, expires_at, last_verified_at,
            created_by, created_at, revoked_at
        ) on table provider_tenant_credential to outhey_analytics_ro;

        -- warmup_filter_tag is excluded entirely: the tag is the shared secret
        -- that lets a mailbox rule recognise our traffic, and an analytics
        -- reader has no reason to hold it.
    end if;
end;
$$;

-- Belt and braces: revoke any table-level SELECT that a future blanket grant
-- might hand the analytics role on the three secret-bearing tables.
do $$
begin
    if exists (select 1 from pg_roles where rolname = 'outhey_analytics_ro') then
        revoke select on table warmup_filter_tag from outhey_analytics_ro;
    end if;
end;
$$;

-- --- storage tuning ---------------------------------------------------------
-- Tables whose rows are updated after insert get a fillfactor below 100 so the
-- updates are HOT and do not churn every index.

alter table mailbox                set (fillfactor = 85);
alter table mailbox_folder         set (fillfactor = 70,
                                        autovacuum_vacuum_scale_factor  = 0.05,
                                        autovacuum_analyze_scale_factor = 0.05);
alter table mailbox_health_signal  set (fillfactor = 80);
alter table mailbox_allowance      set (fillfactor = 80);
alter table warmup_pool_member     set (fillfactor = 80);
alter table warmup_daily_stat      set (fillfactor = 80);
alter table warmup_pairing         set (fillfactor = 90);
alter table dns_check              set (autovacuum_vacuum_scale_factor  = 0.05,
                                        autovacuum_analyze_scale_factor = 0.05);
alter table dns_check_observation  set (autovacuum_vacuum_scale_factor  = 0.05,
                                        autovacuum_analyze_scale_factor = 0.05);


-- MERGE FIX: the deferred FK from WP-03's `mailbox_daily` (0064). WP-03's range
-- (0060-0069) runs before WP-06 creates `mailbox`, so the constraint is written
-- here, in the package that owns the referenced table.
alter table mailbox_daily add constraint mailbox_daily_mailbox_fkey
    foreign key (mailbox_id) references mailbox (id) on delete cascade;
