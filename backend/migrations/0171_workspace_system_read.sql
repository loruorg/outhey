-- ---------------------------------------------------------------------------
-- `workspace` gains a system-scope READ arm.
--
-- Numbered 0171 for the same reason 0170 explains: versions need not be
-- contiguous, and a distinctive number is a merge that does not have to be
-- resolved.
--
-- ── The hole ───────────────────────────────────────────────────────────────
--
-- `workspace_member_visible` (0004) is the only policy on `workspace`, and its
-- USING clause has three arms, all of them tenant arms:
--
--     id       = tp_current_workspace()
--  or exists (member m where m.workspace_id = workspace.id
--                        and m.user_id = tp_current_user() ...)
--  or (group_id is not null and group_id = tp_current_workspace_group())
--
-- There is no `tp_is_system()` arm, and `workspace` is not registered in
-- `rls_exempt_table`. Under `WorkspaceScope::system()` all three GUCs are
-- empty, so every arm is NULL or false and the table returns **zero rows** to
-- the one scope whose entire job is to see the instance.
--
-- That is fail-closed, so nothing leaked. What it did instead is quietly turn
-- five instance-wide sweeps into no-ops that report success:
--
--   1. **The boot-time keyring coverage check.** `src/cli/run.rs` acquires a
--      system connection, calls `repo::workspace::all_ids`, and hands the
--      result to `crypto::rotate::check_keyring_covers_database`, which loops
--      `for workspace in workspaces` under `system_for`. An empty list means
--      that loop never runs: no `mailbox_credential`, `domain_dkim_key` or
--      `provider_tenant_credential` row is ever inspected, and the instance
--      logs "encryption keyring covers every stored key version" — a claim
--      PRODUCT.md's honesty rules bind — while having inspected nothing.
--      `rotate.rs`'s own doc comment warns about precisely this outcome, and
--      the workspace list it takes in order to avoid it was produced by the
--      read this hole blocks. A refuse-to-boot control that cannot fail is
--      worse than no control, because it is believed.
--   2. **The retention sweep.** `jobs::retention::live_workspaces` selects
--      `id from workspace where deleted_at is null` under a system scope: the
--      hourly tick visited no tenant, so nothing was ever purged.
--   3. **`RetentionService::instance_floor`**, which computes the instance-wide
--      retention maximum by joining `workspace` under a system scope, returned
--      the catalogue default over zero workspaces.
--   4. **The analytics rollup sweep**, `repo::analytics::workspace_ids_after`.
--   5. **Group-scoped ("agency") API keys.** `WorkspaceService::resolve` reads
--      `repo::workspace::find` on a system connection to compare `group_id`;
--      the read returned `None`, so every request presenting an agency key was
--      answered `404 not_found` regardless of the group.
--
-- ── The fix, and why it is a second policy rather than an edit ──────────────
--
-- Migrations here are forward-only and checksum-gated, so 0004 cannot be
-- edited. Permissive policies OR together per command, so a second policy is
-- exactly equivalent to adding an arm — and it lets that arm be narrower than
-- an edit could be.
--
-- **FOR SELECT, not FOR ALL.** Every one of the five callers above is a read.
-- A `for all` policy would also widen USING for UPDATE and DELETE, which is
-- how a system-scope connection acquires the ability to delete any workspace
-- row in the instance; nothing needs that. Workspace mutation stays where it
-- is: inside the tenant's own scope, under 0004's unchanged WITH CHECK.
--
-- This is not a bypass. `outhey_app` is `nobypassrls` and is not the table
-- owner, and `tp_is_system()` is true only when `app.actor_kind` is `system` —
-- a setting no request principal can reach, applied by `WorkspaceScope` alone.
-- The row set this admits is ids and workspace metadata; no tenant data hangs
-- off it, because every other table's policy is keyed on
-- `tp_current_workspace()` and remains empty on this same connection.
-- ---------------------------------------------------------------------------

create policy workspace_system_read on workspace for select to public
    using (tp_is_system());

comment on table workspace is
    'Tenants. Readable by their own members and inside their own context '
    '(workspace_member_visible), and instance-wide by the system scope for '
    'read only (workspace_system_read) — the boot keyring check, the retention '
    'and analytics sweeps, and group-scoped API key resolution. Writes are '
    'never system-scoped.';
