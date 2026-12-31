-- ---------------------------------------------------------------------------
-- `invoice_snapshot` gains a system-scope READ arm.
--
-- Numbered 0191 because 0185 and 0190 are already taken; versions need not be
-- contiguous.
--
-- ── The hole ───────────────────────────────────────────────────────────────
--
-- `invoice_snapshot_tenant` (0163) is the only policy on the table and it has
-- one arm:
--
--     using (workspace_id = tp_current_workspace())
--
-- There is no `tp_is_system()` arm, and `invoice_snapshot` is not registered
-- in `rls_exempt_table`. `0185_crypto_invoicing.sql` widened the table without
-- widening the policy, and that is the shape 0171 already found on
-- `workspace`: under `WorkspaceScope::system()` the GUC is empty, so the arm
-- is NULL and the table returns **zero rows** to the one scope whose job is to
-- see the instance.
--
-- It fails closed, so nothing leaks. What it does instead is silently disable
-- crypto settlement entirely:
--
--   `tp_app::services::billing_crypto::CryptoBillingService::apply` resolves
--   the workspace of an incoming webhook from **our own row**, never from the
--   attacker-supplied body — `local_invoice` selects the invoice by the
--   processor's id under `WorkspaceScope::system()`, because at that point in
--   the request nothing yet knows whose invoice it is. With no system arm that
--   select returns `None` for every delivery, so every delivery takes the
--   "an invoice this instance never issued" branch, is recorded `ignored`, and
--   no invoice ever leaves `unpaid`. The customer pays and the invoice stays
--   open. A settlement path that cannot fail loudly is worse than none.
--
-- ── The fix, and why it is a second policy rather than an edit ──────────────
--
-- Migrations here are forward-only and checksum-gated, so 0163 cannot be
-- edited. Permissive policies OR together per command, so a second policy is
-- exactly equivalent to adding an arm — and it lets that arm be narrower than
-- an edit could be.
--
-- **FOR SELECT, not FOR ALL.** The system scope needs to *find* the invoice;
-- it does not need to write one instance-wide. Every crypto write already runs
-- under `WorkspaceScope::system_for(workspace)` — `write_settlement` and
-- `write_payments` both resolve the workspace first and then scope to it — so
-- they satisfy 0163's unchanged USING and WITH CHECK on their own. A `for all`
-- policy would hand a system connection the ability to update or delete any
-- invoice in the instance, and nothing needs that.
--
-- This is not a bypass. `outhey_app` is `nobypassrls` and is not the table
-- owner, and `tp_is_system()` is true only when `app.actor_kind` is `system` —
-- a setting no request principal can reach, applied by `WorkspaceScope` alone.
-- ---------------------------------------------------------------------------

create policy invoice_snapshot_system_read on invoice_snapshot for select to public
    using (tp_is_system());

comment on table invoice_snapshot is
    'The local copy of an invoice, whichever processor issued it (see the '
    'provider column). Readable and writable inside its own tenant context '
    '(invoice_snapshot_tenant), and readable instance-wide by the system scope '
    '(invoice_snapshot_system_read) so a crypto webhook can resolve an invoice '
    'to its workspace from our own row rather than from the delivery body. '
    'Writes are never instance-wide system-scoped.';
