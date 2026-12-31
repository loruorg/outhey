-- `drop_reason = 'PLAN_LIMIT'` — the word the import ledger had no way to say.
--
-- The apply pass of a lead import (`tp_app::jobs::lead_import::apply_chunk`)
-- writes leads directly with `repo::lead::insert`. It did so with no entitlement
-- check of any kind, while `LeadService::confirm_import`'s doc comment asserted
-- the opposite — that "each individual lead is still guarded, `Self::create`
-- carries the atomic check". `create` does carry it; the apply pass does not
-- call `create`. The only gate was the batch-level pre-check in `confirm_import`
-- against the reconcile pass's *projected* `will_create`, which two batches
-- confirmed in the same minute both pass.
--
-- Guarding the write means some rows in a confirmed batch may not be created.
-- Every row in an import must land in exactly one bucket — `finish_phase`
-- refuses to advance a batch whose reconciliation does not balance — so a
-- refused row needs a code, and `drop_reason` is a closed vocabulary
-- (0090_lead_extensions_lookup.sql): inventing a value in Rust would be a
-- foreign-key violation at the worst moment, halfway through someone's import.
--
-- Why not reuse an existing code:
--
--   * 'BUDGET_STOP' is the enrichment/verification *spend* cap. It says "raise
--     the cap and resume", and there is no cap to raise here — the answer is a
--     different plan. The reconciliation screen groups by this code, so the two
--     would be one bucket offering the wrong remedy.
--   * 'CUSTOM_FIELD_LIMIT' is the workspace's column limit, a parse-phase fact
--     about the file's shape rather than about how many people are stored.
--
-- The flags, chosen rather than defaulted:
--
--   * `is_policy_choice = false`. A policy choice is one the operator can flip
--     back on from the reconciliation screen — role addresses, disposable
--     domains, recency. A plan ceiling is not toggleable, and rendering it with
--     a switch that cannot work would be a lie in the UI.
--   * `is_recoverable = true`. The rows are in the rejects file with every
--     original column byte-for-byte, so upgrading the plan and re-importing
--     recovers exactly them. Nothing is lost, which is the whole reason the
--     apply pass drops rather than fails the batch.
--
-- `phase = 'policy'` and `display_order = 155` place it between
-- DISPOSABLE_DOMAIN (150) and VERIFY_INVALID (160): after the policy filters the
-- operator can change, before the verification verdicts. `display_order` carries
-- a unique index, so 155 is a free slot rather than an append.
--
-- Additive: one row into a seeded catalogue. No table is rewritten, no
-- constraint is revalidated, and no lock beyond the row is taken. Idempotent on
-- re-run so a partially applied environment converges.

insert into drop_reason
    (code, phase, label, explanation, is_policy_choice, is_recoverable, display_order, added_in_version)
values
    ('PLAN_LIMIT',
     'policy',
     'Plan contact limit reached',
     'The workspace already stores as many contacts as its plan allows, so this row was not '
     'created. Nothing already stored was removed. The row is in the rejects file with every '
     'original column; upgrade the plan and re-import to recover it.',
     false,
     true,
     155,
     'v1')
on conflict (code) do nothing;
