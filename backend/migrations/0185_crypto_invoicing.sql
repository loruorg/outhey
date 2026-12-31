-- Crypto invoicing, on the invoice surface that already exists.
--
-- # Why this extends `invoice_snapshot` instead of adding a table
--
-- `0163_stripe.sql` created `invoice_snapshot` as "the local copy of an invoice,
-- so a billing page never makes a round trip to a vendor". That property has
-- nothing to do with Stripe. A second table for crypto invoices would give the
-- operator two billing histories that disagree — one of them always missing the
-- invoice they are looking for — so the columns below widen the table that
-- already exists and a `provider` column says whose invoice a row is.
--
-- The primary key keeps its historical name (`stripe_invoice_id`). Renaming it
-- would be a silent runtime break: `query!` is banned in this workspace, so no
-- SQL is compile-checked and every `select stripe_invoice_id` in
-- `tp_db::repo::billing` would fail at runtime rather than at build time. The
-- column holds *the processor's own invoice id*; `provider` says which
-- processor issued it. `tp_app::services::billing_crypto` documents this in
-- prose at the one place that writes a non-Stripe row.
--
-- # The three facts a crypto payment has that a card payment does not
--
-- A crypto payment settles a **fiat-denominated** invoice at a rate quoted at a
-- moment. `total_cents` is still the price. What the columns below add is:
--
--   1. what was quoted   — `crypto_amount_due` of `crypto_asset`,
--   2. when              — `crypto_rate` and `crypto_rate_quoted_at`,
--   3. what arrived      — `crypto_amount_received`, and `crypto_payment` row
--                          by row.
--
-- Storing only the third is the bug that makes a dispute unanswerable: an
-- amount is not a price, and six months later nobody can say whether 0.00031
-- BTC was the right number without the rate that produced it.
--
-- All amounts are `numeric`, never a float. `float_cmp` is denied across this
-- workspace for exactly this reason, and a satoshi lost to binary rounding is a
-- real satoshi.

alter table invoice_snapshot
    -- Which processor issued this invoice. Existing rows are Stripe's, which is
    -- what the default backfills them as.
    add column provider text not null default 'stripe'
        check (provider in ('stripe', 'btcpay')),

    -- The settlement asset, as the processor names it: 'BTC', 'XMR', 'LTC'.
    -- Null on a card invoice.
    add column crypto_asset text,

    -- What was quoted, in whole units of `crypto_asset`. 18 decimal places
    -- covers wei; 38 significant digits covers any supply.
    add column crypto_amount_due numeric(38, 18)
        check (crypto_amount_due is null or crypto_amount_due >= 0),

    -- Fiat **major** units of `currency` per one whole unit of `crypto_asset`
    -- at the instant the invoice was quoted. 64000.00 means "one BTC was
    -- 64000.00 USD when we quoted". Major units, not cents, because that is the
    -- number a human checks against an exchange.
    add column crypto_rate numeric(38, 18)
        check (crypto_rate is null or crypto_rate >= 0),

    -- When that rate was taken. Without it the rate is an unfalsifiable claim.
    add column crypto_rate_quoted_at timestamptz,

    -- What actually arrived, summed over `crypto_payment`. Null means the
    -- processor has told us nothing yet — which is not the same as zero, and is
    -- why this is nullable rather than `default 0`.
    add column crypto_amount_received numeric(38, 18)
        check (crypto_amount_received is null or crypto_amount_received >= 0),

    -- The lowest confirmation count seen across the payments on this invoice.
    add column crypto_confirmations integer
        check (crypto_confirmations is null or crypto_confirmations >= 0),

    -- The threshold in force **when this invoice was created**, recorded on the
    -- invoice so a dispute can be reconstructed after the operator changes
    -- `TP_CRYPTO_BILLING_CONFIRMATIONS`. Reading the live setting during a
    -- dispute answers a different question than the one being asked.
    add column crypto_required_confirmations integer
        check (crypto_required_confirmations is null
               or crypto_required_confirmations >= 0),

    -- The crypto-side settlement state. Deliberately separate from `status`,
    -- which stays the processor-agnostic word a client renders:
    --
    --   unpaid    nothing has arrived
    --   pending   something arrived and is below the confirmation threshold.
    --             **Never rendered as paid.** A payment is not final on first
    --             sight, and an unreachable processor leaves an invoice here.
    --   settled   confirmed, and at or above the amount due
    --   underpaid confirmed, and short by more than the configured tolerance.
    --             The invoice stays open and records the shortfall. Treating
    --             this as paid is a revenue bug; treating it as unpaid strands
    --             a customer who did pay, so it is neither.
    --   overpaid  confirmed, and above the amount due. Settled, with the
    --             surplus recorded for the operator to refund or credit. Fees
    --             and rate drift make an exact amount rare, so this is normal.
    --   expired   the quote window closed
    --   invalid   the processor marked the invoice invalid
    add column crypto_settlement text
        check (crypto_settlement is null or crypto_settlement in
               ('unpaid', 'pending', 'settled', 'underpaid', 'overpaid',
                'expired', 'invalid')),

    -- When the quote stops being honoured. A rate quoted at a moment is only
    -- good for a while, and this is that while.
    add column crypto_expires_at timestamptz,

    -- The tolerance in force when this invoice was created, in basis points of
    -- `crypto_amount_due`. Recorded for the same reason as the confirmation
    -- threshold: the rule that was applied, not the rule in force today.
    add column crypto_underpayment_tolerance_bps integer
        check (crypto_underpayment_tolerance_bps is null
               or crypto_underpayment_tolerance_bps between 0 and 10000);

comment on column invoice_snapshot.provider is
    'Which processor issued this invoice. The primary key column keeps its '
    'historical name and holds that processor''s own invoice id.';

-- The invoice list is already indexed by `(workspace_id, finalized_at desc)`.
-- A crypto invoice is not finalised until it settles, so the open ones would
-- sort into the `nulls last` tail and be scanned; this index is the one the
-- settlement poller and the "what is outstanding" read want.
create index invoice_snapshot_open_crypto_idx
    on invoice_snapshot (workspace_id, crypto_expires_at)
    where provider <> 'stripe'
      and crypto_settlement in ('unpaid', 'pending', 'underpaid');


-- ---------------------------------------------------------------------------
-- What actually arrived, transaction by transaction
-- ---------------------------------------------------------------------------
--
-- An invoice may be paid by several transactions, and each has its own
-- confirmation count and its own arrival time. Collapsing them into one column
-- on the invoice loses exactly the detail a dispute needs, and makes the
-- webhook handler non-idempotent: without a per-payment key, a redelivered
-- "payment received" adds the same coins twice.
create table crypto_payment (
    -- The processor's invoice id — `invoice_snapshot`'s primary key.
    invoice_id             text        not null
        references invoice_snapshot(stripe_invoice_id) on delete cascade,
    -- Denormalised so row-level security keys on this table alone.
    workspace_id           uuid        not null
        references workspace(id) on delete cascade,
    -- The processor's identifier for this payment: a txid, a txid:vout, or
    -- whatever the processor calls one arrival. **This is the idempotency
    -- boundary**: a redelivered webhook updates the row it already wrote.
    payment_ref            text        not null,
    asset                  text        not null,
    amount                 numeric(38, 18) not null check (amount >= 0),
    -- The rate this particular arrival was valued at, when the processor says.
    rate                   numeric(38, 18) check (rate is null or rate >= 0),
    received_at            timestamptz not null,
    confirmations          integer     not null default 0
        check (confirmations >= 0),
    -- Copied from the invoice at the moment this payment was first seen, so a
    -- row is self-describing.
    required_confirmations integer     not null check (required_confirmations >= 0),
    -- `confirmations >= required_confirmations`, stored rather than derived so
    -- a partial index can use it and so the verdict is auditable.
    confirmed              boolean     not null default false,
    payload                jsonb       not null,
    created_at             timestamptz not null,
    updated_at             timestamptz not null,
    primary key (invoice_id, payment_ref)
);

create index crypto_payment_ws_idx on crypto_payment (workspace_id, received_at desc);

alter table crypto_payment enable row level security;
alter table crypto_payment force  row level security;
create policy crypto_payment_tenant on crypto_payment
    using      (tp_is_system() or workspace_id = tp_current_workspace())
    with check (tp_is_system() or workspace_id = tp_current_workspace());


-- ---------------------------------------------------------------------------
-- The webhook replay guard
-- ---------------------------------------------------------------------------
--
-- Same shape as `stripe_event` in 0163, and for the same reason: a processor
-- retries by design, and the primary key is the exactly-once boundary. It is a
-- separate table rather than a reuse of `stripe_event` because that table's
-- `api_version` and `livemode` columns mean nothing here, and a column that
-- means nothing is a column somebody eventually reads as if it did.
--
-- `workspace_id` is nullable: the delivery arrives before the invoice it names
-- has been resolved to a workspace, so the row is written under the system
-- context and filled in once it is known.
create table crypto_webhook_event (
    -- The processor's delivery id. THE replay guard.
    delivery_id        text        primary key,
    provider           text        not null check (provider in ('btcpay')),
    type               text        not null,
    -- The processor's own invoice id, when the delivery names one.
    invoice_id         text,
    signature_verified boolean     not null,
    workspace_id       uuid        references workspace(id) on delete set null,
    received_at        timestamptz not null,
    processed_at       timestamptz,
    status             text        not null default 'received'
        check (status in ('received', 'processing', 'processed', 'ignored', 'failed')),
    attempts           smallint    not null default 0 check (attempts >= 0),
    payload            jsonb       not null,
    error              jsonb,
    constraint crypto_webhook_event_processed_shape check (
        (status in ('processed', 'ignored')) = (processed_at is not null))
);

create index crypto_webhook_event_status_idx
    on crypto_webhook_event (status, received_at)
    where status in ('received', 'processing', 'failed');
create index crypto_webhook_event_invoice_idx
    on crypto_webhook_event (invoice_id, received_at desc);

alter table crypto_webhook_event enable row level security;
alter table crypto_webhook_event force  row level security;
create policy crypto_webhook_event_tenant_or_system on crypto_webhook_event for all to public
    using      (tp_is_system() or workspace_id = tp_current_workspace())
    with check (tp_is_system() or workspace_id = tp_current_workspace());
