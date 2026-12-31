-- In-band bounce vocabulary.
--
-- `bounce.source` has permitted 'smtp_reply' since 0114, but two of the
-- column vocabularies around it were written for the DSN path only, and a
-- refusal the sending conversation itself carried cannot be recorded honestly
-- without them.
--
-- 1. `correlation_method` had no term for "no correlation was performed".
--    A DSN has to be matched back to a send by VERP, by Message-ID or by a
--    recipient window, each with its own failure mode; an in-band refusal is
--    observed by the worker that is holding the send, so the attempt id is
--    known by construction. Recording that as 'original_message_id' would
--    claim a lookup happened, and the correlation-quality reads would then be
--    measuring a lookup that never ran.
--
-- 2. `classified_by` names which arm of `tp_domain::smtp::classify` fired, and
--    it was missing three of them. The greylist, mailbox-full and size text
--    arms all exist in the classifier and all produce a class this product
--    acts on (soft, soft, content). Folding them into 'basic_code' would make
--    "why was this classified soft" answer with a rule that did not decide it,
--    and that answer is the whole reason the column exists.
--
-- Both constraints are unnamed inline checks from 0114, so they are dropped by
-- looking them up rather than by guessing PostgreSQL's generated name; the
-- replacements are named. Widening a check accepts every row already stored.

do $$
declare
    c record;
begin
    for c in
        select conname
          from pg_constraint
         where conrelid = 'bounce'::regclass
           and contype = 'c'
           and pg_get_constraintdef(oid) like '%correlation_method%'
    loop
        execute format('alter table bounce drop constraint %I', c.conname);
    end loop;
end
$$;

alter table bounce add constraint bounce_correlation_method_chk check (
    correlation_method in ('verp','original_message_id','provider_message_id','recipient_window',
                           'in_band','unmatched','manual'));

do $$
declare
    c record;
begin
    for c in
        select conname
          from pg_constraint
         where conrelid = 'bounce'::regclass
           and contype = 'c'
           and pg_get_constraintdef(oid) like '%classified_by%'
    loop
        execute format('alter table bounce drop constraint %I', c.conname);
    end loop;
end
$$;

alter table bounce add constraint bounce_classified_by_chk check (
    classified_by in ('enhanced_code','sender_block_pattern','rate_limit_pattern',
                      'auth_pattern','unknown_user_pattern','greylist_pattern',
                      'mailbox_full_pattern','size_pattern','basic_code','manual'));

-- The in-band queue an operator wants after a campaign misbehaves: every bounce
-- the sending conversation itself reported, newest first. Partial, because the
-- DSN path will always be the larger share of the table.
create index bounce_in_band_idx on bounce (workspace_id, occurred_at desc)
    where source = 'smtp_reply';
