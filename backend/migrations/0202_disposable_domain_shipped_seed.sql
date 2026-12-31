-- 0202_disposable_domain_shipped_seed.sql
-- ---------------------------------------------------------------------------
-- Seed `disposable_domain`. Nothing ever did, and the failure was silent.
--
-- `0095_verification.sql` creates this table with `source` defaulting to
-- `'shipped'` and a CHECK admitting `'shipped' | 'operator' | 'provider'`, so a
-- shipped list was designed in from the first day. None was ever written. The
-- table has therefore been empty on every instance since 0095, and two readers
-- test membership of it:
--
--   * `jobs/lead_import.rs:894` — the `DISPOSABLE_DOMAIN` import refusal, on by
--     default (`ImportRules::exclude_disposable`, lead_import.rs:547).
--   * `jobs/lead_verify.rs:340` — `local_verdict`, which turns a hit into
--     `risky:disposable`.
--
-- An empty `BTreeSet` contains nothing, so both checks always answered false.
-- Nothing errored. Every throwaway address imported as a good lead and
-- verification never flagged one — for every customer, on every instance.
--
-- # Why a shipped list, and not "the operator supplies one"
--
-- Three documents already decided this, and the schema was built to match:
--
--   * `docs/spec/ux/flow-leads.md:493` and `design-ux-flows.md:1553` describe
--     the local tier's input as the "disposable-domain list (**shipped**,
--     updatable, operator-extendable)".
--   * `SPEC.md:1673` records the ship decision: "Ship syntax + MX + disposable
--     + role-address checks by default, no probing."
--   * `web/src/components/leads/Verification.tsx:224` tells the user, in the
--     product, that the local tier runs "syntax, MX, role and disposable
--     checks, all free".
--
-- The clinching argument is internal, though. `jobs/lead_import.rs:1736` builds
-- `PlanContext` with two sibling policy inputs in one struct literal:
--
--     disposable_domains: <select domain from disposable_domain>,   -- empty
--     role_locals:        default_role_locals(),                    -- 24 entries
--
-- Two checks of identical shape, both defaulting to on, and only one of them
-- shipped its list. `default_role_locals()` (lead_import.rs:1417) is the
-- precedent: a curated list of facts about how the public internet uses email,
-- shipped with the product because an operator cannot be expected to author one.
-- A disposable list is the same kind of object and gets the same treatment.
--
-- This also matters more than it looks, because the provider tier does not
-- exist yet: `docs/spec/research-parity.md:291` records that zero
-- `VerificationAdapter` implementations are in the tree and the registry is
-- constructed empty. The local tier is the only tier that returns a verdict on
-- a real instance today, and it has exactly four signals — syntax, MX, role,
-- disposable. This migration is not sharpening a redundant check; it is
-- restoring one of the four.
--
-- # Where this list came from, and under what licence
--
-- Stated plainly, because a data file with no provenance is a liability.
--
-- **It was hand-authored for this repository.** No third-party blocklist was
-- copied, in whole or in part. The entries are the operator-facing domains of
-- well-known public throwaway-mailbox services — facts about the public
-- internet, of the same kind as `MULTI_LABEL_SUFFIXES` in `repo/lead.rs`.
-- Nothing here is derived from a licensed corpus, so no upstream licence
-- attaches and no attribution is owed; the rows are covered by this
-- repository's own licence.
--
-- The honest limitation: it was authored from knowledge, not verified against
-- a live source at the time of writing. It is a floor, not a census. Which is
-- exactly why the refresh path below exists and why `doctor` reports the list's
-- age rather than pretending a shipped list is a current one.
--
-- # What is deliberately NOT here
--
--   * **Free-mail providers.** gmail.com, outlook.com, yahoo.com and their kin
--     are `free_provider`, a different column on `verification_result` and a
--     different decision. A free mailbox is read by a person; a disposable one
--     is not. Shipping a free provider here would silently drop a large share
--     of every B2C list, which is a worse failure than the one being fixed.
--   * **Alias/forwarding services** (SimpleLogin, AnonAddy, 33mail and similar).
--     They forward to a real mailbox that a real person reads, so they are
--     deliverable by definition. They belong on nobody's disposable list.
--
-- # Why the entries are registrable domains
--
-- Both readers look the address up as `registrable_domain(domain)`
-- (`repo/lead.rs:251`), which reduces a host to eTLD+1. So an entry must be its
-- own registrable domain or it can never match — a subtly dead row that looks
-- fine in a `select`. Every entry below is therefore two labels under a
-- single-label TLD, which `registrable_domain` returns unchanged, and
-- `tests/disposable_domain_seed.rs::every_shipped_domain_is_its_own_registrable_domain`
-- fails the build for any future entry that is not.
--
-- Reducing to eTLD+1 is also what makes the list punch above its length: the
-- per-user subdomains these services hand out (`anything.mailinator.com`)
-- collapse onto the parent and are caught by the one row.
--
-- # The refresh story
--
-- A stale list is a false-negative machine, so the update path is written down
-- rather than left to be invented later:
--
--   1. A refresh is **a new migration**, not an edit to this one. Applied
--      databases never re-run this file.
--   2. That migration scopes its delete to `where source = 'shipped'` and then
--      re-inserts the current list. Operator rows are never touched — that is
--      what the `source` column is for, and it is why the delete must never be
--      a bare `delete from disposable_domain`.
--   3. The insert below uses `on conflict do nothing` for the same reason: an
--      operator who added a domain by hand before upgrading keeps ownership of
--      that row, and the seed does not silently reclassify their entry as
--      shipped.
--
-- # Why a migration and not a boot-time seeder
--
-- The taxonomy 0199 wrote down, applied here. The plan catalogue is
-- configuration (`deploy/plans.toml`, an operator edits it, so 0195 seeds it
-- every boot). This list is product content: it changes when the product ships
-- a new version, and a new version can carry a new migration. Seeding it at
-- boot would buy nothing and would make the filter depend on a worker having
-- started, when the natural moment is the one where the database becomes ready
-- to use.
-- ---------------------------------------------------------------------------

insert into disposable_domain (domain, source) values
    -- Guerrilla Mail and its published alternates.
    ('guerrillamail.com',   'shipped'),
    ('guerrillamail.net',   'shipped'),
    ('guerrillamail.org',   'shipped'),
    ('guerrillamail.biz',   'shipped'),
    ('guerrillamail.de',    'shipped'),
    ('guerrillamailblock.com', 'shipped'),
    ('sharklasers.com',     'shipped'),
    ('grr.la',              'shipped'),
    ('pokemail.net',        'shipped'),
    ('spam4.me',            'shipped'),

    -- Mailinator: public named inboxes, plus the alternates it hands out.
    ('mailinator.com',      'shipped'),
    ('mailinator.net',      'shipped'),
    ('mailinator.org',      'shipped'),
    ('reallymymail.com',    'shipped'),
    ('sogetthis.com',       'shipped'),
    ('suremail.info',       'shipped'),

    -- Timed one-shot inboxes.
    ('10minutemail.com',    'shipped'),
    ('10minutemail.net',    'shipped'),
    ('20minutemail.com',    'shipped'),
    ('minutemail.com',      'shipped'),
    ('tempmailaddress.com', 'shipped'),
    ('tempail.com',         'shipped'),
    ('tempr.email',         'shipped'),
    ('tempinbox.com',       'shipped'),
    ('tempemail.net',       'shipped'),
    ('temp-mail.org',       'shipped'),
    ('tempmail.com',        'shipped'),
    ('mail.tm',             'shipped'),
    ('moakt.com',           'shipped'),
    ('getairmail.com',      'shipped'),
    ('emailondeck.com',     'shipped'),
    ('emailtemporanea.net', 'shipped'),

    -- YOPmail and its country domains.
    ('yopmail.com',         'shipped'),
    ('yopmail.net',         'shipped'),
    ('yopmail.fr',          'shipped'),

    -- 1secmail.
    ('1secmail.com',        'shipped'),
    ('1secmail.net',        'shipped'),
    ('1secmail.org',        'shipped'),

    -- TrashMail / Wegwerfmail family (German-language throwaway services).
    ('trashmail.com',       'shipped'),
    ('trashmail.de',        'shipped'),
    ('trashmail.net',       'shipped'),
    ('trash-mail.com',      'shipped'),
    ('mytrashmail.com',     'shipped'),
    ('mailmetrash.com',     'shipped'),
    ('wegwerfmail.de',      'shipped'),
    ('wegwerfmail.net',     'shipped'),
    ('wegwerfmail.org',     'shipped'),
    ('schrott-email.de',    'shipped'),
    ('byom.de',             'shipped'),

    -- General-purpose throwaway inboxes.
    ('maildrop.cc',         'shipped'),
    ('mailnesia.com',       'shipped'),
    ('mailcatch.com',       'shipped'),
    ('mailsac.com',         'shipped'),
    ('mintemail.com',       'shipped'),
    ('dispostable.com',     'shipped'),
    ('fakeinbox.com',       'shipped'),
    ('throwawaymail.com',   'shipped'),
    ('mohmal.com',          'shipped'),
    ('spamgourmet.com',     'shipped'),
    ('jetable.org',         'shipped'),
    ('mailexpire.com',      'shipped'),
    ('incognitomail.com',   'shipped'),
    ('deadaddress.com',     'shipped'),
    ('spambog.com',         'shipped'),
    ('spambox.us',          'shipped'),
    ('eyepaste.com',        'shipped'),
    ('discard.email',       'shipped'),
    ('disbox.net',          'shipped'),
    ('getnada.com',         'shipped'),
    ('nada.email',          'shipped'),
    ('inboxbear.com',       'shipped'),
    ('luxusmail.org',       'shipped'),
    ('crazymailing.com',    'shipped'),
    ('linshiyouxiang.net',  'shipped'),
    ('trbvm.com',           'shipped'),
    ('vomoto.com',          'shipped'),

    -- Fake Name Generator's mailbox domains. Addresses here are generated
    -- wholesale for form-filling and are never read.
    ('armyspy.com',         'shipped'),
    ('cuvox.de',            'shipped'),
    ('dayrep.com',          'shipped'),
    ('einrot.com',          'shipped'),
    ('fleckens.hu',         'shipped'),
    ('gustr.com',           'shipped'),
    ('jourrapide.com',      'shipped'),
    ('rhyta.com',           'shipped'),
    ('superrito.com',       'shipped'),
    ('teleworm.us',         'shipped')
on conflict (domain) do nothing;
