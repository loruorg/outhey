-- ---------------------------------------------------------------------------
-- 0081_dns_checks.sql
-- Live verification results over time, per resolver, with the extendable
-- finding catalogue and its severities.
-- ---------------------------------------------------------------------------

-- --- catalogue: findings ----------------------------------------------------
-- Catalogue-as-data (UX §2.3.4): extendable without a release, operator-
-- extendable, severity overridable per workspace.

create table dns_finding_code (
    code              text        primary key
                          check (code ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$'),
    namespace         text        not null
                          check (namespace in ('spf','dkim','dmarc','mx','ptr','mtasts','tlsrpt','bimi','align','tracking','blocklist','dnssec','ns')),
    default_severity  text        not null
                          check (default_severity in ('pass','info','warn','fail')),
    title             text        not null,
    meaning           text        not null,     -- one sentence, rendered verbatim
    fix               text,                     -- the remediation string
    docs_url          text,
    -- Advisory findings state a question rather than a verdict; used where the
    -- evidence is a heuristic (CDN address-range match, MX pointing elsewhere).
    advisory_by_default boolean   not null default false,
    blocks_readiness  boolean     not null default false,
    catalogue_version text        not null default '1',
    operator_defined  boolean     not null default false,
    active            boolean     not null default true,
    created_at        timestamptz not null default now()
);

create index dns_finding_code_namespace_idx on dns_finding_code (namespace, active);

insert into dns_finding_code (code, namespace, default_severity, title, meaning, fix, advisory_by_default, blocks_readiness) values
 ('spf.pass','spf','pass','SPF passes','A single valid SPF record was found and it is within the DNS-term budget.',null,false,false),
 ('spf.missing','spf','fail','No SPF record','This domain publishes no SPF record, so receivers have nothing to check the sending IP against.','Publish a TXT record at the domain apex beginning "v=spf1".',false,true),
 ('spf.multiple_records','spf','fail','Two SPF records','More than one v=spf1 TXT record exists at this name; RFC 7208 makes SPF permerror in that case, so SPF fails entirely.','Merge the records into one TXT value. Never add a second "v=spf1" record.',false,true),
 ('spf.lookup_limit_exceeded','spf','fail','SPF over the 10-lookup limit','The record needs more than 10 DNS-term lookups to evaluate, which is a permerror at every receiver.','Remove or flatten the costliest include. RFC 7208 §4.6.4 allows 10 DNS-term lookups.',false,true),
 ('spf.lookup_limit_near','spf','warn','SPF near the lookup limit','8 or 9 of the 10 permitted DNS-term lookups are used; one more include will break SPF.','Flatten or remove an include before adding another sender.',false,false),
 ('spf.void_limit_exceeded','spf','fail','Too many void SPF lookups','More than two SPF lookups returned NXDOMAIN or an empty answer, which is a permerror.','Remove includes that point at names which no longer exist.',false,true),
 ('spf.permerror','spf','fail','SPF permerror','The record could not be parsed. Receivers treat this as no SPF at all.','Correct the record syntax.',false,true),
 ('spf.plus_all','spf','fail','SPF ends with +all','The record authorises every host on the internet to send as this domain.','Change the final mechanism to ~all or -all.',false,true),
 ('spf.ptr_mechanism','spf','warn','SPF uses the ptr mechanism','RFC 7208 deprecates ptr; several receivers ignore or penalise it.','Replace ptr with ip4/ip6/include mechanisms.',false,false),
 ('spf.record_too_long','spf','warn','SPF value exceeds 255 octets','The TXT value must be split into multiple quoted strings; some DNS hosts do this silently and some do not.','Split the value into 255-octet quoted strings, or shorten it.',false,false),
 ('spf.merge_would_replace','spf','warn','Applying this record would replace an existing SPF','A different SPF record already exists here; writing ours would drop the sender it authorises.','Merge the two records. Review the diff before applying.',false,false),
 ('dkim.pass','dkim','pass','DKIM key published','The selector resolves to a parseable public key.',null,false,false),
 ('dkim.no_selector_configured','dkim','fail','No DKIM selector configured','Nothing in this workspace knows which selector this domain signs with, so DKIM cannot be checked.','Generate a key, or record the selector your provider signs with.',false,true),
 ('dkim.selector_not_published','dkim','fail','DKIM selector not published','The configured selector has no TXT record, so every signature this domain makes will fail verification.','Publish the generated TXT record at the selector host.',false,true),
 ('dkim.key_truncated','dkim','fail','DKIM key does not parse as a public key','The published p= value is not a valid SPKI DER structure. This is almost always a truncated long TXT value.','Republish the key. Your DNS provider may require the value split into 255-octet quoted strings.',false,true),
 ('dkim.key_too_small','dkim','warn','DKIM key under 2048 bits','A 1024-bit key is accepted today but is below current guidance.','Generate a 2048-bit key and rotate to it.',false,false),
 ('dkim.revoked_empty_p','dkim','fail','DKIM key revoked (empty p=)','The published record has an empty p= tag, which means the key is revoked; signatures with this selector will fail.','Publish the current public key, or rotate to a new selector.',false,true),
 ('dkim.testing_mode','dkim','warn','DKIM in testing mode (t=y)','Receivers are told to treat this domain as testing and may ignore signature failures.','Remove the t=y tag once signing is verified.',false,false),
 ('dkim.google_default_selector','dkim','fail','Signing with the Google default selector','Mail is signed as *.gappssmtp.com, which can never be DMARC-aligned with your From: domain.','Enable DKIM for this domain in Google Admin then republish the selector.',false,true),
 ('dkim.sha1_permitted','dkim','warn','DKIM record permits SHA-1','The h= tag allows sha1, which several receivers no longer accept.','Restrict the record to h=sha256.',false,false),
 ('dkim.published_not_signing','dkim','fail','DKIM published but not signing','A key is published and looks correct, but observed Authentication-Results show no DKIM signature from this domain.','Enable DKIM signing in the tenant. A published CNAME with signing disabled looks correct and signs nothing.',false,true),
 ('dkim.cname_not_resolving','dkim','fail','Provider DKIM CNAME does not resolve','The two CNAMEs a Microsoft 365 tenant requires are absent or point elsewhere.','Publish both CNAMEs exactly as generated from the tenant token.',false,true),
 ('dmarc.pass','dmarc','pass','DMARC published','A valid DMARC record was found for the organizational domain.',null,false,false),
 ('dmarc.missing','dmarc','fail','No DMARC record','This domain publishes no DMARC policy, which bulk-sender requirements now require.','Publish _dmarc TXT with at least v=DMARC1; p=none; rua=mailto:...',false,true),
 ('dmarc.parse_error','dmarc','fail','DMARC record does not parse','The record exists but is malformed, so receivers ignore it entirely.','Correct the record syntax.',false,true),
 ('dmarc.policy_none','dmarc','warn','DMARC policy is p=none','Nothing is enforced. p=none is the correct starting point but not a destination.','Advance the policy ladder once aggregate reports show all your legitimate sources aligned.',false,false),
 ('dmarc.no_rua','dmarc','warn','DMARC has no rua address','Without an aggregate report address you cannot see who is sending as your domain, and the policy ladder has no evidence to advance on.','Add rua=mailto: pointing at your report ingest address.',false,false),
 ('dmarc.external_rua_unauthorized','dmarc','fail','External rua destination not authorised','The rua address is on another domain and that domain publishes no _report._dmarc authorisation, so reports are not sent.','Publish the generated _report._dmarc record on the destination domain.',false,false),
 ('dmarc.pct_tag_removed_in_9989','dmarc','warn','DMARC uses the removed pct tag','RFC 9989 removed pct=. Receivers implementing 9989 ignore it, so the rollout is not partial in the way it appears.','Remove pct= and use the quarantine stages of the policy ladder instead.',false,false),
 ('dmarc.no_np_tag','dmarc','info','No np= policy for non-existent subdomains','Subdomains that do not exist have no explicit policy.','Add np=reject once the main policy is settled.',false,false),
 ('dmarc.tree_walk_inherited','dmarc','info','Policy inherited from the organizational domain','No record at this exact name; the RFC 9989 tree walk found the policy at the organizational domain.',null,false,false),
 ('mx.missing','mx','fail','No MX record','The domain cannot receive mail, so bounces and replies are lost.','Publish MX records for this domain.',false,true),
 ('mx.null_mx','mx','info','Null MX (RFC 7505)','This domain explicitly declares that it receives no mail.',null,false,false),
 ('mx.points_elsewhere','mx','info','MX does not match the configured provider','The live MX does not match the provider preset selected for this domain. That may be deliberate.','Confirm which provider actually handles this domain''s mail.',true,false),
 ('ptr.missing','ptr','warn','No reverse DNS for the sending IP','The egress IP has no PTR record. Informational on Google/Microsoft egress, actionable on your own MTA.','Ask the host of the sending IP to set a PTR matching your HELO name.',true,false),
 ('ptr.no_fcrdns','ptr','warn','Reverse DNS is not forward-confirmed','The PTR name does not resolve back to the sending IP.','Set matching forward and reverse records.',true,false),
 ('mtasts.txt_without_policy','mtasts','fail','MTA-STS TXT exists but the policy file does not','Senders are told a policy exists and then cannot fetch it.','Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt or remove the TXT record.',false,false),
 ('mtasts.policy_missing_live_mx','mtasts','fail','MTA-STS enforce policy omits a live MX','The policy is mode=enforce and does not list a host that currently receives your mail, so compliant senders will reject it. This one silently loses inbound mail.','Add the missing MX host to the policy, or set mode=testing until the list is right.',false,true),
 ('mtasts.cert_invalid','mtasts','fail','MTA-STS policy host certificate invalid','The policy host does not present a valid certificate, so the policy cannot be trusted or fetched.','Fix the certificate on the mta-sts host.',false,false),
 ('tlsrpt.missing','tlsrpt','info','No TLS-RPT record','Nothing reports TLS negotiation failures for your inbound mail.','Publish _smtp._tls TXT with rua=mailto: pointing at your report ingest address.',false,false),
 ('bimi.missing','bimi','info','No BIMI record','No brand indicator is published. BIMI requires DMARC at quarantine or reject first.',null,false,false),
 ('bimi.requires_enforcement','bimi','warn','BIMI published below DMARC enforcement','BIMI is published but DMARC is p=none, so no receiver will display the indicator.','Advance DMARC to quarantine or reject.',false,false),
 ('bimi.vmc_missing','bimi','info','BIMI without a VMC','Gmail requires a Verified Mark Certificate to display the indicator.',null,false,false),
 ('align.no_passing_path','align','fail','Nothing passes aligned','A live test message from this mailbox produced neither an aligned SPF pass nor an aligned DKIM pass. DNS inspection alone cannot detect this.','Fix SPF alignment (return-path domain) or DKIM alignment (signing d= must match the From: domain).',false,true),
 ('align.spf_only','align','warn','Only SPF is aligned','DMARC currently survives on SPF alone; forwarding will break it.','Get DKIM signing and aligned so forwarded mail still passes.',false,false),
 ('tracking.cname_missing','tracking','fail','Tracking CNAME not published','Open pixels and link rewrites on this host will not resolve.','Publish the generated CNAME.',false,false),
 ('tracking.cname_proxied','tracking','warn','Tracking CNAME appears to be proxied','The answer looks like a CDN or reverse proxy rather than this instance, which breaks HTTP-01 issuance and can rewrite links.','Set the record to DNS-only rather than proxied.',true,false),
 ('tracking.cert_invalid','tracking','fail','Tracking host certificate invalid','Recipients clicking a tracked link will see a browser warning. A broken-TLS tracking link is worse than no tracking.','Reissue or fix the certificate before enabling tracking.',false,false),
 ('tracking.not_subdomain_of_sender','tracking','fail','Tracking host is not a subdomain of a sending domain','An unrelated tracking hostname is a phishing pattern and defeats the reputation model.','Use a subdomain of a domain you send from.',false,false),
 ('ns.delegation_mismatch','ns','warn','Parent NS does not match the configured DNS host','Records written at the configured DNS host are not the ones the internet reads.','Point the registrar''s nameservers at the DNS host you are editing, or edit the zone that is actually delegated.',false,false),
 ('ns.doubled_name','ns','warn','Record found at <name>.<domain>.<domain>','The record was entered with a fully-qualified host in a field that already appends the domain.','Re-enter the host without the domain suffix, or with the trailing dot your provider expects.',false,false),
 ('ns.literal_quotes_stored','ns','warn','Record value contains literal quote characters','The DNS host stored the surrounding quotes as part of the value.','Re-enter the value without quotes.',false,false),
 ('ns.value_differs','ns','fail','Published value differs from the generated value','The record exists but does not match what we generated.','Compare character by character; invisible characters are revealed in the diff.',false,false),
 ('dnssec.bogus','dnssec','warn','DNSSEC validation failed','A validating resolver returned SERVFAIL for this name, so some receivers cannot resolve it at all.','Check the DS record at the registrar against the zone''s DNSKEY.',false,false),
 ('blocklist.listed','blocklist','fail','Listed on a blocklist','The sending IP or domain appears on a monitored blocklist.','Follow the delisting process named on the listing.',false,true),
 ('blocklist.clear','blocklist','pass','Not listed','No monitored blocklist returned a listing for this target.',null,false,false);

create table workspace_dns_finding_policy (
    workspace_id      uuid        not null
                          references workspace (id) on delete cascade,
    code              text        not null
                          references dns_finding_code (code) on delete cascade,
    severity_override text
                          check (severity_override is null
                                 or severity_override in ('pass','info','warn','fail')),
    muted             boolean     not null default false,
    muted_reason      text,
    muted_by          uuid        references app_user (id) on delete set null,
    muted_at          timestamptz,
    updated_at        timestamptz not null default now(),
    primary key (workspace_id, code),
    constraint finding_policy_mute_has_reason check (not muted or muted_reason is not null)
);

-- --- a verification run -----------------------------------------------------
-- One sweep over one domain. This is what design-api §4.8.2 serialises as the
-- composite object named "dns_check"; the per-record-kind rows are its children.

create table dns_check_run (
    id                uuid        primary key,
    workspace_id      uuid        not null
                          references workspace (id) on delete cascade,
    domain_id         uuid        not null
                          references domain (id) on delete cascade,
    trigger           text        not null
                          check (trigger in ('scheduled','operator','domain_created','mailbox_connect','post_rejection','adhoc')),
    deep              boolean     not null default false,   -- adds DNSBL sweep + live auth self-test
    started_at        timestamptz not null default now(),
    finished_at       timestamptz,
    overall           text        not null default 'unknown'
                          check (overall in ('pass','warn','fail','unknown')),
    pass_count        integer     not null default 0 check (pass_count >= 0),
    info_count        integer     not null default 0 check (info_count >= 0),
    warn_count        integer     not null default 0 check (warn_count >= 0),
    fail_count        integer     not null default 0 check (fail_count >= 0),
    resolver_summary  jsonb       not null default '{}'::jsonb,  -- edns0 size, tcp fallback, dnssec
    resolvers_used    text[]      not null default '{}',
    job_id            uuid      references job (id) on delete set null,
    requested_by      uuid        references app_user (id) on delete set null,
    -- Runs are pruned by the retention job; a run that changed something is
    -- kept longer than a heartbeat run that found nothing new.
    changed_anything  boolean     not null default false,
    retained_until    timestamptz not null default (now() + interval '90 days')
);

create index dns_check_run_domain_idx
    on dns_check_run (domain_id, started_at desc);

create index dns_check_run_workspace_idx
    on dns_check_run (workspace_id, started_at desc);

create index dns_check_run_retention_idx
    on dns_check_run (retained_until);

alter table domain
    add constraint domain_last_run_fk
    foreign key (last_check_run_id) references dns_check_run (id) on delete set null;

-- --- one evaluation of one record kind against one domain -------------------
-- SPEC §3.2: this grain is the definition of `dns_check`.

create table dns_check (
    id                  uuid        primary key,
    workspace_id        uuid        not null
                            references workspace (id) on delete cascade,
    domain_id           uuid        not null
                            references domain (id) on delete cascade,
    run_id              uuid        not null
                            references dns_check_run (id) on delete cascade,
    record_kind         text        not null
                            references dns_record_kind (key) on delete restrict,
    expectation_id      uuid        references domain_record_expectation (id) on delete set null,
    status              text        not null
                            check (status in ('pass','info','warn','fail','unknown','not_applicable')),
    -- The record as actually found. Never a bare boolean (design-api §4.8.2).
    observed_value      text,
    observed_records    text[]      not null default '{}',
    observed_ttl_seconds integer,
    -- SPF expansion tree, DMARC tag map, DKIM key parse, MTA-STS policy body.
    parse_tree          jsonb       not null default '{}'::jsonb,
    resolver_count      smallint    not null default 0 check (resolver_count >= 0),
    resolver_agreement  smallint    not null default 0 check (resolver_agreement >= 0),
    propagating         boolean     generated always as
                            (resolver_count > 0 and resolver_agreement < resolver_count) stored,
    changed_from_previous boolean   not null default false,
    checked_at          timestamptz not null default now(),

    constraint dns_check_agreement_le_count check (resolver_agreement <= resolver_count)
);

create unique index dns_check_run_kind_uk
    on dns_check (run_id, record_kind, expectation_id)
    nulls not distinct;

-- "Show me this domain's current state per record type" — the /domains/:id
-- record table. Descending so the newest row per kind is the first hit.
create index dns_check_domain_kind_idx
    on dns_check (domain_id, record_kind, checked_at desc);

create index dns_check_workspace_status_idx
    on dns_check (workspace_id, status, checked_at desc)
    where status in ('warn','fail');

-- The /domains matrix groups failures by cause across domains.
create index dns_check_expectation_idx
    on dns_check (expectation_id, checked_at desc)
    where expectation_id is not null;

-- --- findings ---------------------------------------------------------------

create table dns_check_finding (
    id            uuid        primary key,
    workspace_id  uuid        not null
                      references workspace (id) on delete cascade,
    dns_check_id  uuid        not null
                      references dns_check (id) on delete cascade,
    domain_id     uuid        not null
                      references domain (id) on delete cascade,
    code          text        not null
                      references dns_finding_code (code) on delete restrict,
    -- Snapshot of the effective severity at evaluation time, after the
    -- workspace override. Kept so history does not rewrite itself when an
    -- operator later changes a severity.
    severity      text        not null
                      check (severity in ('pass','info','warn','fail')),
    advisory      boolean     not null default false,
    detail        text,
    data          jsonb       not null default '{}'::jsonb,
    -- {record_name, record_type, record_value, why, notes[]} — copy-pasteable.
    remediation   jsonb,
    created_at    timestamptz not null default now()
);

create index dns_check_finding_check_idx
    on dns_check_finding (dns_check_id);

-- "6 domains: SPF record absent" — grouped by cause across domains.
create index dns_check_finding_code_idx
    on dns_check_finding (workspace_id, code, created_at desc)
    where severity in ('warn','fail');

create index dns_check_finding_domain_idx
    on dns_check_finding (domain_id, created_at desc);

-- --- per-resolver observations ----------------------------------------------
-- "Propagating · 2 of 3 resolvers see it" needs the individual answers, not an
-- aggregate. Deleted with the run, so this table never accumulates.

create table dns_check_observation (
    id               uuid        primary key,
    workspace_id     uuid        not null
                         references workspace (id) on delete cascade,
    dns_check_id     uuid        not null
                         references dns_check (id) on delete cascade,
    resolver_key     text        not null
                         references dns_resolver (key) on delete restrict,
    query_name       text        not null,
    query_type       text        not null,
    rcode            text        not null,       -- NOERROR | NXDOMAIN | SERVFAIL | REFUSED | TIMEOUT
    answers          text[]      not null default '{}',
    ttl_seconds      integer,
    dnssec_validated boolean,
    tcp_fallback     boolean     not null default false,
    edns0_udp_size   integer,
    latency_ms       integer     check (latency_ms is null or latency_ms >= 0),
    error            text,
    observed_at      timestamptz not null default now()
);

create unique index dns_check_observation_uk
    on dns_check_observation (dns_check_id, resolver_key);

create index dns_check_observation_resolver_idx
    on dns_check_observation (resolver_key, observed_at desc);

-- MERGE ADDITION: registration required by the CI coverage check in
-- 0001 (slice 10 s1.8 check 2) — a table with no tenancy at all must be a
-- reviewable row, not a silent omission.
insert into rls_exempt_table (table_name, reason) values
    ('dns_finding_code',
     'Seeded, operator-extendable finding catalogue; per-workspace overrides live in workspace_dns_finding_policy, which is tenant-scoped.');
