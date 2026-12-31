-- A provider may give the owner a selector before it publishes a public key.
-- Keep that input separate from the material observed by DNS verification.
alter table domain add column provider_dkim_selectors text[] not null default '{}'
    check (cardinality(provider_dkim_selectors) <= 8);

-- Providers can publish other supported modulus lengths, including 3072.
alter table domain_dkim_key drop constraint domain_dkim_key_bits_check,
    add constraint domain_dkim_key_bits_check check (bits is null or bits between 1024 and 4096);

insert into dns_finding_code
    (code, namespace, default_severity, title, meaning, fix, blocks_readiness)
values
    ('dkim.lookup_unconfirmed', 'dkim', 'warn', 'DKIM lookup incomplete',
     'DNS servers could not confirm the same key.',
     'Check the selector and repeat the DNS check after the records update.', true);
