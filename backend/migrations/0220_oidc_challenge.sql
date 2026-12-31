-- A pending second factor belongs to the identity which passed the first one.
alter table mfa_challenge
    add column oidc_identity_id uuid references oidc_identity(id) on delete cascade;

-- A provider which reuses an address cannot silently replace an old subject.
create unique index oidc_identity_user_issuer_key on oidc_identity (user_id, issuer);
