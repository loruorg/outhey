-- The public PKCE client belongs to the installation, independent of any grant.
create table vicevox_client (
    id uuid primary key,
    redirect_uri text not null unique,
    client_id text not null
);
insert into rls_exempt_table(table_name, reason) values
    ('vicevox_client', 'Public OAuth registration for the site origin. No user or grant data.');
grant select, insert on vicevox_client to outhey_app;

-- The PKCE verifier expires with the initiating session. A pending grant must
-- not replace a working connection until the token exchange succeeds.
create table vicevox_credential (
    id uuid primary key,
    workspace_id uuid not null references workspace(id) on delete cascade,
    method text not null check (method in ('pending','oauth','key')),
    session_id uuid references session(id) on delete cascade,
    state uuid,
    expires_at timestamptz,
    secret_ciphertext bytea not null,
    secret_nonce bytea not null check (octet_length(secret_nonce) = 24),
    secret_key_id text not null,
    remote_workspace uuid,
    account_ids uuid[] not null default '{}',
    check (
        (method = 'pending' and session_id is not null and state is not null
            and expires_at is not null and remote_workspace is null)
        or (method <> 'pending' and session_id is null and state is null and expires_at is null)
    ),
    check ((remote_workspace is null) = (cardinality(account_ids) = 0))
);
create unique index vicevox_link on vicevox_credential(workspace_id) where method <> 'pending';
create unique index vicevox_consent on vicevox_credential(workspace_id, session_id) where method = 'pending';
select tp_apply_tenant_rls('vicevox_credential');
grant select, insert, update, delete on vicevox_credential to outhey_app;
