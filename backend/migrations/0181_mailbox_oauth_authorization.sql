-- ---------------------------------------------------------------------------
-- 0181_mailbox_oauth_authorization.sql
--
-- The pending half of the mailbox OAuth consent round trip.
--
-- `mailbox` already holds the *settled* shape of a grant (`oauth_scopes`,
-- `oauth_expires_at`) and `mailbox_credential` holds the tokens. Neither can
-- hold the thing that only exists between "send the operator to Google" and
-- "Google sends their browser back": the CSRF state, the PKCE verifier, and the
-- workspace the consent was started from. Without a row for that, the callback
-- would have to trust its own query string — which is attacker-controlled — and
-- an account-linking attack writes a mailbox into somebody else's workspace.
--
-- ── What is stored, and what deliberately is not ────────────────────────────
--
--   * `state_hash` — SHA-256 of the state token. **The token itself is never
--     stored.** A database read therefore does not yield a value that can be
--     replayed into the callback, exactly as for a session token.
--   * `verifier_*` — the PKCE code verifier, envelope-encrypted in the same
--     four-column group every other secret in this schema uses. It is a secret:
--     an attacker holding an intercepted authorization code and the verifier can
--     complete the exchange.
--   * No access token and no refresh token. Those land in `mailbox_credential`
--     under `oauth_access_token` / `oauth_refresh_token` once a mailbox exists.
--
-- ── Single use is a partial index and a conditional UPDATE, not a convention ─
--
-- `consumed_at` is set by the callback with
-- `update … where state_hash = $1 and consumed_at is null` — one statement, so
-- two simultaneous callbacks with the same state produce one winner and one
-- row-not-found. A state that could be presented twice is an account-linking
-- primitive, and "the handler checks first" is not a guarantee under
-- concurrency.
--
-- ── Why the row survives its own consumption ────────────────────────────────
--
-- `GET /mailboxes/oauth/result/{state}` (design-api.md §4.7) is how the browser
-- that started the flow learns what happened, and it runs *after* the callback
-- has consumed the state. So the row is settled in place — `succeeded` with a
-- mailbox, or `failed` with a reason — rather than deleted. Rows are purged by
-- the next `POST /mailboxes/oauth/start` in the same workspace, a day after
-- creation; the state's own lifetime is minutes.
-- ---------------------------------------------------------------------------

create table mailbox_oauth_authorization (
    id                  uuid        primary key,
    workspace_id        uuid        not null
                            references workspace (id) on delete cascade,
    provider            text        not null
                            check (provider in ('google_oauth', 'microsoft_oauth')),

    -- SHA-256 of the state token, never the token.
    state_hash          bytea       not null
                            check (octet_length(state_hash) = 32),

    -- The PKCE verifier, in the four-column encrypted group of §0.4. AAD binds
    -- it to workspace_id || 'mailbox_oauth_authorization' || 'verifier' || id.
    verifier_ciphertext bytea       not null
                            check (octet_length(verifier_ciphertext) between 17 and 4096),
    verifier_nonce      bytea       not null
                            check (octet_length(verifier_nonce) = 24),
    verifier_key_id     text        not null
                            check (verifier_key_id ~ '^v[0-9]{1,4}$'),
    verifier_alg        text        not null default 'xchacha20poly1305'
                            check (verifier_alg in ('xchacha20poly1305')),

    -- The exact redirect URI sent to the provider. RFC 6749 §4.1.3 requires the
    -- token exchange to repeat it byte for byte, and it is derived from
    -- TP_PUBLIC_URL rather than from a request header — a Host-derived redirect
    -- is an open redirect that leaks the authorization code.
    redirect_uri        text        not null
                            check (length(redirect_uri) between 8 and 2048),

    -- What the operator said they were connecting. Advisory only: the address
    -- that lands on the mailbox is the one the provider returned.
    email_hint          text        check (email_hint is null or email_hint = lower(email_hint)),

    -- Reconnect: the mailbox this consent must land on. NULL for a new connect.
    -- A grant for a different address than this mailbox's is refused rather than
    -- silently repointed.
    mailbox_id          uuid        references mailbox (id) on delete cascade,

    -- Who started it. An API key is not a person (design-api.md §2.6), so the
    -- user id is recorded only when a session started the flow, and the result
    -- endpoint binds to it.
    initiator_kind      text        not null
                            check (initiator_kind in ('session', 'api_key')),
    initiated_by        uuid        references app_user (id) on delete cascade,

    status              text        not null default 'pending'
                            check (status in ('pending', 'succeeded', 'failed')),
    error_code          text,
    error_detail        text        check (error_detail is null or length(error_detail) <= 2000),
    connected_mailbox_id uuid       references mailbox (id) on delete set null,

    expires_at          timestamptz not null,
    consumed_at         timestamptz,
    completed_at        timestamptz,
    created_at          timestamptz not null default now(),

    constraint mailbox_oauth_authorization_session_pair check (
        (initiator_kind = 'session') = (initiated_by is not null)
    ),
    -- A pending row has not decided anything yet.
    constraint mailbox_oauth_authorization_pending_is_clean check (
        status <> 'pending'
        or (error_code is null and connected_mailbox_id is null and completed_at is null)
    ),
    -- A failure that does not say why is the failure mode this whole surface
    -- exists to avoid.
    constraint mailbox_oauth_authorization_failure_names_a_reason check (
        status <> 'failed' or (error_code is not null and completed_at is not null)
    ),
    constraint mailbox_oauth_authorization_success_names_a_mailbox check (
        status <> 'succeeded' or (connected_mailbox_id is not null and completed_at is not null)
    ),
    -- Nothing settles without having been consumed: the only writer of a
    -- terminal status is the callback, and the callback consumes first.
    constraint mailbox_oauth_authorization_settled_is_consumed check (
        status = 'pending' or consumed_at is not null
    )
);

-- The callback's only lookup, and the uniqueness that makes a collision
-- impossible rather than unlikely.
create unique index mailbox_oauth_authorization_state_uk
    on mailbox_oauth_authorization (state_hash);

-- The purge sweep and the workspace's own history.
create index mailbox_oauth_authorization_workspace_idx
    on mailbox_oauth_authorization (workspace_id, created_at desc);

-- Reconnects, so a mailbox's in-flight consent is one index probe.
create index mailbox_oauth_authorization_mailbox_idx
    on mailbox_oauth_authorization (mailbox_id)
    where mailbox_id is not null;

alter table mailbox_oauth_authorization enable row level security;
alter table mailbox_oauth_authorization force  row level security;

-- The system arm is not a convenience: `GET /mailboxes/oauth/callback` is a
-- browser redirect from Google or Microsoft carrying no credential of ours, so
-- there is no principal to resolve a workspace from until the state row has been
-- read. The read is by `state_hash` — an unguessable 256-bit value the caller
-- must already hold — and every write that follows runs under
-- `WorkspaceScope::system_for(row.workspace_id)`, the workspace the *initiator*
-- named. `tp_is_system()` is true only when `app.actor_kind` is `system`, which
-- no request principal can set; `outhey_app` is `nobypassrls`.
create policy mailbox_oauth_authorization_tenant on mailbox_oauth_authorization
    using      (workspace_id = tp_current_workspace() or tp_is_system())
    with check (workspace_id = tp_current_workspace() or tp_is_system());

grant select, insert, update, delete on mailbox_oauth_authorization to outhey_app;

comment on table mailbox_oauth_authorization is
    'Pending mailbox OAuth consents. Holds the SHA-256 of the CSRF state (never '
    'the state itself) and the envelope-encrypted PKCE verifier, bound to the '
    'workspace and the initiating user. Single-use: the callback consumes the '
    'row with a conditional UPDATE, so a replayed state finds nothing.';

comment on column mailbox_oauth_authorization.state_hash is
    'SHA-256 of the state token. The token is returned to the caller once and '
    'never stored, so a database read yields nothing replayable.';

comment on column mailbox_oauth_authorization.verifier_ciphertext is
    'PKCE code verifier, sealed with XChaCha20-Poly1305 under a per-row key '
    'whose AAD binds it to this row. A verifier plus an intercepted code '
    'completes the exchange, so it is a secret in the same sense a password is.';
