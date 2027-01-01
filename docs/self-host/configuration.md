# Self-host Outhey

## Start the server

Install Git, Docker with Compose, and OpenSSL. Run `./scripts/setup.sh` from the repository root. The script creates `.env` if it is missing and starts three services.

| Service | Purpose | Persistent data |
| --- | --- | --- |
| `web` | Caddy serves the site and forwards API requests to the app | None |
| `app` | Rust API, scheduler and workers | `app-data` mounted at `/var/lib/outhey` |
| `db` | PostgreSQL 17 | `postgres` |

Open [local setup](http://localhost:4020/setup) to create the administrator account. Keep the instance private until setup is complete. If the page requests a token, use the one in `/var/lib/outhey/bootstrap-token.txt` inside the app container or the configured `TP_BOOTSTRAP_TOKEN`.

## Put the site behind HTTPS

Set `TP_PUBLIC_URL` in `.env` to the address users open, including the scheme. Do not include a trailing slash. The app uses this URL for links and sign-in callbacks.

The host binding `TP_HTTP_PORT` defaults to `127.0.0.1:4020`. Point your HTTPS reverse proxy at that address. Forward the entire site, including `/api/`, through one origin. Configure `TP_TRUSTED_PROXIES` only for proxies you control. Leave the database and API container ports private.

Apply changes and check the services.

```sh
docker compose up -d --wait
docker compose ps
```

To build a new version from the checked-out source, use `docker compose up --build -d --wait`.

## Keep credentials and backups

The setup script generates `POSTGRES_PASSWORD` for the database owner and `POSTGRES_APP_PASSWORD` for the runtime role. Compose uses those passwords to construct `DATABASE_MIGRATION_URL` and `DATABASE_URL`. Changing the file alone does not change the passwords in an existing PostgreSQL volume.

Keep `.env` private. Store `TP_ENCRYPTION_KEY` separately from your database backups. Losing the key prevents Outhey from opening stored credentials. Do not run the setup script with a missing environment file against an existing data volume.

To make a database archive and checksum, run

```sh
docker compose --profile backup run --rm backup now
```

For daily dumps, run `docker compose --profile backup up -d backup`. The default job starts at 03:17 in the container and retains 14 days of dumps in the `backups` volume. Copy archives and checksums to separate storage. Back up `app-data` separately. A database dump does not include uploaded files.

Test a restore on an isolated server. Initialize the same database roles, restore the archive to an empty database with `pg_restore --no-owner --single-transaction --exit-on-error`, and restore the app files and original encryption key before starting the workers.

## Connect mail and social accounts

Connect campaign accounts in **Mailboxes**. Generic SMTP and IMAP accounts do not need OAuth client credentials. For Google and Microsoft connections, use your own OAuth application. Register the redirect URL for the provider under your public origin. Set the instance relay separately for account messages such as invitations and password resets.

For social posts, open **Social posts** as a workspace owner or admin. Connect [ViceVox](https://vicevox.com) or enter a ViceVox key with `content_read` and `content_publish` access to one workspace. Choose the accounts that editors can use. ViceVox keeps scheduled posts after you disconnect the workspace. Cancel them in ViceVox if you want to stop publication.

## Configuration reference

Set values in the root `.env`. Run `docker compose exec app outhey run --help` for command-line options. A flag overrides the environment. The environment overrides the optional TOML file set by `TP_CONFIG_FILE`. The tables show application defaults before Compose supplies settings. A blank default means the command-line parser supplies no fixed value.


### Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_PUBLIC_URL` |  | Browser URL for the instance. |
| `TP_ENCRYPTION_KEY` |  | Master key in `v<N>:<base64>` format. Separate versions with commas during rotation. |
| `DATABASE_URL` |  | Connection string for the application role. |
| `TP_BIND_ADDR` | `0.0.0.0:3000` | API listener inside the app container. |
| `TP_DATA_DIR` | `/var/lib/outhey` | Directory for persistent files. |
| `TP_MODE` | `run` | Process mode. Choose `run`, `serve` or `worker`. |
| `TP_TRUSTED_PROXIES` |  | Proxy CIDRs trusted to supply the client address. |
| `TP_SHUTDOWN_TIMEOUT` | `30s` | Time for a graceful shutdown after SIGTERM. |
| `TP_ALLOW_INSECURE_PUBLIC_URL` | `false` | Permit HTTP for a non-loopback public address. |
| `TP_ALLOW_GENERATED_KEY` | `true` | Create a key in the data directory if no key was configured. |

### PostgreSQL

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_MIGRATION_URL` |  | Connection string for the migration role. |
| `DATABASE_MAX_CONNECTIONS` |  | Connection pool limit. The app calculates it from the process roles if unset. |
| `DATABASE_MIN_CONNECTIONS` | `2` | Minimum number of open pool connections. |
| `DATABASE_ACQUIRE_TIMEOUT` | `10s` | Time to wait for a connection. |
| `DATABASE_STATEMENT_TIMEOUT` | `30s` | Time limit for a database statement. |
| `DATABASE_STATEMENT_CACHE` | `100` | Prepared statements to cache. Set to zero for transaction pooling. |
| `TP_DB_CONNECT_TIMEOUT` | `60s` | Time to retry the initial database connection. |
| `TP_DB_SSL_ROOT_CERT` |  | Root CA certificate for a managed database. |
| `TP_AUTO_MIGRATE` | `true` | Apply pending migrations on startup. |

### Workers and mailbox sync

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_WORKER_CONCURRENCY` | `8` | Maximum number of jobs per worker. |
| `TP_WORKER_POLL_INTERVAL` | `2s` | Interval between queue checks when no notification arrives. |
| `TP_JOB_LEASE_DURATION` | `5m` | Time a worker holds a claimed job. |
| `TP_JOB_MAX_ATTEMPTS` | `5` | Attempts before the queue marks a job dead. |
| `TP_SCHEDULER_ENABLED` | `true` | Run the scheduler in this process. |
| `TP_IMAP_IDLE_ENABLED` | `true` | Use IMAP IDLE to receive mail updates. |
| `TP_IMAP_IDLE_MAX_CONNECTIONS` | `250` | Maximum number of concurrent IDLE connections. |
| `TP_IMAP_POLL_INTERVAL` | `2m` | Polling interval for mailboxes without IDLE. |
| `TP_SMTP_CONNECT_TIMEOUT` | `20s` | Time limit for an SMTP connection. |
| `TP_SMTP_COMMAND_TIMEOUT` | `60s` | Time limit for each SMTP command. |

### Accounts and sessions

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_DISABLE_REGISTRATION` | `true` | Block public registration. Invited members can still join. |
| `TP_ALLOW_PASSWORD_LOGIN` | `true` | Allow sign-in with a password. |
| `TP_REQUIRE_EMAIL_VERIFICATION` | `false` | Require email verification before the first sign-in. |
| `TP_PASSWORD_MIN_LENGTH` | `12` | Minimum password length. |
| `TP_PASSWORD_BREACH_CHECK` | `true` | Check passwords against the bundled list of compromised passwords. |
| `TP_SESSION_IDLE_TIMEOUT` | `7d` | Session timeout without activity. |
| `TP_SESSION_ABSOLUTE_TIMEOUT` | `30d` | Maximum session lifetime. |
| `TP_SESSION_MAX_PER_USER` | `10` | Maximum active sessions per user. |
| `TP_ENFORCE_2FA` | `false` | Require two-factor authentication. |
| `TP_LOGIN_MAX_ATTEMPTS` | `10` | Failed attempts per account before lockout. |
| `TP_LOGIN_ATTEMPT_WINDOW` | `15m` | Time window for failed attempts. |
| `TP_LOGIN_LOCKOUT_DURATION` | `15m` | Initial lockout. Repeated lockouts double up to 24 hours. |
| `TP_BOOTSTRAP_TOKEN` |  | Token for the first administrator. Generated on first boot if unset. |
| `TP_INTERNAL_TOKEN` |  | Secret for the app and its trusted proxy. |

### Single sign-on

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_OIDC_ISSUER_URL` |  | OpenID Connect discovery issuer. |
| `TP_OIDC_CLIENT_ID` |  | OpenID Connect client ID. |
| `TP_OIDC_CLIENT_SECRET` |  | Client secret. Omit for a public client with PKCE. |
| `TP_OIDC_SCOPES` | `openid profile email` | Scopes requested during sign-in. |
| `TP_OIDC_DISPLAY_NAME` | `Single sign-on` | Name of the sign-in button. |
| `TP_OIDC_AUTO_PROVISION` | `false` | Create an account on the first successful sign-in. |
| `TP_OIDC_ALLOWED_EMAIL_DOMAINS` |  | Email domains eligible for automatic account creation. |
| `TP_OIDC_ADMIN_GROUPS` |  | Group claims that grant workspace admin access. |
| `TP_OIDC_REDIRECT_PATH` | `/auth/oidc/callback` | Callback path under the public URL. |

### Mailbox OAuth

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_GOOGLE_CLIENT_ID` |  | Google OAuth client ID. |
| `TP_GOOGLE_CLIENT_SECRET` |  | Google OAuth client secret. |
| `TP_GOOGLE_LOGIN_ENABLED` | `false` | Allow Google sign-in. |
| `TP_MICROSOFT_CLIENT_ID` |  | Microsoft OAuth client ID. |
| `TP_MICROSOFT_CLIENT_SECRET` |  | Microsoft OAuth client secret. |
| `TP_MICROSOFT_TENANT` | `common` | Microsoft tenant ID, `organizations` or `common`. |
| `TP_MICROSOFT_LOGIN_ENABLED` | `false` | Allow Microsoft sign-in. |
| `TP_OAUTH_REDIRECT_PATH` | `/oauth/{provider}/callback` | Callback path. Outhey replaces `{provider}` with the provider name. |

### Instance email

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_SMTP_URL` |  | The relay in one line, such as `smtp://user:password@host:587`. Use `smtps://` for port 465. It replaces the separate settings below. |
| `TP_SMTP_HOST` |  | Relay host. |
| `TP_SMTP_PORT` | `587` | Relay port. |
| `TP_SMTP_USERNAME` |  | Relay username. |
| `TP_SMTP_PASSWORD` |  | Relay password. |
| `TP_SMTP_TLS` | `starttls` | SMTP transport encryption mode. |
| `TP_MAIL_FROM` |  | Sender address for instance email. |
| `TP_MAIL_FROM_NAME` |  | Sender display name. |
| `TP_MAIL_REPLY_TO` |  | Reply address for instance email. |

### Outbound traffic and DNS

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_EGRESS_ALLOW_PRIVATE` | `false` | Allow private, loopback and link-local destinations. |
| `TP_EGRESS_ALLOW_CIDRS` |  | Additional destination ranges allowed in CIDR format. |
| `TP_EGRESS_DENY_CIDRS` |  | Blocked destination ranges in CIDR format. |
| `TP_EGRESS_ALLOW_PORTS_MAIL` | `25,465,587,993,143,2525` | Allowed destination ports for mail connections. |
| `TP_EGRESS_MAX_REDIRECTS` | `3` | Redirect limit for outbound requests. |
| `TP_EGRESS_MAX_RESPONSE_BYTES` | `10mb` | Maximum size of an HTTP response. |
| `TP_EGRESS_TIMEOUT` | `15s` | Time limit for outbound HTTP requests. |
| `TP_OUTBOUND_PROXY_URL` |  | Proxy for outbound HTTP. Mail connections use their own settings. |
| `TP_OFFLINE_MODE` | `false` | Limit outbound traffic to configured destinations. |
| `TP_DNS_RESOLVERS` |  | DNS servers for address resolution and delivery checks. |
| `TP_DNS_TIMEOUT` | `5s` | DNS lookup timeout. |
| `TP_EXTRA_CA_BUNDLE` |  | Extra trusted CA certificates for outbound TLS. |

### Billing

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_BILLING_ENABLED` | `false` | Enable the billing service. |
| `STRIPE_SECRET_KEY` |  | Stripe server credential. |
| `STRIPE_PUBLISHABLE_KEY` |  | Stripe key for the browser. |
| `STRIPE_WEBHOOK_SECRET` |  | Signing secret for Stripe webhooks. |
| `TP_BILLING_PLANS_PATH` |  | Path to the plan catalog. |
| `TP_BILLING_PORTAL_ENABLED` | `true` | Show the customer portal link. |
| `TP_BILLING_TRIAL_DAYS` | `0` | Trial duration in days. |
| `TP_BILLING_GRACE_PERIOD` | `7d` | Grace period after a failed payment. |

### Model providers

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_LLM_PROVIDER` | `none` | Model provider. Supported values include `none`, `openai`, `anthropic`, `openai_compatible` and `ollama`. |
| `TP_LLM_BASE_URL` |  | Base URL for a compatible endpoint or Ollama. |
| `TP_LLM_API_KEY` |  | Instance model credential. |
| `TP_LLM_MODEL` |  | Model identifier. |
| `TP_LLM_TIMEOUT` | `60s` | Time limit for a model request. |
| `TP_LLM_MAX_MONTHLY_CALLS` | `0` | Monthly call limit for the instance key. Zero removes the limit. |
| `TP_ALLOW_WORKSPACE_PROVIDER_KEYS` | `true` | Let workspaces store provider keys. |

### Files and imports

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_STORAGE_PROVIDER` | `local` | File storage backend. |
| `TP_STORAGE_PATH` |  | Local storage directory under the data directory. |
| `TP_S3_ENDPOINT` |  | S3-compatible endpoint. |
| `TP_S3_REGION` |  | Storage region. |
| `TP_S3_BUCKET` |  | Bucket name. |
| `TP_S3_ACCESS_KEY_ID` |  | Storage access key ID. |
| `TP_S3_SECRET_ACCESS_KEY` |  | Storage secret. |
| `TP_S3_FORCE_PATH_STYLE` | `false` | Use path-style bucket addresses. |
| `TP_MAX_UPLOAD_BYTES` | `25mb` | Maximum bytes per upload. |
| `TP_MAX_IMPORT_ROWS` | `1000000` | Maximum rows per CSV import. |

### Diagnostics

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_LOG_LEVEL` | `info,sqlx=warn,hyper=warn,tower_http=info,async_imap=warn` | Log filter by module. |
| `TP_LOG_FORMAT` | `json` | Choose `json`, `compact` or `pretty`. |
| `TP_METRICS_ENABLED` | `false` | Expose Prometheus metrics. |
| `TP_METRICS_BIND_ADDR` | `127.0.0.1:9090` | Address of the metrics listener. |
| `TP_METRICS_TOKEN` |  | Bearer token for metrics. Required for a non-loopback listener. |
| `TP_HEALTH_DETAIL_TOKEN` |  | Token for detailed readiness reports. |
| `TP_OTLP_ENDPOINT` |  | Destination for exported traces. |
| `TP_OTEL_SERVICE_NAME` | `outhey` | Service name in traces. |
| `TP_OTEL_SAMPLE_RATIO` | `0.05` | Fraction of requests to trace. |
| `TP_SENTRY_DSN` |  | Error reporting endpoint. |

### API access

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_CORS_ALLOWED_ORIGINS` |  | Origins allowed to call the API. Defaults to the same origin. |
| `TP_API_RATE_LIMIT` | `600` | Requests per minute per API key. |
| `TP_UI_RATE_LIMIT` | `1200` | Requests per minute per browser session. |
| `TP_ANON_RATE_LIMIT` | `120` | Anonymous requests per minute per IP address. |

### Tracking and shared reports

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_TRACKING_ENABLED` | `false` | Enable open and click tracking. |
| `TP_ACME_ENABLED` | `false` | Manage certificates for tracking domains. |
| `TP_ACME_EMAIL` |  | ACME contact email. |
| `TP_ACME_DIRECTORY_URL` |  | ACME directory endpoint. |
| `TP_ACME_CACHE_DIR` |  | Certificate and account key cache. |
| `TP_TRACKING_TLS_BIND_ADDR` |  | TLS listener for tracking domains. |
| `TP_TRACKING_MAX_DOMAINS` | `0` | Tracking domain limit. Zero removes the limit. |
| `TP_ENABLE_PUBLIC_SHARE_LINKS` | `true` | Allow read-only links to campaign reports. |
| `TP_SHARE_LINK_TTL` | `30d` | Lifetime of a report link. |

### Agent access

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_ENABLE_MCP_SERVER` | `false` | Enable the MCP server. |
| `TP_MCP_BIND_ADDR` | `127.0.0.1:3001` | MCP listener address. |

### Workspace defaults

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_DEFAULT_TIMEZONE` | `UTC` | Time zone for a new workspace when the request names none. Setup and sign-up send the time zone of the browser. |
| `TP_MAX_WORKSPACES` | `0` | Workspace limit. Zero removes the limit. |
| `TP_MAX_MAILBOXES` | `0` | Mailbox limit. Zero removes the limit. |
| `TP_ALLOW_INSECURE_MAILBOX_TLS` | `false` | Allow a pinned certificate for an internal mail server. |

### Crypto invoices

The billing provider reads these settings separately from the command-line options.

| Variable | Default | Purpose |
| --- | --- | --- |
| `TP_CRYPTO_BILLING_PROVIDER` | `none` | Select `btcpay` for a BTCPay Server store. |
| `TP_CRYPTO_BILLING_URL` | | BTCPay Server URL. |
| `TP_CRYPTO_BILLING_STORE_ID` | | Store that receives payments. |
| `TP_CRYPTO_BILLING_API_KEY` | | Credential for the store. |
| `TP_CRYPTO_BILLING_WEBHOOK_SECRET` | | Signing secret for payment callbacks. |
| `TP_CRYPTO_BILLING_CONFIRMATIONS` | `1` | Confirmations required for settlement. |
| `TP_CRYPTO_BILLING_UNDERPAYMENT_TOLERANCE_BPS` | `0` | Accepted shortfall in basis points. |
| `TP_CRYPTO_BILLING_EXPIRY_MINUTES` | `60` | Invoice lifetime in minutes. |
