# Contributing to Outhey

For a bug report, include the steps to reproduce the problem, what you expected and what happened. Remove email addresses, tokens and message bodies from logs and screenshots. Send security reports privately to [support@outhey.com](mailto:support@outhey.com).

## Development

Start with the [local installation](README.md#run-outhey-locally). Use test mailboxes and test contacts. Follow [DESIGN.md](DESIGN.md) for web changes.

The API and workers share a Rust workspace. Use rustup to install the toolchain in [rust-toolchain.toml](backend/rust-toolchain.toml). Run these checks from the repository root.

```sh
cd backend
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
```

For database tests, run `./scripts/test-database.sh` from the project root. It starts a temporary PostgreSQL container and removes it after the tests. To check setup, workspace access and public form submission, build the server with `cargo build --locked` in `backend`, then run `./scripts/smoke.sh` from the root. Both checks require Docker and OpenSSL. The second also requires Node.js 22 or later.

Run `./scripts/test-sending.sh` with the same build to test campaign delivery. It starts local DNS, IMAP and SMTP servers, imports one contact and verifies that the SMTP server accepted the message. All mail stays on the test host.

The web app uses Astro and React. Use Node.js 26 and pnpm 12.6.0. From the repository root, run

```sh
cd web
pnpm install --frozen-lockfile
pnpm format
pnpm lint
pnpm test
pnpm build
```

Register new endpoints in the versioned OpenAPI router. Give each schema change a new migration number. Document new deployment settings in the [configuration reference](docs/self-host/configuration.md) and the example environment file.

## Pull requests

Describe the change and how you tested it. Include a screenshot for a visible change. Read the [Outhey Contributor License Agreement](CONTRIBUTOR_LICENSE_AGREEMENT.md) and tick the agreement box in your first pull request.
