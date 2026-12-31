# Outhey CLI and MCP server

Use Node.js 22.13 or later. The commands below run from the root of this repository. The CLI has no package dependencies.

```sh
node cli/outhey.mjs --help
node cli/outhey.mjs instructions
```

The CLI and MCP server use the same [Outhey API](https://outhey.com/docs/api). See the [agent guide](agents.md) for job steps, required scopes and examples.

## Connect an existing account

Create a key in **Integrations → API keys**. For a read-only check of campaigns, grant `campaigns:read`. Set `OUTHEY_API_KEY` in the process environment through your secret manager. For a self-hosted server, also set `OUTHEY_URL` to its HTTPS origin. Local development permits HTTP on loopback addresses.

```sh
node cli/outhey.mjs check
node cli/outhey.mjs campaigns list --limit 5 --json
node cli/outhey.mjs campaigns preflight --help
```

To store a key instead, pipe it to `node cli/outhey.mjs init --key -`. The command verifies the key, writes `~/.config/outhey/credentials.json` with mode 600 and installs the [agent skill](SKILL.md) in the current project under `.agents/skills/outhey/`. It preserves any existing credentials. Move the old file before you replace a key. Set `OUTHEY_WORKSPACE_ID` for a group key.

## Set up a new self-hosted server

Only the first administrator uses `signup`. Set `OUTHEY_URL` and `ADMIN_EMAIL`, then pipe your server setup token to this command. Omit `--token -` if the local server accepts setup without a token.

```sh
node cli/outhey.mjs signup --email "$ADMIN_EMAIL" --token -
```

The command creates the first administrator, issues a key and signs out the setup session. It writes the password to `~/.config/outhey/administrator-password` and the key to `~/.config/outhey/credentials.json`. Both files use mode 600. Store the password in your password manager. The default key has `mailboxes:read`, `warmup:read` and `campaigns:read`. To choose other CLI scopes, pass a comma-separated list with `--scopes`.

## Send commands from a script

Use `--input -` to read a JSON object from stdin. Use `--json` for compact output. Errors go to stderr with a nonzero exit code. Use `--no-weekdays-only` to set a boolean to false. Array flags accept a comma-separated list or a JSON array.

```sh
printf '%s\n' '{"limit":5,"include_archived":false}' | node cli/outhey.mjs campaigns list --input - --json
```

A write gets a new idempotency key. For commands that support `--idempotency-key`, pass a unique value and keep it for retries of the same request. Check the delivery status before you retry a send. A scheduled request returns when the server accepts the schedule.

## Use MCP over stdio

Use an absolute path in your client configuration. Pass credentials through the process environment or the local credentials file. Remove `--core` to include inbox, CRM, DNS, reports, suppressions and webhooks.

```json
{
  "mcpServers": {
    "outhey": {
      "command": "node",
      "args": ["/absolute/path/to/outhey/cli/outhey.mjs", "mcp", "--core"]
    }
  }
}
```

The server supports stateless discovery and clients that use `initialize`. It sends JSON-RPC responses on stdout. Tool arguments cannot change the server or the workspace. API scopes control access in both modes.

## Test

```sh
node --test cli/tests/*.test.mjs
```

The tests run the executable against a local HTTP server. They use temporary credentials and make no external requests.
