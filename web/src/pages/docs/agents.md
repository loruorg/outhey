---
layout: ../../layouts/Guide.astro
title: CLI and MCP server
description: Give a command line tool or an MCP client limited access to your workspace.
---
# CLI and MCP server

Install Node.js 22.13 or later. Clone the [Outhey repository](https://github.com/loruorg/outhey) and open the project directory.

1. Create a [workspace API key](/docs/api) with only the permissions you need.
2. Pass the key to the process through `OUTHEY_API_KEY`. Keep the key out of command history and version control.
3. For a self-hosted server, set `OUTHEY_URL` to your public URL. A group key also needs `OUTHEY_WORKSPACE_ID`.
4. Run `node cli/outhey.mjs check` to check access. Run `node cli/outhey.mjs instructions` for examples.

To use an MCP client, set the command to `node` and use the absolute path to `cli/outhey.mjs` followed by `mcp` as its arguments. Set the same environment variables for the client. For details, see the [CLI guide](https://github.com/loruorg/outhey/tree/main/cli).

Use a read-only key when the client only needs to list campaigns or check mailbox status.
