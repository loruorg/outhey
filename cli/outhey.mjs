#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { catalog, tools } from "./src/catalog.mjs";
import { check, connect, init, signup } from "./src/setup.mjs";
import { serve } from "./src/mcp.mjs";
import manifest from "./package.json" with { type: "json" };

process.stdout.on("error", (error) => {
  if (error.code === "EPIPE") process.exit(0);
  process.exitCode = 1;
});

const usage =
  `Outhey CLI
  outhey-cli instructions
  outhey-cli check
  outhey-cli init --key -
  outhey-cli signup --url ORIGIN --email ADDRESS [--name NAME] [--token -] [--scopes LIST]
  outhey-cli mcp [--core]
  outhey-cli <group> <action> [--input JSON|-] [--field value] [--json]

Use OUTHEY_API_KEY or --key - to read a key from stdin. Use OUTHEY_URL for a
self-hosted server and OUTHEY_WORKSPACE_ID for a group key. Flags --url and
--workspace override those settings. Commands never prompt. --json gives compact output.

For agents
  Run outhey-cli instructions for setup, examples and MCP.
  Run outhey-cli <group> <action> --help for fields and required scopes.

Commands
` +
  tools
    .map((tool) => "  " + tool.name.replace("_", " ").padEnd(22) + tool.summary)
    .join("\n");

function readInput(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(
      "Use valid JSON with --input or pipe a JSON object to --input -.",
    );
  }
}

function cliValue(schema, value) {
  if (typeof value === "boolean") return value;
  if (schema.type === "array")
    return value.startsWith("[")
      ? readInput(value)
      : value.split(",").map((s) => s.trim());
  if (schema.type === "integer" && /^[0-9]+$/.test(value)) return Number(value);
  return value;
}
function print(result, compact) {
  process.stdout.write(
    (typeof result === "string"
      ? result
      : JSON.stringify(result, null, compact ? 0 : 2)
    ).trimEnd() + "\n",
  );
}
const string = { type: "string" };
const boolean = { type: "boolean" };
async function main(args) {
  if (!args.length || args[0] === "--help" || args[0] === "help") {
    print(usage);
    return;
  }
  if (args[0] === "--version") {
    print(manifest.version);
    return;
  }
  if (args[0] === "instructions") {
    print(await readFile(new URL("./agents.md", import.meta.url), "utf8"));
    return;
  }
  const [group, action] = args;
  const single = ["mcp", "check", "init", "signup"].includes(group);
  const tool = catalog.get(group + "_" + action);
  if (!single && !tool)
    throw new Error(
      "Unknown command. Run outhey-cli --help for the command list.",
    );
  if (tool && args.includes("--help")) {
    print({
      command: group + " " + action,
      description: tool.summary,
      scope: tool.scope,
      input: tool.inputSchema,
    });
    return;
  }
  const fields = Object.entries(tool?.inputSchema.properties ?? {});
  const flags = Object.fromEntries(
    fields.map(([key, schema]) => [
      key.replaceAll("_", "-"),
      schema.type === "boolean" ? boolean : string,
    ]),
  );
  const options =
    group === "signup"
      ? {
          url: string,
          json: boolean,
          email: string,
          name: string,
          token: string,
          scopes: string,
        }
      : {
          url: string,
          workspace: string,
          ...(group === "mcp"
            ? { core: boolean }
            : { json: boolean, key: string }),
          ...flags,
        };
  if (tool) options.input = string;
  let values;
  try {
    ({ values } = parseArgs({
      args: args.slice(single ? 1 : 2),
      options,
      allowNegative: true,
    }));
  } catch {
    throw new Error(
      "Invalid option. Use --help to see the accepted fields. Use --no- before a boolean to turn it off.",
    );
  }
  if (
    (values.key !== undefined && values.key !== "-") ||
    (values.token !== undefined && values.token !== "-")
  )
    throw new Error("Pass a secret on stdin using --key - or --token -.");
  if (
    [values.input, values.key, values.token].filter((value) => value === "-")
      .length > 1
  )
    throw new Error(
      "Only one option can read stdin. Use OUTHEY_API_KEY with --input -.",
    );
  if (values.input === "-" || values.key === "-" || values.token === "-") {
    if (process.stdin.isTTY)
      throw new Error("Pipe the value into stdin. The CLI does not prompt.");
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const value = Buffer.concat(chunks).toString().trim();
    if (!value) throw new Error("Pass a nonempty value on stdin.");
    if (values.key) values.key = value;
    else if (values.token) values.token = value;
    else values.input = value;
  }
  if (group === "init") return print(await init(values), values.json);
  if (group === "signup") return print(await signup(values), values.json);
  const api = await connect(values);
  if (group === "mcp") return serve(api, values.core);
  if (group === "check") {
    const report = await check(api);
    print(report, values.json);
    if (!report.authenticated) process.exitCode = 1;
    return;
  }
  const data = values.input === undefined ? {} : readInput(values.input);
  if (!data || typeof data !== "object" || Array.isArray(data))
    throw new Error("Pass a JSON object to --input.");
  for (const [field, schema] of fields) {
    const flag = field.replaceAll("_", "-");
    if (!Object.hasOwn(values, flag)) continue;
    if (Object.hasOwn(data, field))
      throw new Error("Supply " + field + " once, in JSON or with a flag.");
    data[field] = cliValue(schema, values[flag]);
  }
  print(await api.run(tool, data), values.json);
}

main(process.argv.slice(2)).catch((error) => {
  process.stderr.write(
    JSON.stringify({ message: error.message, ...error.details }) + "\n",
  );
  process.exitCode = 1;
});
