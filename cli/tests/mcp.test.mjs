import test from "node:test";
import assert from "node:assert/strict";
import { core, tools } from "../src/catalog.mjs";
import { fixture, token, id } from "./fixtures.mjs";

test("the stdio server handles discovery, initialization and calls while stdin stays open", async (t) => {
  const { mcp, seen } = await fixture(t, () => ({
    body: { object: "list", data: [], has_more: false },
  }));
  const call = mcp();
  const meta = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": { name: "test", version: "1.0" },
  };
  const discovered = await call("server/discover", { _meta: meta });
  assert.deepEqual(discovered.result.supportedVersions, ["2026-07-28"]);
  assert.equal(discovered.result.resultType, "complete");
  assert.equal(
    discovered.result._meta["io.modelcontextprotocol/serverInfo"].name,
    "outhey",
  );
  const unsupported = await call("tools/list", {
    _meta: { ...meta, "io.modelcontextprotocol/protocolVersion": "unknown" },
  });
  assert.equal(unsupported.error.code, -32022);
  const initialized = await call("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "test", version: "1.0" },
  });
  assert.equal(initialized.result.protocolVersion, "2025-06-18");
  assert.deepEqual(initialized.result.capabilities, { tools: {} });
  assert.deepEqual((await call("ping")).result, {});
  const list = await call("tools/list");
  assert.equal(list.result.tools.length, tools.length);
  assert.ok(Buffer.byteLength(JSON.stringify(list)) < 50000);
  assert.ok(
    list.result.tools.every(
      (tool) => tool.inputSchema.additionalProperties === false,
    ),
  );
  const bad = await call("tools/call", {
    name: "campaigns_list",
    arguments: { top_k: 3 },
  });
  assert.equal(bad.result.isError, true);
  assert.match(bad.result.content[0].text, /limit/);
  const spoof = await call("tools/call", {
    name: "campaigns_list",
    arguments: { url: "https://example.invalid" },
  });
  assert.equal(spoof.result.isError, true);
  assert.equal(seen.length, 0);
  const result = await call("tools/call", {
    name: "campaigns_list",
    arguments: { q: "how #one & two", limit: 2 },
    _meta: meta,
  });
  assert.equal(result.result.resultType, "complete");
  assert.deepEqual(result.result.structuredContent, {
    object: "list",
    data: [],
    has_more: false,
  });
  assert.deepEqual(
    JSON.parse(result.result.content[0].text),
    result.result.structuredContent,
  );
  assert.equal(seen[0].path, "/api/v1/campaigns?q=how+%23one+%26+two&limit=2");
  assert.equal(seen[0].headers.authorization, "Bearer " + token);
});

test("core restricts discovery and execution and returns API problem fields in tool errors", async (t) => {
  const { mcp, seen } = await fixture(t, () => ({
    status: 429,
    headers: { "retry-after": "17" },
    body: { detail: "Wait.", code: "limited", action_id: id },
  }));
  const call = mcp("--core");
  const list = await call("tools/list");
  assert.ok(core.length < tools.length);
  assert.equal(list.result.tools.length, core.length);
  const forbidden = await call("tools/call", { name: "inbox_list" });
  assert.equal(forbidden.error.code, -32602);
  assert.equal(seen.length, 0);
  const limited = await call("tools/call", {
    name: "social_get",
    arguments: { id },
  });
  assert.equal(limited.result.isError, true);
  const problem = JSON.parse(limited.result.content[0].text);
  assert.equal(problem.action_id, id);
  assert.equal(problem.retry_after, "17");
  assert.equal(problem.status, 429);
});

test("MCP sends one reply and waits for the existing message ID without resending", async (t) => {
  const { mcp, seen } = await fixture(t, ({ method }) =>
    method === "POST"
      ? { status: 202, body: { id, delivery_status: "planned" } }
      : { body: { id, delivery_status: "sent" } },
  );
  const call = mcp();
  const reply = await call("tools/call", {
    name: "inbox_reply",
    arguments: {
      id,
      body_html: "<p>Test</p>",
      to: ["test@example.invalid"],
      wait: true,
    },
  });
  assert.equal(reply.result.structuredContent.delivery_status, "sent");
  assert.equal(seen.length, 2);
  assert.equal(seen[0].path, "/api/v1/threads/" + id + "/reply");
  assert.equal(seen[0].method, "POST");
  assert.ok(seen[0].headers["idempotency-key"]);
  assert.deepEqual(seen[0].body, {
    body_html: "<p>Test</p>",
    to: ["test@example.invalid"],
  });
  assert.equal(seen[1].path, "/api/v1/scheduled_messages/" + id);
  assert.equal(seen[1].method, "GET");
});
