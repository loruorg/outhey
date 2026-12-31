import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, realpath } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

export const id = "11111111-1111-4111-8111-111111111111";
export const account = "22222222-2222-4222-8222-222222222222";
export const token = "fixture-test-key";
const binary = fileURLToPath(new URL("../outhey.mjs", import.meta.url));

export async function fixture(
  t,
  respond = () => ({ status: 404, body: { detail: "Unexpected request." } }),
) {
  const home = await realpath(await mkdtemp(join(tmpdir(), "outhey-cli-")));
  const seen = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const request = {
      method: req.method,
      path: req.url,
      headers: req.headers,
      body: chunks.length
        ? JSON.parse(Buffer.concat(chunks).toString())
        : undefined,
    };
    seen.push(request);
    const { status = 200, body, headers = {} } = respond(request);
    res.writeHead(status, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify(body));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const url = "http://127.0.0.1:" + server.address().port;
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(home, { recursive: true, force: true });
  });
  function start(args, env) {
    return spawn(process.execPath, [binary, ...args], {
      cwd: home,
      env: {
        HOME: home,
        USERPROFILE: home,
        OUTHEY_URL: url,
        OUTHEY_API_KEY: token,
        ...env,
      },
      timeout: 10000,
    });
  }
  async function run(args, { input = "", env = {} } = {}) {
    const child = start(args, env);
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.setEncoding("utf8").on("data", (chunk) => {
      stderr += chunk;
    });
    child.stdin.end(input);
    const [code, signal] = await once(child, "close");
    assert.equal(signal, null);
    return { code, stdout, stderr };
  }
  function mcp(...args) {
    const child = start(["mcp", ...args]);
    const closed = once(child, "close");
    const lines = createInterface({ input: child.stdout })[
      Symbol.asyncIterator
    ]();
    let stderr = "";
    let id = 0;
    child.stderr.setEncoding("utf8").on("data", (chunk) => {
      stderr += chunk;
    });
    t.after(async () => {
      child.stdin.end();
      const [code] = await closed;
      assert.equal(code, 0);
      assert.equal(stderr, "");
    });
    return async (method, params = {}) => {
      id += 1;
      child.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n",
      );
      const { done, value } = await lines.next();
      assert.equal(done, false, "MCP must respond before stdin closes");
      const response = JSON.parse(value);
      assert.equal(response.id, id);
      assert.equal(response.jsonrpc, "2.0");
      return response;
    };
  }
  return { home, seen, url, run, mcp };
}
