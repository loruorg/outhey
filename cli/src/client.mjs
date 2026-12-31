import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { catalog, requestFor, validate } from "./catalog.mjs";

export const hosted = "https://outhey.com";

export class ClientError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.details = details;
  }
}

export function origin(value = hosted) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Use a full URL for the Outhey server.");
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (
    (url.protocol !== "https:" && !(local && url.protocol === "http:")) ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new Error(
      "Set OUTHEY_URL to an HTTPS origin. HTTP is allowed on localhost.",
    );
  }
  return url.origin;
}

export function client({ url, key, workspace }) {
  const base = origin(url);
  if (workspace)
    validate("workspace", { type: "string", format: "uuid" }, workspace);
  if (key && !/^[!-~]+$/.test(key))
    throw new Error("Remove spaces from OUTHEY_API_KEY.");
  async function send(
    { path, method = "GET", data = {}, idempotencyKey },
    { session, anonymous = false, signal, scope } = {},
  ) {
    const target = new URL("/api/v1" + path, base);
    const headers = new Headers({ accept: "application/json" });
    if (session) {
      headers.set("cookie", session.cookie);
      headers.set("x-csrf-token", session.csrf);
    } else if (!anonymous) {
      if (!key)
        throw new ClientError(
          "Set OUTHEY_API_KEY or run init --key - with the key on stdin.",
        );
      headers.set("authorization", "Bearer " + key);
      if (workspace) headers.set("x-workspace-id", workspace);
    }
    let body;
    if (method === "GET") target.search = new URLSearchParams(data).toString();
    else {
      headers.set("content-type", "application/json");
      headers.set("idempotency-key", idempotencyKey ?? randomUUID());
      body = JSON.stringify(data);
    }
    const limit = AbortSignal.timeout(30000);
    let response;
    let result;
    try {
      response = await fetch(target, {
        method,
        headers,
        body,
        redirect: "error",
        signal: signal ? AbortSignal.any([signal, limit]) : limit,
      });
      if (response.status !== 204) result = await response.json();
    } catch {
      const details = {};
      const retryKey = headers.get("idempotency-key");
      if (retryKey) details.idempotency_key = retryKey;
      throw new ClientError(
        "Outhey did not return JSON. Check the server URL and connection." +
          (body ? " Check the result before retrying." : ""),
        details,
      );
    }
    if (!response.ok) {
      const guidance = {
        401: "Set a valid OUTHEY_API_KEY for this server.",
        403: scope
          ? "Check your role and the " + scope + " scope."
          : "Check your workspace access.",
        404: "Check the ID and workspace with the list command.",
        409: "Read the current state before retrying.",
        429: "Wait for the request limit to reset.",
      };
      const info = { status: response.status };
      for (const name of [
        "code",
        "request_id",
        "retry_at",
        "action_id",
        "errors",
        "retry_after",
      ])
        if (result?.[name] != null) info[name] = result[name];
      if (response.headers.has("retry-after"))
        info.retry_after = response.headers.get("retry-after");
      const detail = [
        result?.detail || result?.title || "Outhey refused the request.",
        guidance[response.status] || "Check the fields with --help.",
      ].join(" ");
      const error = JSON.parse(
        JSON.stringify({ detail, info }, (_name, value) =>
          key && typeof value === "string"
            ? value.replaceAll(key, "[hidden]")
            : value,
        ),
      );
      throw new ClientError(error.detail, error.info);
    }
    return { data: result ?? { ok: true }, headers: response.headers };
  }

  async function run(tool, args, signal) {
    const request = requestFor(tool, args);
    const { data } = await send(request, { scope: tool.scope, signal });
    if (!request.waiting || args.run_at || args.send_at) return data;
    const stop = AbortSignal.timeout(60_000);
    const until = signal ? AbortSignal.any([signal, stop]) : stop;
    const social = tool.name === "social_publish";
    const item = catalog.get(social ? "social_get" : "inbox_delivery");
    const rows = social ? data.actions : [data];
    if (
      !Array.isArray(rows) ||
      rows.length === 0 ||
      rows.some((row) => !row?.id)
    )
      throw new ClientError(
        "Outhey accepted the request but returned no delivery ID. Check the workspace before retrying.",
      );
    const pending = (row) =>
      social
        ? ["queued", "running"].includes(row.status)
        : ["planned", "claimed", "sending"].includes(row.delivery_status);
    try {
      while (rows.some(pending)) {
        await sleep(1500, undefined, { signal: until });
        for (const [i, row] of rows.entries())
          if (pending(row)) {
            const status = await send(requestFor(item, { id: row.id }), {
              scope: item.scope,
              signal: until,
            });
            rows[i] = status.data;
          }
      }
    } catch (error) {
      if (!stop.aborted)
        throw new ClientError(
          "Outhey accepted the request. Check delivery with " +
            item.name +
            " before retrying.",
          { ids: rows.map((row) => row.id), ...error.details },
        );
      return {
        ...(social ? data : rows[0]),
        wait_timed_out: true,
        check_with: item.name,
      };
    }
    return social ? data : rows[0];
  }
  return { run, send, base, authenticated: Boolean(key) };
}
