import { execFile, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { resolve } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { promisify } from "node:util";
import { startMailFixture } from "./mail-fixture.mjs";

const [, , binary, scratch, container] = process.argv;
const origin = "https://localhost:4020";
const recipient = "visitor@client.example.com";
const sender = "alex@sending.example.com";
const subject = "Studio visit";
const canceled = new AbortController();
for (const event of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(event, () => canceled.abort());
}

let step = "isolated database setup";
let server;
let mail;

function check(ok) {
  if (!ok) throw new Error();
}

// Only print machine codes. API details and process errors can include credentials.
function code(value) {
  return typeof value === "string" && /^[a-z][a-z0-9_.]{0,63}$/.test(value)
    ? value
    : "unknown";
}

async function waitFor(label, seconds, ready) {
  step = label;
  const end = Date.now() + seconds * 1000;
  while (Date.now() < end) {
    canceled.signal.throwIfAborted();
    if (server.exitCode !== null || server.signalCode !== null) {
      step += " (server stopped)";
      throw new Error();
    }
    if (await ready()) return;
    await pause(500, undefined, { signal: canceled.signal });
  }
  step += " (timeout)";
  throw new Error();
}

async function startServer() {
  step = "API startup";
  const listener = createServer().listen(0, "127.0.0.1");
  await once(listener, "listening");
  const bind = "127.0.0.1:" + listener.address().port;
  listener.close();
  await once(listener, "close");

  // The test starts a new installation. Never load the host's mail or account settings.
  const env = {
    TP_BIND_ADDR: bind,
    TP_PUBLIC_URL: origin,
    TP_AUTO_MIGRATE: "true",
    TP_OFFLINE_MODE: "false",
    TP_DNS_RESOLVERS: "127.0.0.1:" + mail.dnsPort,
    TP_EGRESS_ALLOW_CIDRS: "127.0.0.1/32",
    TP_EGRESS_ALLOW_PORTS_MAIL: [mail.imapPort, mail.smtpPort].join(","),
    TP_EXTRA_CA_BUNDLE: mail.caPath,
  };
  for (const key of [
    "DATABASE_URL",
    "DATABASE_MIGRATION_URL",
    "TP_DATA_DIR",
    "TP_ENCRYPTION_KEY",
    "TP_INTERNAL_TOKEN",
  ]) {
    env[key] = process.env[key];
  }
  server = spawn(resolve(binary), ["run"], {
    cwd: scratch,
    env,
    stdio: "ignore",
  });
  await once(server, "spawn");
  await writeFile(resolve(scratch, "api.pid"), String(server.pid));
  const request = (path, init) =>
    fetch("http://" + bind + path, {
      ...init,
      redirect: "error",
      signal: AbortSignal.any([canceled.signal, AbortSignal.timeout(30000)]),
    });
  await waitFor("migrations and API startup", 120, async () => {
    const res = await request("/readyz").catch(() => null);
    await res?.body?.cancel();
    return res?.ok;
  });
  return request;
}

async function setup(request) {
  const headers = { origin, accept: "application/json" };
  async function api(path, body, method = body ? "POST" : "GET") {
    step = method + " " + path;
    const res = await request("/api/v1/" + path, {
      method,
      headers: body
        ? {
            ...headers,
            "idempotency-key": randomUUID(),
            "content-type": "application/json",
          }
        : headers,
      body: body && JSON.stringify(body),
    });
    if (!res.ok) {
      const problem = await res.json().catch(() => null);
      step += " (HTTP " + res.status + ", " + code(problem?.code) + ")";
      throw new Error();
    }
    if (path === "auth/setup") {
      const cookies = res.headers
        .getSetCookie()
        .map((line) => line.split(";", 1)[0]);
      headers.cookie = cookies.join("; ");
      headers["x-csrf-token"] = cookies
        .find((item) => item.startsWith("tp_csrf="))
        ?.slice(8);
      check(
        headers["x-csrf-token"] &&
          cookies.some((item) => item.startsWith("tp_session=")),
      );
    }
    if (res.status !== 204) return res.json();
  }
  check((await api("auth/options")).setup === "local");
  const session = await api("auth/setup", {
    email: "owner@example.org",
    password: "Z7!" + randomBytes(32).toString("hex"),
    name: "Local owner",
    workspace_name: "Local studio",
  });
  check(session.status === "authenticated" && session.workspaces.length === 1);
  const workspaceId = session.workspaces[0].id;
  headers["x-workspace-id"] = workspaceId;
  return { api, workspaceId };
}

async function connectMailbox(api) {
  const domain = await api("domains", { domain: "sending.example.com" });
  const path = "domains/" + domain.id;
  await api(path + "/dkim", { selectors: ["studio"] }, "PATCH");
  await api(path + "/check", { deep: false });
  const endpoint = (port) => ({
    host: "127.0.0.1",
    port,
    security: "tls",
    username: mail.username,
    password: mail.password,
  });
  const { mailbox, connection_test: probe } = await api("mailboxes/imap", {
    email: sender,
    sender_first_name: "Alex",
    sender_last_name: "Grant",
    imap: endpoint(mail.imapPort),
    smtp: endpoint(mail.smtpPort),
    use_same_password: true,
  });
  step = "mailbox domain link";
  check(domain.id && mailbox.domain_id === domain.id);
  step = "mailbox probe (" + code(probe?.failing_stage ?? mailbox.status) + ")";
  check(probe && mailbox.status === "active");
  return mailbox.id;
}

async function importLead(api) {
  const list = await api("lead_lists", { name: "Studio visitors" });
  const batch = await api("leads/import", {
    csv: "email,first_name\n" + recipient + ",Sam\n",
    file_name: "visitors.csv",
    list_id: list.id,
    dedupe_mode: "skip",
  });
  check(batch.rows_parsed === 1 && !batch.has_written_leads);
  const applied = await api("leads/imports/" + batch.id + "/confirm", {});
  check(applied.rows_created === 1 && applied.rows_dropped === 0);
  const { data } = await api("leads");
  check(
    data.length === 1 &&
      data[0].email === recipient &&
      data[0].list_ids.includes(list.id),
  );
  return { listId: list.id, leadId: data[0].id };
}

async function activate(api, mailboxId, listId) {
  const campaign = await api("campaigns", {
    name: "Studio visits",
    start_mode: "manual",
    schedule_tz: "UTC",
  });
  const path = "campaigns/" + campaign.id;
  const steps = [
    [
      0,
      subject,
      "Hi {{first_name|there}},\n\nWould you like to visit the studio?\n\nAlex",
    ],
    [3, "Visit times", "Would a morning visit work for you?\n\nAlex"],
  ];
  for (const [delay_days, title, body_text] of steps) {
    await api(path + "/steps", {
      type: "email",
      delay_days,
      variants: [{ subject: title, body_text }],
    });
  }
  const audience = await api(path + "/audience", { list_ids: [listId] });
  check(audience.enrolled === 1);
  await api(path + "/senders", { mailbox_ids: [mailboxId] }, "PUT");
  await api(
    path + "/schedule",
    {
      windows: [
        {
          name: "Every day",
          days: [1, 2, 3, 4, 5, 6, 7],
          from_time: "00:00:00",
          to_time: "23:59:59",
          schedule_tz: "UTC",
        },
      ],
    },
    "PUT",
  );
  const policy = await api(path + "/policy");
  await api(
    path + "/policy",
    {
      ...policy,
      time_gap_minutes: 0,
      random_extra_minutes_max: 0,
      mailbox_min_gap_seconds: 5,
      mailbox_max_gap_seconds: 9,
      open_tracking: false,
      link_tracking: false,
      stop_on_reply: true,
      slow_ramp_enabled: false,
    },
    "PUT",
  );
  await api(path + "/sequence/publish", {});
  await api(path + "/sequence/coverage/refresh", {});
  const clearance = await api(path + "/clearance", {});
  const failures = clearance.checks
    .filter((item) => item.severity === "blocking" && item.outcome !== "pass")
    .map((item) => code(item.code));
  step = "clearance (" + (failures.join(", ") || code(clearance.status)) + ")";
  check(clearance.launchable && clearance.clearance_hash);
  for (const key of [
    "spf_passing",
    "dkim_verified",
    "reply_ingestion_working",
  ]) {
    step = "clearance check " + key;
    check(
      clearance.checks.some(
        (item) => item.code === key && item.outcome === "pass",
      ),
    );
  }
  step = "DMARC monitoring policy";
  check(
    clearance.checks.some(
      (item) =>
        item.code === "dmarc_present" &&
        item.severity === "warning" &&
        item.message.includes("published with p=none"),
    ),
  );
  await api(path + "/activate", { clearance_hash: clearance.clearance_hash });
  return campaign.id;
}

async function readDatabase(sql) {
  const { stdout } = await promisify(execFile)(
    "docker",
    [
      "exec",
      container,
      "psql",
      "-XqAt",
      "-U",
      "outhey",
      "-d",
      "outhey",
      "-c",
      sql,
    ],
    { timeout: 10000 },
  );
  return JSON.parse(stdout);
}

async function verifyDelivery(ids) {
  // The SMTP server receives DATA before the worker commits its final response.
  try {
    await waitFor("campaign delivery", 150, () => mail.accepted.length > 0);
  } catch (error) {
    canceled.signal.throwIfAborted();
    const state = await readDatabase(`
      select json_build_object(
        'campaign', (select status from campaign limit 1),
        'planner', (select status from job where kind = 'campaign.tick' order by created_at desc limit 1),
        'scheduled', (select coalesce(skip_reason, defer_reason, status::text) from scheduled_send limit 1),
        'worker', (select status from job where kind = 'send.email' order by created_at desc limit 1),
        'smtp', (select coalesce(failure_stage, outcome) from send_attempt limit 1)
      )`);
    for (const [key, value] of Object.entries(state)) {
      step += ", " + key + "=" + (value === null ? "none" : code(value));
    }
    throw error;
  }
  let attempt;
  await waitFor("send attempt", 15, async () => {
    const rows = await readDatabase(`
      select coalesce(json_agg(a), '[]') from (
        select workspace_id, campaign_id, mailbox_id, lead_id, envelope_to,
               mime_message_id, outcome, smtp_code, transport
          from send_attempt limit 2
      ) a`);
    check(rows.length <= 1);
    [attempt] = rows;
    return attempt?.outcome;
  });
  step = "SMTP acceptance (" + code(attempt.outcome) + ")";
  check(
    attempt.outcome === "accepted" &&
      attempt.smtp_code === 250 &&
      attempt.transport === "smtp",
  );
  step = "send attempt attribution";
  check(
    attempt.workspace_id === ids.workspaceId &&
      attempt.mailbox_id === ids.mailboxId &&
      attempt.campaign_id === ids.campaignId &&
      attempt.lead_id === ids.leadId &&
      attempt.envelope_to === recipient,
  );
  step = "captured message";
  check(mail.accepted.length === 1);
  const headers = mail.accepted[0]
    .split("\r\n\r\n", 1)[0]
    .replace(/\r\n[ \t]+/g, " ");
  const messageId = /^Message-ID:\s*<([^>]+)>/im.exec(headers)?.[1];
  check(
    messageId && messageId === attempt.mime_message_id.replace(/^<|>$/g, ""),
  );
  check(
    headers.includes(sender) &&
      headers.includes(recipient) &&
      headers.includes("Subject: " + subject),
  );
}

async function run() {
  check(binary && scratch && /^[a-f0-9]{64}$/.test(container));
  check(
    process.env.TP_DATA_DIR === scratch + "/data" &&
      process.env.OUTHEY_TEST_DATABASE_URL &&
      process.env.OUTHEY_TEST_DATABASE_URL ===
        process.env.DATABASE_MIGRATION_URL,
  );
  step = "local DNS, IMAP and SMTP setup";
  mail = await startMailFixture(scratch);
  const { api, workspaceId } = await setup(await startServer());
  const mailboxId = await connectMailbox(api);
  const { listId, leadId } = await importLead(api);
  const campaignId = await activate(api, mailboxId, listId);
  await verifyDelivery({ workspaceId, campaignId, mailboxId, leadId });
}

try {
  await run();
  console.log(
    "The local SMTP server accepted one campaign message. Outhey recorded code 250.",
  );
} catch {
  console.error(
    "Campaign check failed during " +
      step +
      ". Check the host build and local test services.",
  );
  process.exitCode = 1;
} finally {
  if (server?.pid && server.exitCode === null && server.signalCode === null) {
    const exit = once(server, "exit");
    server.kill("SIGTERM");
    const force = setTimeout(() => server.kill("SIGKILL"), 10000);
    await exit;
    clearTimeout(force);
  }
  await mail?.close();
}
