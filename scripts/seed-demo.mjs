import { randomUUID } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import { stdin, stderr } from "node:process";

const studio = "Northline Studio";
const listName = "Independent retailers";
const campaignName = "Retail photography introductions";
const pipelineName = "Studio projects";
const timezone = "America/Los_Angeles";
const contacts = [
  ["Avery", "Shaw", "Driftwood Goods", "Founder", "Astoria"],
  ["Priya", "Patel", "Woven Orchard", "Marketing director", "Portland"],
  ["Nora", "Reid", "Pine and Kiln", "Buyer", "Bend"],
  ["Rowan", "Park", "Fable Works", "Art director", "San Diego"],
  ["Imani", "Brooks", "Good Harbor", "Creative producer", "Seattle"],
  ["Luis", "Vega", "Field Notebook", "Co-founder", "Eugene"],
  ["Hana", "Ito", "Sage Pantry", "Brand manager", "Oakland"],
  ["Elliot", "Wells", "Lantern Supply", "Studio manager", "Tacoma"],
  ["Isla", "Chen", "Poppy Parcel", "Designer", "Fresno"],
  ["Ren", "Diaz", "Long Weekend", "Retail director", "Sacramento"],
  ["Mika", "Grant", "Tide Line", "Owner", "Monterey"],
  ["Sam", "Osei", "Fern Table", "Merchandiser", "Olympia"],
  ["Jordan", "Dean", "Maple Row", "Creative lead", "Pasadena"],
  ["Jules", "Ali", "Western Fold", "Founder", "Corvallis"],
  ["Mara", "Bell", "Moss House", "Designer", "Ventura"],
  ["Kai", "Nash", "Moonrise Tools", "Product lead", "Spokane"],
];
const sequence = [
  {
    delay_days: 0,
    variants: [
      {
        subject: "Product photos for {{company_name}}",
        body_text:
          "Hi {{first_name}},\n\nDo you have a new collection coming up? Our studio shoots product photos for independent shops. I can send a sample shot list and a short estimate if that would help.\n\nAlex",
      },
    ],
  },
  {
    delay_days: 4,
    variants: [
      {
        subject: "A sample shot list",
        body_text:
          "Hi {{first_name}},\n\nWe usually start with one photo on white, a detail shot and a photo that shows scale. Would a set like that fit your next collection?\n\nAlex",
      },
    ],
  },
];
const stages = [
  { name: "New inquiry", probability_pct: 10 },
  { name: "Call booked", probability_pct: 35 },
  { name: "Estimate sent", probability_pct: 70 },
  { name: "Won", probability_pct: 100, is_won: true },
  { name: "Lost", probability_pct: 0, is_lost: true },
];
const projects = [
  ["Ceramic tableware", 1850, 0],
  ["Linen collection", 3200, 1, "Review the fabric swatches on the call."],
  ["Spring catalog", 6400, 2, "The estimate covers 24 products and two sets."],
  ["Desk accessories", 2700, 0],
  [
    "Summer lookbook",
    8500,
    3,
    "The client signed the brief for two days in the studio.",
  ],
  ["Notebook covers", 1600, 1, "Bring examples of foil lettering."],
  [
    "Pantry gift sets",
    4150,
    2,
    "The estimate includes styling and six product groups.",
  ],
  ["Lighting range", 5600, 1, "Discuss how to show both warm and cool light."],
  ["Gift cards", 1200, 4, "The shop chose to take its own photos."],
  [
    "Travel accessories",
    4650,
    3,
    "The client approved the shot list and budget.",
  ],
];

class SeedError extends Error {}

function loopback(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new SeedError("Enter a local Outhey URL, including the port.");
  }
  if (
    !["http:", "https:"].includes(url.protocol) ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/"
  ) {
    throw new SeedError(
      "Use a local Outhey instance on localhost, 127.0.0.1 or [::1].",
    );
  }
  return url.origin;
}

async function credentials() {
  if (!stdin.isTTY) {
    let input = "";
    for await (const chunk of stdin) input += chunk;
    try {
      const data = JSON.parse(input);
      if (typeof data?.email === "string" && typeof data.password === "string")
        return data;
    } catch {
      // Never include the parser message. It can contain the input.
    }
    throw new SeedError(
      "Provide one JSON object with email and password on standard input.",
    );
  }

  const output = new Writable({
    write(_chunk, _encoding, done) {
      done();
    },
  });
  const prompt = createInterface({ input: stdin, output, terminal: true });
  const read = async (label) => {
    stderr.write(label);
    const answer = await prompt.question("");
    stderr.write("\n");
    return answer;
  };
  try {
    return {
      email: (await read("Local email (hidden) ")).trim(),
      password: await read("Password (hidden) "),
      code: (await read("Authenticator code if required (hidden) ")).trim(),
    };
  } finally {
    prompt.close();
  }
}

function client(origin) {
  const cookies = new Map();
  let workspace;
  async function api(path, body) {
    const headers = { accept: "application/json" };
    if (cookies.size)
      headers.cookie = Array.from(
        cookies,
        ([name, value]) => name + "=" + value,
      ).join("; ");
    if (workspace && !path.startsWith("auth/"))
      headers["x-workspace-id"] = workspace;
    if (body) {
      headers["content-type"] = "application/json";
      headers["idempotency-key"] = randomUUID();
      if (cookies.has("tp_csrf"))
        headers["x-csrf-token"] = cookies.get("tp_csrf");
    }
    const response = await fetch(origin + "/api/v1/" + path, {
      method: body ? "POST" : "GET",
      headers,
      body: body ? JSON.stringify(body) : undefined,
      redirect: "error",
      signal: AbortSignal.timeout(25000),
    });
    if (!response.ok) {
      const action = path.startsWith("auth/login")
        ? "Check the local credentials and authenticator code."
        : "Check the local server and run the script again.";
      throw new SeedError(
        "The " +
          path.split("?")[0] +
          " request returned HTTP " +
          response.status +
          ". " +
          action,
      );
    }
    for (const value of response.headers.getSetCookie()) {
      const [name, token] = value.split(";", 1)[0].split("=");
      if (["tp_session", "tp_csrf", "tp_mfa"].includes(name))
        cookies.set(name, token);
    }
    return response.status === 204 ? undefined : response.json();
  }
  return {
    api,
    select(id) {
      workspace = id;
    },
  };
}

async function seed(api, owner) {
  const [lists, leads, campaigns, pipelines] = await Promise.all(
    [
      "lead_lists",
      "leads?limit=500",
      "campaigns?limit=200",
      "crm/pipelines",
    ].map((path) => api(path)),
  );
  const existingList = lists.data.find((row) => row.name === listName);
  const draft = campaigns.data.find((row) => row.name === campaignName);
  if (
    draft &&
    (draft.status !== "draft" ||
      draft.start_mode !== "manual" ||
      draft.live_sequence_version_id)
  ) {
    throw new SeedError(
      "The sample campaign is no longer a manual draft. Use a new local instance.",
    );
  }
  if (
    !existingList &&
    (leads.data.length || campaigns.data.length || lists.data.length)
  ) {
    throw new SeedError(
      "This workspace already has other data. Use a new local instance.",
    );
  }
  const list =
    existingList ??
    (await api("lead_lists", {
      name: listName,
      description: "West Coast shops with seasonal collections.",
    }));
  const people = [];
  for (const [first_name, last_name, company_name, title, city] of contacts) {
    const slug = company_name.toLowerCase().replaceAll(" ", "");
    const email = first_name.toLowerCase() + "@" + slug + ".example.com";
    const lead =
      leads.data.find((row) => row.email === email) ??
      (await api("leads", {
        email,
        first_name,
        last_name,
        company_name,
        title,
        city,
        country: "US",
        timezone,
        list_ids: [list.id],
      }));
    people.push(lead);
  }

  const campaign =
    draft ??
    (await api("campaigns", {
      name: campaignName,
      start_mode: "manual",
      schedule_tz: timezone,
    }));
  const path = "campaigns/" + campaign.id;
  const steps = await api(path + "/steps");
  for (const step of sequence.slice(steps.data.length))
    await api(path + "/steps", { type: "email", ...step });
  const audience = await api(path + "/audience/members");
  const prospects = people
    .slice(projects.length)
    .filter((person) => !audience.data.some((row) => row.id === person.id));
  if (prospects.length)
    await api(path + "/audience", { lead_ids: prospects.map((row) => row.id) });

  const pipeline =
    pipelines.data.find((row) => row.name === pipelineName) ??
    (await api("crm/pipelines", {
      name: pipelineName,
      is_default: true,
      auto_create_deals: false,
      default_currency: "usd",
      stages,
    }));
  const existing = await api("crm/deals?limit=200&pipeline_id=" + pipeline.id);
  for (const [index, [project, dollars, target, note]] of projects.entries()) {
    const person = people[index];
    const title = person.company_name + " · " + project;
    const deal =
      existing.data.find((row) => row.title === title) ??
      (await api("crm/deals", {
        pipeline_id: pipeline.id,
        stage_id: pipeline.stages[0].id,
        lead_id: person.id,
        title,
        value_amount: dollars * 100,
        value_currency: "usd",
        owner_user_id: owner,
      }));
    if (target && deal.stage_id === pipeline.stages[0].id) {
      await api("crm/deals/" + deal.id + "/move", {
        stage_id: pipeline.stages[target].id,
        note,
      });
    }
  }

  const [saved, members, opportunities] = await Promise.all([
    api(path + "/steps"),
    api(path + "/audience/members"),
    api("crm/deals?limit=200&pipeline_id=" + pipeline.id),
  ]);
  if (
    saved.data.length < sequence.length ||
    members.data.length < people.length - projects.length ||
    opportunities.data.length < projects.length
  ) {
    throw new SeedError(
      "Some sample records are missing. Check the draft and run the script again.",
    );
  }
}

async function run() {
  const origin = loopback(process.argv[2] ?? "http://127.0.0.1:4020");
  const local = client(origin);
  const { api } = local;
  const info = await api("system/info");
  if (info.object !== "system_info" || info.billing_enabled)
    throw new SeedError("Use a self-hosted Outhey instance with billing off.");
  loopback(info.public_url);
  const { email, password, code } = await credentials();
  let session = await api("auth/login", { email, password, remember: false });
  if (session.status === "mfa_required") {
    if (!code) throw new SeedError("Provide an authenticator code to sign in.");
    session = await api("auth/login/mfa", { code: String(code) });
  }
  if (session.status !== "authenticated")
    throw new SeedError(
      "Sign in to a local account that can create a workspace.",
    );
  try {
    const match = session.workspaces.find((row) => row.name === studio);
    if (match && match.role !== "owner")
      throw new SeedError("Use the owner account for the sample workspace.");
    const workspace =
      match ?? (await api("workspaces", { name: studio, timezone }));
    local.select(workspace.id);
    await seed(api, session.user.id);
    await api("auth/workspace/" + workspace.id, {});
  } finally {
    await api("auth/logout", {});
  }
  console.log(
    "Northline Studio is ready with 16 contacts, 10 deals and one draft campaign.",
  );
}

run().catch((error) => {
  console.error(
    error instanceof SeedError
      ? error.message
      : "Cannot load the sample data. Check the local Outhey URL and server.",
  );
  process.exitCode = 1;
});
