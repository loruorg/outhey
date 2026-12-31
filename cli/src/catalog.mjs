const text = { type: "string", minLength: 1 };
const id = { ...text, format: "uuid" };
const bool = { type: "boolean" };
const number = (minimum, maximum) => ({ type: "integer", minimum, maximum });
const list = (items, maxItems = 100) => ({
  type: "array",
  items,
  minItems: 1,
  maxItems,
  uniqueItems: true,
});
const oneOf = (...choices) => ({ type: "string", enum: choices });
const limit = number(1, 200);
const page = { limit, cursor: text };
const search = { q: text, status: text, limit };
const period = {
  from: { type: "string", format: "date" },
  to: { type: "string", format: "date" },
  timezone: text,
};
const when = { type: "string", format: "date-time" };
const wait = {
  type: "boolean",
  description:
    "Wait up to 60 seconds for immediate delivery. Returns on a scheduled send or when a person must act.",
};
const social = "/integrations/vicevox";
const retry = {
  ...text,
  pattern: "^[!-~]{8,128}$",
  description: "Reuse only for a retry of this exact request.",
};

function operation(
  method,
  name,
  path,
  scope,
  summary,
  fields = {},
  required = [],
  external = false,
) {
  const parameter = path.match(/\{(\w+)\}/)?.[1];
  const properties = {
    ...(parameter ? { [parameter]: id } : {}),
    ...fields,
  };
  const inputSchema = {
    type: "object",
    additionalProperties: false,
    properties,
    required: parameter ? [parameter, ...required] : required,
  };
  const readOnlyHint = method === "GET" || name === "suppression_check";
  return {
    method,
    name,
    path,
    scope,
    summary,
    inputSchema,
    parameter,
    annotations: {
      readOnlyHint,
      destructiveHint: !readOnlyHint,
      openWorldHint: external,
    },
  };
}
const get = (...fields) => operation("GET", ...fields);
const post = (...fields) => operation("POST", ...fields);

export const tools = [
  get(
    "mailboxes_list",
    "/mailboxes",
    "mailboxes:read",
    "Find connected mailboxes.",
    { ...search, provider: text, domain_id: id, has_error: bool, after: id },
  ),
  get(
    "mailboxes_health",
    "/mailboxes/{id}/health",
    "mailboxes:read",
    "Read mailbox health and its latest checks.",
  ),
  get(
    "mailboxes_readiness",
    "/mailboxes/{id}/readiness",
    "mailboxes:read",
    "Find out why a mailbox cannot send.",
  ),
  get(
    "warmup_pools",
    "/warmup/pools",
    "warmup:read",
    "List available warmup pools.",
  ),
  get(
    "warmup_get",
    "/mailboxes/{id}/warmup",
    "warmup:read",
    "Read the warmup settings for a mailbox.",
  ),
  get(
    "warmup_readiness",
    "/mailboxes/{id}/warmup/readiness",
    "warmup:read",
    "Check whether a mailbox can start warmup.",
  ),
  operation(
    "PATCH",
    "warmup_update",
    "/mailboxes/{id}/warmup",
    "warmup:write",
    "Change warmup limits, rates, or sending days.",
    {
      pool_id: id,
      ramp_start: number(0, 200),
      increase_by_day: number(0, 10),
      daily_limit: limit,
      reply_rate_pct: number(0, 45),
      open_rate_pct: number(0, 100),
      weekdays_only: bool,
      weekend_damping_pct: number(0, 100),
      warm_tracking_domain: bool,
    },
  ),
  post(
    "warmup_enable",
    "/mailboxes/{id}/warmup/enable",
    "warmup:write",
    "Start sending warmup mail for this mailbox.",
    { pool_id: id, idempotency_key: retry },
    [],
    true,
  ),
  post(
    "warmup_disable",
    "/mailboxes/{id}/warmup/disable",
    "warmup:write",
    "Stop new warmup mail for this mailbox.",
    { reason: text, idempotency_key: retry },
  ),
  get(
    "domains_list",
    "/domains",
    "domains:read",
    "Find sending domains.",
    search,
  ),
  get(
    "domains_records",
    "/domains/{id}/records",
    "domains:read",
    "Read the DNS records for this domain.",
  ),
  post(
    "domains_check",
    "/domains/{id}/check",
    "domains:write",
    "Check live DNS. A deep check also tests authentication.",
    { deep: bool },
    [],
    true,
  ),
  get(
    "leads_list",
    "/leads",
    "leads:read",
    "Search leads by address, name, or company.",
    {
      ...page,
      q: text,
      email_status: text,
      list_id: id,
      suppressed: bool,
      include_total: bool,
      sort: oneOf("created_at", "email", "company_name", "last_contacted_at"),
      order: oneOf("asc", "desc"),
    },
  ),
  get(
    "leads_get",
    "/leads/{id}",
    "leads:read",
    "Read one lead and its contact history.",
  ),
  post(
    "leads_create",
    "/leads",
    "leads:write",
    "Create one lead. Suppressed addresses are refused.",
    {
      email: text,
      first_name: text,
      last_name: text,
      title: text,
      company_name: text,
      website: text,
      city: text,
      state: text,
      country: text,
      timezone: text,
      list_ids: list(id),
      consent_basis: text,
    },
    ["email"],
  ),
  post(
    "suppression_check",
    "/suppressions/check",
    "suppression:read",
    "Check addresses without sending mail.",
    { emails: list(text) },
    ["emails"],
  ),
  post(
    "suppression_add",
    "/suppressions",
    "suppression:write",
    "Block an address or domain in this workspace.",
    {
      entry_type: oneOf("email", "domain", "company"),
      value: text,
      reason: text,
      include_subdomains: bool,
      source: text,
    },
    ["value", "reason"],
  ),
  get(
    "campaigns_list",
    "/campaigns",
    "campaigns:read",
    "Find campaigns. Use the last id as before for the next page.",
    { ...search, before: id, include_archived: bool },
  ),
  get(
    "campaigns_get",
    "/campaigns/{campaign_id}",
    "campaigns:read",
    "Read one campaign.",
  ),
  post(
    "campaigns_create",
    "/campaigns",
    "campaigns:write",
    "Create a draft. This does not send mail.",
    { name: text, schedule_tz: text, mailbox_ids: list(id) },
    ["name"],
  ),
  post(
    "campaigns_enroll",
    "/campaigns/{campaign_id}/audience",
    "leads:write",
    "Enroll leads. A running campaign can send to them.",
    {
      lead_ids: list(id, 1000),
      list_ids: list(id),
      segment_id: id,
      idempotency_key: retry,
    },
    [],
    true,
  ),
  post(
    "campaigns_preflight",
    "/campaigns/{campaign_id}/clearance",
    "campaigns:write",
    "Run launch checks and return the clearance hash.",
  ),
  post(
    "campaigns_launch",
    "/campaigns/{campaign_id}/activate",
    "campaigns:launch",
    "Start sending to the audience after preflight passes.",
    { clearance_hash: text, idempotency_key: retry },
    ["clearance_hash"],
    true,
  ),
  post(
    "campaigns_pause",
    "/campaigns/{campaign_id}/pause",
    "campaigns:launch",
    "Pause new mail. Current sends can finish.",
    { mode: oneOf("all", "new_leads_only"), reason: text },
  ),
  post(
    "campaigns_resume",
    "/campaigns/{campaign_id}/resume",
    "campaigns:launch",
    "Resume sending a paused campaign.",
    {},
    [],
    true,
  ),
  get(
    "inbox_list",
    "/threads",
    "inbox:read",
    "Find inbox threads. Default view is needs_you.",
    {
      q: text,
      view: oneOf(
        "needs_you",
        "mine",
        "unassigned",
        "all",
        "snoozed",
        "unmatched",
        "handled",
      ),
      mailbox_id: id,
      campaign_id: id,
      read: bool,
      limit,
      cursor_id: id,
      cursor_at: when,
    },
  ),
  get(
    "inbox_messages",
    "/threads/{id}/messages",
    "inbox:read",
    "Read messages in a thread from oldest to newest.",
  ),
  post(
    "inbox_note",
    "/threads/{id}/notes",
    "inbox:write",
    "Add an internal note to the thread.",
    { body: text, mentions: list(id) },
    ["body"],
  ),
  post(
    "inbox_reply",
    "/threads/{id}/reply",
    "inbox:send",
    "Send a reply or schedule it with send_at. Waiting also needs inbox:read.",
    {
      body_html: text,
      body_text: text,
      subject: text,
      mailbox_id: id,
      attachments: list(id, 10),
      to: list(text, 50),
      cc: list(text, 20),
      bcc: list(text, 20),
      send_at: when,
      idempotency_key: retry,
      wait,
    },
    ["body_html", "to"],
    true,
  ),
  get(
    "inbox_delivery",
    "/scheduled_messages/{id}",
    "inbox:read",
    "Check a reply by its scheduled message id.",
  ),
  get(
    "reports_overview",
    "/analytics/overview",
    "analytics:read",
    "Read outreach results for a date range.",
    period,
  ),
  get(
    "crm_pipelines",
    "/crm/pipelines",
    "crm:read",
    "List pipelines and stages.",
  ),
  get("crm_deals", "/crm/deals", "crm:read", "Find deals by title or stage.", {
    limit,
    cursor: id,
    q: text,
    owner_user_id: id,
    pipeline_id: id,
    stage_id: id,
    lead_id: id,
    campaign_id: id,
    status: oneOf("open", "won", "lost"),
  }),
  get(
    "webhooks_list",
    "/webhooks",
    "webhooks:read",
    "List webhook endpoints.",
    { ...page, enabled: bool },
  ),
  get(
    "webhooks_deliveries",
    "/webhooks/{id}/deliveries",
    "webhooks:read",
    "Inspect webhook attempts and errors.",
    { ...page, status: text, event_type: text, from: when, to: when },
  ),
  post(
    "webhooks_test",
    "/webhooks/{id}/test",
    "webhooks:write",
    "Send a signed test event and return the receiver status.",
    { event_type: text },
    [],
    true,
  ),
  get(
    "social_status",
    social,
    "campaigns:read",
    "Read the ViceVox connection id and selected accounts.",
  ),
  get(
    "social_accounts",
    social + "/accounts",
    "campaigns:read",
    "List social accounts the workspace can use.",
  ),
  get(
    "social_media",
    social + "/media",
    "campaigns:launch",
    "List ready images and videos in ViceVox.",
    { cursor: id },
  ),
  get(
    "social_posts",
    social + "/posts",
    "campaigns:read",
    "List posts and their delivery state.",
    { scheduled: bool, cursor: id },
  ),
  get(
    "social_get",
    social + "/posts/{id}",
    "campaigns:read",
    "Read the current state of one post.",
  ),
  post(
    "social_publish",
    social + "/posts",
    "campaigns:launch",
    "Publish now or schedule with run_at. Waiting also needs campaigns:read.",
    {
      connection_id: id,
      account_ids: list(id),
      text: { type: "string" },
      title: text,
      destination: text,
      media: list(id),
      run_at: when,
      idempotency_key: retry,
      wait,
    },
    ["connection_id", "account_ids", "text"],
    true,
  ),
  post(
    "social_cancel",
    social + "/posts/{id}/cancel",
    "campaigns:launch",
    "Cancel a pending post in ViceVox.",
    {},
    [],
    true,
  ),
];
export const catalog = new Map(tools.map((tool) => [tool.name, tool]));
export const core = tools.filter((tool) =>
  /^(mailboxes|warmup|leads|campaigns|social)_/.test(tool.name),
);

function invalid(field, reason) {
  throw new Error("Invalid " + field + ". " + reason);
}

export function validate(field, rule, value) {
  if (rule.type === "object") {
    if (!value || typeof value !== "object" || Array.isArray(value))
      invalid(field, "Pass a JSON object.");
    const names = Object.keys(rule.properties);
    if (
      Object.keys(value).some((name) => !Object.hasOwn(rule.properties, name))
    )
      invalid(
        field,
        "Use only these fields. " +
          (names.join(", ") || "This command has no fields."),
      );
    for (const key of rule.required)
      if (!Object.hasOwn(value, key)) invalid(field, "Include " + key + ".");
    for (const [key, entry] of Object.entries(value))
      validate(key, rule.properties[key], entry);
  } else if (rule.type === "array") {
    if (
      !Array.isArray(value) ||
      value.length < rule.minItems ||
      value.length > rule.maxItems ||
      new Set(value).size !== value.length
    )
      invalid(
        field,
        "Use an array with " +
          rule.minItems +
          " to " +
          rule.maxItems +
          " distinct values.",
      );
    for (const item of value) validate(field, rule.items, item);
  } else if (rule.type === "integer") {
    if (
      !Number.isSafeInteger(value) ||
      value < rule.minimum ||
      value > rule.maximum
    )
      invalid(
        field,
        "Use an integer from " + rule.minimum + " to " + rule.maximum + ".",
      );
  } else if (rule.type === "boolean") {
    if (typeof value !== "boolean") invalid(field, "Use true or false.");
  } else {
    if (typeof value !== "string" || (rule.minLength && !value.trim()))
      invalid(field, "Enter a string.");
    if (rule.enum && !rule.enum.includes(value))
      invalid(field, "Choose " + rule.enum.join(", ") + ".");
    if (rule.pattern && !new RegExp(rule.pattern).test(value))
      invalid(field, "Use 8 to 128 printable ASCII characters without spaces.");
    if (
      rule.format === "uuid" &&
      !/^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(value)
    )
      invalid(field, "Use a UUID from the list command.");
    if (
      rule.format === "date" &&
      (!/^\d{4}-\d{2}-\d{2}$/.test(value) ||
        !Number.isFinite(Date.parse(value)) ||
        new Date(value).toISOString().slice(0, 10) !== value)
    )
      invalid(field, "Use a calendar date in YYYY-MM-DD format.");
    if (
      rule.format === "date-time" &&
      (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(
        value,
      ) ||
        !Number.isFinite(Date.parse(value)))
    )
      invalid(
        field,
        "Include the date, time and UTC offset in RFC 3339 format.",
      );
  }
}

export function requestFor(tool, args) {
  validate("arguments", tool.inputSchema, args);
  const { idempotency_key, wait: waiting, ...data } = args;
  const path = tool.path.replace(/\{(\w+)\}/g, (_, name) => data[name]);
  if (tool.parameter) delete data[tool.parameter];
  if (tool.name === "warmup_update" && !Object.keys(data).length)
    invalid("settings", "Set one or more warmup fields.");
  if (
    tool.name === "campaigns_enroll" &&
    !data.lead_ids &&
    !data.list_ids &&
    !data.segment_id
  )
    invalid("audience", "Supply lead_ids, list_ids or segment_id.");
  if (tool.name === "social_publish" && !data.text.trim() && !data.media)
    invalid("post", "Add text or media.");
  if (
    tool.name === "inbox_list" &&
    Boolean(data.cursor_at) !== Boolean(data.cursor_id)
  )
    invalid("cursor", "Send cursor_at and cursor_id together.");
  return {
    path,
    method: tool.method,
    data,
    idempotencyKey: idempotency_key,
    waiting,
  };
}
