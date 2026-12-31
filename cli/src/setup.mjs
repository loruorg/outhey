import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { readFile, mkdir, open, writeFile, unlink } from "node:fs/promises";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { client, hosted, origin } from "./client.mjs";
import { tools } from "./catalog.mjs";

const folder = join(homedir(), ".config", "outhey");
const configFile = join(folder, "credentials.json");
const passwordFile = join(folder, "administrator-password");
const skillFile = new URL("../SKILL.md", import.meta.url);

async function load() {
  let handle;
  try {
    handle = await open(
      configFile,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
    );
    const stat = await handle.stat();
    if (!stat.isFile() || (process.platform !== "win32" && stat.mode & 0o077))
      throw new Error();
    const data = JSON.parse(await handle.readFile("utf8"));
    if (!data.url || !data.key) throw new Error();
    return data;
  } catch (error) {
    if (error.code === "ENOENT") return {};
    throw new Error(
      "Check " + configFile + ". Use a private JSON file with mode 600.",
    );
  } finally {
    await handle?.close();
  }
}

export async function connect(options) {
  const key = options.key ?? process.env.OUTHEY_API_KEY;
  const saved = key ? {} : await load();
  const url = origin(options.url ?? process.env.OUTHEY_URL ?? saved.url);
  if (
    !options.key &&
    key &&
    options.url &&
    url !== origin(process.env.OUTHEY_URL)
  )
    throw new Error(
      "Set OUTHEY_URL for the server that owns OUTHEY_API_KEY, or pass its key with --key -.",
    );
  if (saved.key && saved.url !== url)
    throw new Error(
      "The saved key belongs to another server. Set OUTHEY_API_KEY for this server.",
    );
  return client({
    url,
    key: key ?? saved.key,
    workspace:
      options.workspace ?? process.env.OUTHEY_WORKSPACE_ID ?? saved.workspace,
  });
}

export async function check(api) {
  const required_scopes = Object.create(null);
  for (const tool of tools)
    (required_scopes[tool.scope] ??= []).push(tool.name);
  const report = { server: api.base, authenticated: false, required_scopes };
  if (!api.authenticated) {
    return {
      ...report,
      next:
        "Create a key in " +
        api.base +
        "/app/integrations and run init --key - with the key on stdin.",
    };
  }
  const { data } = await api.send({ path: "/api_keys/scopes" });
  if (!Array.isArray(data.data))
    throw new Error("No scope catalog. Check OUTHEY_URL.");
  return {
    ...report,
    authenticated: true,
    scope_note:
      "These are required scopes. The server checks the key on each call. Waiting for delivery also requires the read scope.",
  };
}

async function persist(url, key, workspace) {
  await mkdir(folder, { recursive: true, mode: 0o700 });
  try {
    await writeFile(configFile, JSON.stringify({ url, key, workspace }), {
      mode: 0o600,
      flag: "wx",
    });
  } catch {
    throw new Error(
      "Cannot create " +
        configFile +
        ". Check permissions. Move any existing credentials before setup.",
    );
  }
}

async function installSkill() {
  const path = join(process.cwd(), ".agents", "skills", "outhey", "SKILL.md");
  const guide = await readFile(skillFile);
  await mkdir(dirname(path), { recursive: true });
  try {
    await writeFile(path, guide, { flag: "wx" });
  } catch (error) {
    if (error.code !== "EEXIST" || !(await readFile(path)).equals(guide))
      throw new Error("Cannot install the skill. Check " + path + ".");
  }
  return path;
}

export async function init(options) {
  const api = await connect(options);
  const report = await check(api);
  if (!report.authenticated) throw new Error(report.next);
  const skill = await installSkill();
  const key = options.key ?? process.env.OUTHEY_API_KEY;
  if (key)
    await persist(
      api.base,
      key,
      options.workspace ?? process.env.OUTHEY_WORKSPACE_ID,
    );
  return {
    server: api.base,
    authenticated: true,
    credentials: configFile,
    skill,
  };
}

export async function signup(options) {
  const url = origin(options.url ?? process.env.OUTHEY_URL);
  const host = new URL(url).hostname.toLowerCase().replace(/\.$/, "");
  if (host === new URL(hosted).hostname || host.endsWith(".outhey.com")) {
    throw new Error(
      "Join Outhey through a workspace invitation. Run signup only on your own server.",
    );
  }
  if (!options.email)
    throw new Error("Supply --email for the first administrator.");
  const api = client({ url });
  const { data: setup } = await api.send(
    { path: "/auth/options" },
    { anonymous: true },
  );
  if (setup.setup === "complete")
    throw new Error(
      "This server already has an administrator. Create a key in " +
        url +
        "/app/integrations.",
    );
  if (!["token", "local"].includes(setup.setup))
    throw new Error(
      "Check the Outhey server URL. It did not return a setup method.",
    );
  if (setup.setup !== "local" && !options.token)
    throw new Error("Use --token - and pass the server setup token on stdin.");
  const scopes = (options.scopes ?? "mailboxes:read,warmup:read,campaigns:read")
    .split(",")
    .map((s) => s.trim());
  if (
    scopes.length > 60 ||
    scopes.some((scope) => !tools.some((tool) => tool.scope === scope)) ||
    new Set(scopes).size !== scopes.length
  )
    throw new Error("Choose distinct CLI scopes from outhey-cli check.");
  if ((await load()).key)
    throw new Error(
      "Move the existing Outhey credentials before creating another account.",
    );
  const password = randomBytes(
    Math.max(36, Math.min(128, setup.minimum_password_length || 0)),
  ).toString("base64url");
  await mkdir(folder, { recursive: true, mode: 0o700 });
  try {
    await writeFile(passwordFile, password + "\n", { flag: "wx", mode: 0o600 });
  } catch {
    throw new Error(
      "Cannot save the administrator password. Check " +
        passwordFile +
        " before trying again.",
    );
  }
  const data = {
    email: options.email,
    name: options.name || "Administrator",
    password,
    token: options.token ?? "",
  };
  let session;
  try {
    const account = await api.send(
      { path: "/auth/setup", method: "POST", data },
      { anonymous: true },
    );
    const cookies = account.headers
      .getSetCookie()
      .map((line) => line.split(";")[0]);
    const csrf = cookies
      .find((value) => value.startsWith("tp_csrf="))
      ?.slice(8);
    if (!csrf || !cookies.some((value) => value.startsWith("tp_session=")))
      throw new Error("Missing session cookies.");
    session = { cookie: cookies.join("; "), csrf };
    const key = await api.send(
      {
        path: "/api_keys",
        method: "POST",
        data: { name: "Outhey CLI", scopes },
      },
      { session },
    );
    if (!key.data.secret) throw new Error("No API key returned.");
    await persist(url, key.data.secret, account.data.active_workspace_id);
    return {
      server: url,
      password_file: passwordFile,
      credentials: configFile,
      scopes,
    };
  } catch (error) {
    if (
      !session &&
      [400, 401, 403, 410, 422, 429].includes(error.details?.status)
    ) {
      await unlink(passwordFile);
      throw new Error(
        "The server refused setup. Check the setup token and administrator details, then try again.",
      );
    }
    throw new Error(
      "Setup did not finish. Check " +
        url +
        "/setup. The generated password is in " +
        passwordFile +
        ". If the administrator exists, sign in and create a key in Integrations.",
    );
  } finally {
    if (session)
      await api
        .send({ path: "/auth/logout", method: "POST" }, { session })
        .catch(() =>
          process.stderr.write(
            "Sign out the setup session in Account security.\n",
          ),
        );
  }
}
