import { execFile } from "node:child_process";
import { generateKeyPair, randomUUID } from "node:crypto";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { createServer } from "node:tls";
import { promisify } from "node:util";

const host = "127.0.0.1";
const exchange = "mail.sending.example.com";
const username = "probe";
const messageLimit = 1_048_576;

async function identity(dir) {
  const run = (args) =>
    promisify(execFile)("openssl", args.split(" "), { cwd: dir });
  await run(
    "req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=OutheyTestCA -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.pem",
  );
  await run(
    `req -new -newkey rsa:2048 -nodes -subj /CN=${exchange} -keyout server.key -out server.csr`,
  );
  await writeFile(
    join(dir, "server.ext"),
    `basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:${host},DNS:${exchange}\nextendedKeyUsage=serverAuth\n`,
  );
  await run(
    "x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile server.ext -out server.pem",
  );
  const [key, cert] = await Promise.all(
    ["server.key", "server.pem"].map((file) => readFile(join(dir, file))),
  );
  return { key, cert };
}

// DNS TXT records can span several length-prefixed strings in a single answer.
function strings(parts) {
  return Buffer.concat(
    parts.flatMap((part) => [Buffer.from([part.length]), Buffer.from(part)]),
  );
}

async function dnsRecords() {
  const { publicKey } = await promisify(generateKeyPair)("rsa", {
    modulusLength: 2048,
  });
  const key = publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64");
  const txt = new Map([
    ["sending.example.com", "v=spf1 ~all"],
    ["_dmarc.sending.example.com", "v=DMARC1; p=none"],
    ["studio._domainkey.sending.example.com", `v=DKIM1; k=rsa; p=${key}`],
  ]);
  const mx = Buffer.concat([
    Buffer.from([0, 10]),
    strings([...exchange.split("."), ""]),
  ]);
  return (name, type) => {
    if (type === 1) return Buffer.from([127, 0, 0, 1]);
    if (type === 15) return mx;
    if (type === 16 && txt.has(name))
      return strings(txt.get(name).match(/.{1,255}/g));
  };
}

function dnsReply(query, lookup) {
  if (query.length < 17 || query[2] & 0xf8 || query.readUInt16BE(4) !== 1)
    return;
  const labels = [];
  let pos = 12;
  while (query[pos]) {
    const size = query[pos++];
    if (size > 63 || pos + size > 266) return;
    const label = query.toString("latin1", pos, pos + size);
    if (!/^[a-z0-9_-]+$/i.test(label)) return;
    labels.push(label.toLowerCase());
    pos += size;
  }
  if (pos + 5 > query.length || query.readUInt16BE(pos + 3) !== 1) return;
  const name = labels.join(".");
  const local = name.endsWith(".example.com");
  const type = query.readUInt16BE(pos + 1);
  const data = local && lookup(name, type);
  // Echo only the question. A resolver can append an EDNS options record.
  const response = Buffer.from(query.subarray(0, pos + 5));
  response.writeUInt16BE((local ? 0x8400 : 0x8005) | ((query[2] & 1) << 8), 2);
  response.fill(0, 6, 12);
  if (!data) return response;
  response.writeUInt16BE(1, 6);
  const answer = Buffer.alloc(12);
  answer.writeUInt16BE(0xc00c, 0);
  answer.writeUInt16BE(type, 2);
  answer.writeUInt16BE(1, 4);
  answer.writeUInt32BE(30, 6);
  answer.writeUInt16BE(data.length, 10);
  return Buffer.concat([response, answer, data]);
}

function imap(socket, password) {
  let authenticated = false;
  const unquote = (value) => value?.replace(/^"(.*)"$/, "$1");
  socket.write("* OK IMAP4rev1 ready\r\n");
  return (line) => {
    const [tag, command, arg, secret] = line.split(/\s+/);
    const op = command?.toUpperCase();
    const ok = (data = "") => socket.write(`${data}${tag} OK completed\r\n`);
    if (op === "LOGOUT")
      return socket.end(`* BYE logging out\r\n${tag} OK completed\r\n`);
    if (op === "ID") return ok("* ID NIL\r\n");
    if (op === "CAPABILITY")
      return ok("* CAPABILITY IMAP4rev1 ID MOVE SPECIAL-USE\r\n");
    if (op === "LOGIN") {
      authenticated = unquote(arg) === username && unquote(secret) === password;
      return authenticated ? ok() : socket.write(`${tag} NO invalid login\r\n`);
    }
    if (!authenticated) return socket.write(`${tag} NO login required\r\n`);
    if (op === "LIST" || op === "LSUB")
      return ok(
        `* ${op} (\\HasNoChildren) "/" INBOX\r\n* ${op} (\\Sent) "/" Sent\r\n`,
      );
    if (op === "SELECT" || op === "EXAMINE")
      return ok(
        "* FLAGS (\\Seen)\r\n* 0 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 1] Stable\r\n* OK [UIDNEXT 1] Next\r\n",
      );
    if (op === "STATUS" && /^(INBOX|Sent)$/i.test(unquote(arg)))
      return ok(
        `* STATUS ${arg} (MESSAGES 0 RECENT 0 UIDNEXT 1 UIDVALIDITY 1 UNSEEN 0)\r\n`,
      );
    const operation = op === "UID" ? arg?.toUpperCase() : op;
    if (operation === "SEARCH") return ok("* SEARCH\r\n");
    if (operation === "FETCH" || op === "NOOP" || op === "CLOSE") return ok();
    socket.write(`${tag} BAD unsupported command\r\n`);
  };
}

function smtp(socket, password, accepted) {
  const plain = Buffer.from(`\0${username}\0${password}`).toString("base64");
  const reply = (line) => socket.write(line + "\r\n");
  let authenticated = false;
  let state = "idle";
  let message = "";
  let bytes = 0;
  reply(`220 ${exchange} ESMTP ready`);
  return (line) => {
    if (state === "data") {
      if (line !== ".") {
        const chunk = line.replace(/^\.\./, ".") + "\r\n";
        bytes += Buffer.byteLength(chunk);
        if (bytes > messageLimit) return socket.destroy();
        message += chunk;
        return;
      }
      accepted.push(message);
      message = "";
      bytes = 0;
      state = "idle";
      return reply("250 2.0.0 Accepted");
    }
    if (/^QUIT$/i.test(line)) return socket.end("221 2.0.0 Closing\r\n");
    if (/^EHLO /i.test(line))
      return reply(
        `250-${exchange}\r\n250-AUTH PLAIN\r\n250 SIZE ${messageLimit}`,
      );
    if (/^AUTH PLAIN /i.test(line)) {
      authenticated = line.slice(11) === plain;
      state = "idle";
      return reply(
        authenticated ? "235 2.7.0 Authenticated" : "535 5.7.8 Invalid login",
      );
    }
    if (!authenticated) return reply("530 5.7.0 Authentication required");
    if (/^NOOP$/i.test(line)) return reply("250 OK");
    if (/^RSET$/i.test(line)) {
      state = "idle";
      return reply("250 OK");
    }
    if (/^MAIL FROM:\s*<[^<>]*>(?: .*)?$/i.test(line)) {
      state = "sender";
      return reply("250 2.1.0 Sender OK");
    }
    if (/^RCPT TO:/i.test(line) && state === "sender") {
      if (!/^RCPT TO:\s*<visitor@client\.example\.com>$/i.test(line))
        return reply("550 5.1.1 Unknown recipient");
      state = "recipient";
      return reply("250 2.1.5 Recipient OK");
    }
    if (/^DATA$/i.test(line) && state === "recipient") {
      state = "data";
      return reply("354 End data with a single dot");
    }
    reply("503 5.5.1 Bad command sequence");
  };
}

export async function startMailFixture(scratch) {
  const dir = await mkdtemp(join(scratch, "mail-"));
  const accepted = [];
  const password = randomUUID();
  const sockets = new Set();
  const servers = [];
  let closing;
  const close = () => {
    if (!closing) {
      const stops = servers.map(
        (server) => new Promise((done) => server.close(done)),
      );
      for (const socket of sockets) socket.destroy();
      closing = Promise.all(stops).then(() =>
        rm(dir, { recursive: true, force: true }),
      );
    }
    return closing;
  };
  try {
    const [tls, lookup] = await Promise.all([identity(dir), dnsRecords()]);
    const listen = async (protocol) => {
      const server = createServer(tls, (socket) => {
        const handle = protocol(socket, password, accepted);
        const lines = createInterface({ input: socket, crlfDelay: Infinity });
        lines.on("line", (line) => {
          if (socket.writable) handle(line);
        });
        lines.on("error", () => socket.destroy());
      });
      server.on("connection", (socket) => {
        // Track raw sockets too. The reachability check closes before TLS starts.
        sockets.add(socket);
        socket.once("close", () => sockets.delete(socket));
        socket.setTimeout(30_000, () => socket.destroy());
      });
      server.listen(0, host);
      await once(server, "listening");
      servers.push(server);
      return server.address().port;
    };
    const dns = createSocket("udp4");
    dns.on("message", (packet, peer) => {
      if (peer.address !== host) return;
      const response = dnsReply(packet, lookup);
      if (response) dns.send(response, peer.port, host);
    });
    dns.bind(0, host);
    await once(dns, "listening");
    servers.push(dns);
    return {
      dnsPort: dns.address().port,
      imapPort: await listen(imap),
      smtpPort: await listen(smtp),
      caPath: join(dir, "ca.pem"),
      username,
      password,
      accepted,
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}
