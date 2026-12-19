// Records WebAuthn responses from Chrome's virtual authenticator, as test
// fixtures for package webauthn (ADR 0022). Needs Node 22+ and Chrome:
//
//     node internal/webauthn/testdata/capture-chrome.mjs [chrome]
//
// Writes chrome-<alg>.json next to this script: the origin, RP ID,
// challenges, user handle and the registration and assertion responses as
// PublicKeyCredential.toJSON() gives them.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const chrome = process.argv[2] || "google-chrome";
const here = dirname(fileURLToPath(import.meta.url));

const server = createServer((_, res) => {
  res.writeHead(200, { "content-type": "text/html" });
  res.end("<!doctype html><title>capture</title>");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const origin = `http://localhost:${server.address().port}`;

const profile = mkdtempSync(join(tmpdir(), "capture-"));
const proc = spawn(chrome, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const wsURL = await new Promise((resolve, reject) => {
  let buf = "";
  proc.stderr.on("data", (d) => {
    buf += d;
    const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) resolve(m[1]);
  });
  proc.on("exit", () => reject(new Error("chrome exited:\n" + buf)));
});

const ws = new WebSocket(wsURL);
await new Promise((r) => ws.addEventListener("open", r));
let next = 0;
const pending = new Map();
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
  }
});
const send = (method, params = {}, sessionId) =>
  new Promise((resolve, reject) => {
    const id = ++next;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });

const { targetId } = await send("Target.createTarget", { url: origin });
const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
const s = (m, p) => send(m, p, sessionId);
await s("Page.enable");
await s("Page.navigate", { url: origin });
await new Promise((r) => setTimeout(r, 500));
await s("WebAuthn.enable", { enableUI: false });

const evaluate = async (expr) => {
  const r = await s("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
  return r.result.value;
};

const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
for (const [name, alg] of [["es256", -7], ["eddsa", -8], ["rs256", -257]]) {
  const { authenticatorId } = await s("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const regChallenge = Buffer.from(`registration challenge for ${name}`.padEnd(32, "."));
  const authChallenge = Buffer.from(`assertion challenge for ${name}`.padEnd(32, "."));
  const userHandle = Buffer.from("0123456789abcdef");
  let registration, assertion;
  try {
    registration = await evaluate(`(async () => {
      const c = await navigator.credentials.create({ publicKey: {
        rp: { id: "localhost", name: "Capture" },
        user: { id: Uint8Array.from(atob("${userHandle.toString("base64")}"), c => c.charCodeAt(0)), name: "alice", displayName: "Alice" },
        challenge: Uint8Array.from(atob("${regChallenge.toString("base64")}"), c => c.charCodeAt(0)),
        pubKeyCredParams: [{ type: "public-key", alg: ${alg} }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
      }});
      return JSON.stringify(c.toJSON());
    })()`);
    assertion = await evaluate(`(async () => {
      const c = await navigator.credentials.get({ publicKey: {
        rpId: "localhost",
        challenge: Uint8Array.from(atob("${authChallenge.toString("base64")}"), c => c.charCodeAt(0)),
        userVerification: "required",
      }});
      return JSON.stringify(c.toJSON());
    })()`);
  } catch (e) {
    console.log(`${name}: not supported by this Chrome (${e.message.slice(0, 120)})`);
    await s("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    continue;
  }
  await s("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
  const out = {
    origin, rp_id: "localhost", user_handle: b64(userHandle),
    registration_challenge: b64(regChallenge), assertion_challenge: b64(authChallenge),
    registration: JSON.parse(registration), assertion: JSON.parse(assertion),
  };
  writeFileSync(join(here, `chrome-${name}.json`), JSON.stringify(out, null, 2) + "\n");
  console.log(`${name}: written`);
}

ws.close();
proc.kill();
server.close();
await new Promise((r) => proc.on("exit", r));
rmSync(profile, { recursive: true, force: true });
