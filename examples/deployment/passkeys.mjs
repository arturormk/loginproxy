// Browser part of the end-to-end check (ADR 0022): drives headless Chrome,
// with a WebAuthn virtual authenticator set up through the DevTools
// protocol, through the reference app's pages behind LoginProxy:
// enrollment with a passkey, the second step, passwordless sign-in, a
// password change confirmed with a passkey, and passkey management. Run by
// check.sh:
//
//     node passkeys.mjs BASE_URL ROUTE USERNAME PASSWORD [CHROME]
//
// Chrome sends X-Gateway-Route itself, standing in for NGINX. Prints one
// "ok"/"FAIL" line per check; exits non-zero on failure.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [base, route, username, password, chrome = "google-chrome"] = process.argv.slice(2);
let failed = false;
const expect = (want, got, what) => {
  if (want === got) console.log(`ok    ${what}`);
  else { console.log(`FAIL  ${what}: want ${JSON.stringify(want)}, got ${JSON.stringify(got)}`); failed = true; }
};

const profile = mkdtempSync(join(tmpdir(), "lp-passkeys-"));
const proc = spawn(chrome, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "about:blank"],
  // Its own process group, so that stopping it also stops its helper
  // processes, which otherwise keep writing to the profile.
  { stdio: ["ignore", "ignore", "pipe"], detached: true });
const exited = new Promise((r) => proc.on("exit", r));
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
let nextID = 0;
const waiting = new Map();
const dialogs = [];
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && waiting.has(msg.id)) {
    const { resolve, reject } = waiting.get(msg.id);
    waiting.delete(msg.id);
    msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
  } else if (msg.method === "Page.javascriptDialogOpening") {
    dialogs.push(msg.params.message);
    send("Page.handleJavaScriptDialog", { accept: true }, msg.sessionId).catch(() => {});
  }
});
const send = (method, params = {}, sessionId) =>
  new Promise((resolve, reject) => {
    const id = ++nextID;
    waiting.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });

const { targetId } = await send("Target.createTarget", { url: "about:blank" });
const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
const s = (m, p) => send(m, p, sessionId);
await s("Page.enable");
await s("Network.enable");
await s("Network.setExtraHTTPHeaders", { headers: { "X-Gateway-Route": route, "X-Forwarded-Proto": "http" } });
await s("WebAuthn.enable", { enableUI: false });
const { authenticatorId } = await s("WebAuthn.addVirtualAuthenticator", {
  options: { protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
});

const evaluate = async (expr) => {
  const r = await s("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || JSON.stringify(r.exceptionDetails));
  return r.result.value;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (expr, what, ms = 10000) => {
  const end = Date.now() + ms;
  for (;;) {
    try {
      const v = await evaluate(expr);
      if (v) return v;
    } catch (_) {
      // navigating
    }
    if (Date.now() > end) {
      const page = await evaluate("document.title + ' | ' + document.body.innerText.slice(0, 300)").catch(() => "?");
      throw new Error(`timed out waiting for ${what}; page: ${page}; dialogs: ${dialogs.join(" / ")}`);
    }
    await sleep(100);
  }
};
const go = async (path) => {
  await s("Page.navigate", { url: base + path });
  await waitFor("document.readyState === 'complete'", path);
};
const whoami = async () => {
  await go("/whoami");
  return JSON.parse(await evaluate("document.body.innerText"));
};
// The virtual authenticator answers passkey autofill (conditional
// mediation) at once, where a person would have to pick the passkey; pages
// opened with ?noautofill do not offer it.
await s("Page.addScriptToEvaluateOnNewDocument", {
  source: `if (location.search.includes("noautofill") && window.PublicKeyCredential)
    PublicKeyCredential.isConditionalMediationAvailable = async () => false;` });
const signInWithPassword = async () => {
  await go("/login?next=%2F&noautofill");
  await evaluate(`(() => { const f = document.getElementById("login");
    f.username.value = ${JSON.stringify(username)}; f.password.value = ${JSON.stringify(password)}; f.submit(); })()`);
};
const home = "location.pathname === '/' && document.title.includes('reference app')";
const credentials = async () => (await s("WebAuthn.getCredentials", { authenticatorId })).credentials;

try {
  // 1. First sign-in: the account must enroll, and chooses a passkey.
  await signInWithPassword();
  await waitFor("!!document.getElementById('passkey-enroll')", "the enrollment page");
  await evaluate("document.getElementById('passkey-enroll').click()");
  await waitFor("document.title.startsWith('Your recovery codes')", "the recovery codes page");
  const codes = await waitFor("(() => { const t = document.getElementById('codes').textContent; return t.includes('-') && t; })()", "the codes");
  expect(10, codes.trim().split(/\s+/).length, "enrollment with a passkey shows 10 recovery codes");
  let me = await whoami();
  expect("pwd,pop", me.methods, "  ...and signs in with methods pwd,pop");
  const creds = await credentials();
  expect(1, creds.length, "  ...with one credential on the authenticator");
  expect(true, creds[0]?.isResidentCredential, "  ...discoverable");

  // 2. The account page lists it.
  await go("/account");
  const listed = await waitFor("(() => { const t = document.getElementById('passkeys').innerText; return !t.includes('Loading') && t; })()", "the passkey list");
  expect(true, listed.includes("Passkey"), "the account page lists the passkey");

  // 3. Second step after the password.
  await s("Network.clearBrowserCookies");
  await signInWithPassword();
  await waitFor("!!document.getElementById('passkey-continue')", "the second-step page");
  expect(false, await evaluate("!!document.querySelector('input[name=otp]')"), "a passkey-only account is not asked for a code");
  await evaluate("document.getElementById('passkey-continue').click()");
  await waitFor(home, "the home page");
  me = await whoami();
  expect("pwd,pop", me.methods, "second step with a passkey");

  // 4. Passwordless, from the username field's autofill and from the button.
  await s("Network.clearBrowserCookies");
  await go("/login?next=%2F");
  await waitFor(home, "the home page after autofill");
  me = await whoami();
  expect("pop", me.methods, "passwordless sign-in from passkey autofill");
  await s("Network.clearBrowserCookies");
  await go("/login?next=%2F&noautofill");
  await waitFor("!!window.LoginProxyPasskey", "the helper script");
  await evaluate("document.getElementById('passkey-signin').click()");
  await waitFor(home, "the home page");
  me = await whoami();
  expect("pop", me.methods, "passwordless sign-in from the button");
  expect(true, me.authenticated, "  ...authenticated");

  // 5. Password change confirmed with the passkey instead of a code.
  await go("/account");
  await waitFor("!!document.getElementById('password-passkey')", "the account page");
  await evaluate(`(() => { const f = document.getElementById('password-passkey').form;
    f.current_password.value = ${JSON.stringify(password)}; f.new_password.value = "a-new-long-password";
    document.getElementById('password-passkey').click(); })()`);
  await waitFor("document.body.innerText.includes('Password changed')", "the password change");
  expect(true, true, "password change confirmed with a passkey");

  // 6. Removing the only factor is refused.
  await go("/account");
  await waitFor("!!document.querySelector('#passkeys button')", "the remove button");
  await evaluate("document.querySelector('#passkeys button').click()");
  const msg = await waitFor("document.getElementById('passkey-message').innerText", "the refusal");
  expect(true, msg.includes("last way"), "removing the last factor is refused");
} catch (e) {
  console.log(`FAIL  ${e.message}`);
  failed = true;
} finally {
  ws.close();
  try { process.kill(-proc.pid, "SIGTERM"); } catch { proc.kill(); }
  await exited;
  // A helper that outlived the group signal may still be writing for a
  // moment; a profile left behind is not a test failure.
  try {
    rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } catch (e) {
    console.log(`warn  browser profile not removed: ${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
