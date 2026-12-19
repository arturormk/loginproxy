// LoginProxyPasskey: the browser side of LoginProxy passkeys (ADR 0022).
// Served by LoginProxy at the application's passkey endpoint; include it
// with <script src="/that/path" defer></script>.
(() => {
  "use strict";
  const script = document.currentScript;
  const endpoint = script && script.src ? new URL(script.src, location.href).pathname : null;

  // Fields that are credentials of other steps: never sent with a passkey.
  const credentialFields = ["username", "password", "otp", "recovery_code", "invitation", "passkey"];

  const enc = (buf) => {
    const bytes = new Uint8Array(buf);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const dec = (str) => {
    const s = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4));
    return Uint8Array.from(s, (c) => c.charCodeAt(0)).buffer;
  };

  class PasskeyError extends Error {
    constructor(reason, message, status) {
      super(message || reason);
      this.name = "PasskeyError";
      this.reason = reason;
      this.status = status;
    }
  }

  async function call(action, extra) {
    if (!endpoint) throw new PasskeyError("not_loaded", "LoginProxyPasskey must be loaded from its endpoint");
    const res = await fetch(endpoint, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(Object.assign({ action }, extra || {})),
    });
    if (res.status === 204) return null;
    let data = null;
    try {
      data = await res.json();
    } catch (_) {
      // fall through
    }
    if (!res.ok) {
      throw new PasskeyError((data && data.error) || "http_" + res.status, data && data.error_description, res.status);
    }
    return data;
  }

  const descriptors = (list) => (list || []).map((d) => Object.assign({}, d, { id: dec(d.id) }));

  function creationOptions(json) {
    if (window.PublicKeyCredential && PublicKeyCredential.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(json);
    }
    return Object.assign({}, json, {
      challenge: dec(json.challenge),
      user: Object.assign({}, json.user, { id: dec(json.user.id) }),
      excludeCredentials: descriptors(json.excludeCredentials),
    });
  }

  function requestOptions(json) {
    if (window.PublicKeyCredential && PublicKeyCredential.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(json);
    }
    return Object.assign({}, json, {
      challenge: dec(json.challenge),
      allowCredentials: descriptors(json.allowCredentials),
    });
  }

  function credentialJSON(cred) {
    if (typeof cred.toJSON === "function") {
      try {
        return JSON.stringify(cred.toJSON());
      } catch (_) {
        // some implementations throw for extensions; serialize by hand
      }
    }
    const r = cred.response;
    const response = { clientDataJSON: enc(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = enc(r.attestationObject);
      response.transports = typeof r.getTransports === "function" ? r.getTransports() : [];
    } else {
      response.authenticatorData = enc(r.authenticatorData);
      response.signature = enc(r.signature);
      if (r.userHandle) response.userHandle = enc(r.userHandle);
    }
    return JSON.stringify({
      id: cred.id,
      rawId: enc(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
    });
  }

  // post sends the passkey to the form's action as a new form, carrying
  // the form's other fields but none of its credentials.
  function post(form, credential, keepRemember) {
    const data = new FormData(form);
    const out = document.createElement("form");
    out.method = "POST";
    out.action = form.action;
    out.style.display = "none";
    const add = (name, value) => {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = name;
      input.value = value;
      out.appendChild(input);
    };
    for (const [name, value] of data) {
      if (typeof value !== "string" || credentialFields.includes(name)) continue;
      if (name === "remember" && !keepRemember) continue;
      add(name, value);
    }
    add("passkey", credential);
    document.body.appendChild(out);
    out.submit();
  }

  let pending = null; // the AbortController of a waiting conditional request

  async function supported() {
    return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
  }

  // signIn: the second step of the pending login, or a passwordless login.
  // With {conditional: true} it waits for the user to pick a passkey from
  // the autofill of an autocomplete="username webauthn" field.
  async function signIn(form, opts) {
    opts = opts || {};
    const o = await call("login_options");
    const req = { publicKey: requestOptions(o.publicKey) };
    if (opts.conditional) {
      if (!PublicKeyCredential.isConditionalMediationAvailable || !(await PublicKeyCredential.isConditionalMediationAvailable())) {
        return false;
      }
      req.mediation = "conditional";
    }
    if (pending) pending.abort();
    pending = new AbortController();
    req.signal = pending.signal;
    const cred = await navigator.credentials.get(req);
    pending = null;
    post(form, credentialJSON(cred), o.mode === "passwordless");
    return true;
  }

  // enroll: register a passkey as the factor of the pending enrollment.
  async function enroll(form) {
    const o = await call("enroll_options");
    if (pending) pending.abort();
    const cred = await navigator.credentials.create({ publicKey: creationOptions(o.publicKey) });
    post(form, credentialJSON(cred), false);
  }

  // add: register another passkey from a signed-in session. Rejects with a
  // PasskeyError; reason "reauthentication_required" means the user must
  // sign in again first.
  async function add(name) {
    const o = await call("add_options");
    const cred = await navigator.credentials.create({ publicKey: creationOptions(o.publicKey) });
    return call("add", { credential: credentialJSON(cred), name: name || "" });
  }

  // passwordProof: the passkey JSON to send as "passkey" with a password
  // change, instead of a code.
  async function passwordProof() {
    const o = await call("password_options");
    const cred = await navigator.credentials.get({ publicKey: requestOptions(o.publicKey) });
    return credentialJSON(cred);
  }

  const list = async () => (await call("list")).passkeys;
  const rename = (id, name) => call("rename", { id, name });
  const remove = async (id) => {
    await call("remove", { id });
  };

  window.LoginProxyPasskey = Object.freeze({ supported, signIn, enroll, add, passwordProof, list, rename, remove, PasskeyError });
})();
