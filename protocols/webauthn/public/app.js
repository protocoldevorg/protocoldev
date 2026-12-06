import { browserOptions, checkVerifiedOptions, describeBrowserResponse, draftOptions, encodeBinary, mergeIssuedOptions, readOptions } from "./options.js";

import { setupPicker, showExtensionResults } from "./picker.js";

const $ = (selector) => document.querySelector(selector);
const hostname = window.location.hostname.toLowerCase();
const mode = $("#ceremony-mode");
const registration = {
  kind: "registration",
  form: $("#registration-form"),
  input: $("#username"),
  details: $("#registration-advanced"),
  editor: $("#registration-options"),
  button: $("#create-passkey"),
  status: $("#registration-status"),
};
const authentication = {
  kind: "authentication",
  form: $("#authentication-form"),
  input: $("#auth-username"),
  details: $("#authentication-advanced"),
  editor: $("#authentication-options"),
  button: $("#use-passkey"),
  status: $("#authentication-status"),
};
const flows = [registration, authentication];
const cancel = $("#cancel-ceremony");
const reset = $("#reset-session");
const supportsWebAuthn = window.isSecureContext && Boolean(navigator.credentials && window.PublicKeyCredential);
let activeCeremony;
let busy = false;
let lastBrowserCredential;
const drafts = new Map();
const draftKey = (flow) => `${mode.value}:${flow.kind}`;

for (const flow of flows) {
  flow.picker = setupPicker(flow, hostname, () => rememberDraft(flow));
  flow.extensionResults = $(`#${flow.kind}-extension-results`);
}

$("#rp-id").textContent = hostname;

function status(element, message, tone = "") {
  element.textContent = message;
  element.className = `flow-status${tone ? ` ${tone}` : ""}`;
}

function setBusy(next) {
  busy = next;
  mode.disabled = busy;
  reset.disabled = busy;
  for (const flow of flows) {
    flow.button.disabled = busy || !supportsWebAuthn;
    flow.editor.disabled = busy;
    flow.picker.setBusy(busy);
  }
  cancel.hidden = !activeCeremony;
}

function rememberDraft(flow) {
  flow.customOptions = true;
  drafts.set(draftKey(flow), flow.editor.value);
}

function writeDraft(flow) {
  flow.editor.value = JSON.stringify(draftOptions(flow.kind, mode.value, hostname, flow.input.value.trim(), lastBrowserCredential), null, 2);
  flow.customOptions = false;
  flow.picker.sync(mode.value);
}

function syncRegistrationUsername() {
  try {
    const name = readOptions(registration.editor.value, registration.kind, hostname).publicKey.user?.name;
    if (typeof name === "string") registration.input.value = name;
  } catch { /* The picker reports errors in options JSON. */ }
}

function setMode() {
  const inspecting = mode.value === "browser";
  $("#mode-help").textContent = inspecting
    ? "Run the options in your browser and inspect the response. The response stays in this tab."
    : "ProtocolDev checks the challenge and verifies ES256 credentials with no attestation.";
  $("#options-help").textContent = inspecting
    ? "Use base64url for binary fields such as challenge, user ID, and credential IDs."
    : "ProtocolDev supplies the challenge and user ID. Select Inspect browser response to edit those fields or try other algorithms or attestation.";
  for (const flow of flows) {
    flow.details.open = inspecting;
    const saved = drafts.get(draftKey(flow));
    if (saved === undefined) writeDraft(flow);
    else {
      flow.editor.value = saved;
      flow.customOptions = true;
      flow.picker.sync(mode.value);
      if (flow === registration) syncRegistrationUsername();
    }
    showExtensionResults(flow.extensionResults);
    status(flow.status, supportsWebAuthn ? "" : "WebAuthn needs a supported browser on HTTPS or localhost.", "warn");
  }
}

async function api(path, body, signal) {
  const response = await fetch(`/api/${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
    credentials: "same-origin",
    signal,
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error?.message || `Verification service returned ${response.status}.`);
  return result;
}

function serializeResponse(kind, credential) {
  const { response } = credential;
  const fields = kind === "registration" ? {
    attestationObject: encodeBinary(response.attestationObject),
  } : {
    authenticatorData: encodeBinary(response.authenticatorData),
    signature: encodeBinary(response.signature),
    userHandle: response.userHandle ? encodeBinary(response.userHandle) : null,
  };
  return { id: credential.id, rawId: encodeBinary(credential.rawId), type: credential.type,
    response: { clientDataJSON: encodeBinary(response.clientDataJSON), ...fields } };
}

function userMessage(error) {
  if (error.name === "NotAllowedError") return "The passkey prompt was dismissed, timed out, or found no matching passkey.";
  if (error.name === "InvalidStateError") return "This authenticator already holds an excluded passkey. Try signing in or use a different test username.";
  if (error.name === "SecurityError") return "The browser rejected the origin or relying party ID.";
  if (error.name === "ConstraintError" || error.name === "NotSupportedError") return "This browser or authenticator cannot satisfy the selected options.";
  if (error.name === "AbortError") return "Ceremony canceled.";
  if (error.name === "TimeoutError") return "The verification service took too long. Try again.";
  return error.message || "The ceremony could not complete.";
}

async function run(flow) {
  if (busy || !supportsWebAuthn) return;
  const creating = flow.kind === "registration";
  const verified = mode.value === "verified";
  const controller = new AbortController();
  activeCeremony = controller;
  setBusy(true);
  try {
    flow.picker.check();
    showExtensionResults(flow.extensionResults);
    let options = readOptions(flow.editor.value, flow.kind, hostname);
    let challengeId;
    if (verified) {
      const edited = options.publicKey;
      checkVerifiedOptions(flow.kind, edited, options.mediation);
      const name = creating ? edited.user?.name ?? flow.input.value : flow.input.value;
      if (typeof name !== "string") throw new Error("Use a string for the test username.");
      const username = name.trim();
      if (creating && !username) throw new Error("Enter a test username.");
      status(flow.status, "Starting ceremony…");
      const issued = await api(`${flow.kind}/options`, {
        rpId: hostname,
        username,
        ...(creating ? { rpName: edited.rp?.name, displayName: edited.user?.displayName, userVerification: edited.authenticatorSelection?.userVerification }
          : { userVerification: edited.userVerification }),
      }, AbortSignal.any([controller.signal, AbortSignal.timeout(4000)]));
      challengeId = issued.challengeId;
      options = { ...options, publicKey: mergeIssuedOptions(flow.kind, edited, issued.publicKey) };
    }
    const native = { ...browserOptions(flow.kind, options), signal: controller.signal };
    status(flow.status, options.mediation === "conditional" && !creating ? "Select a passkey from the username field." : "Follow your browser or authenticator prompt.");
    const credential = await (creating ? navigator.credentials.create(native) : navigator.credentials.get(native));
    if (!credential) throw new Error("The browser returned no passkey response.");
    showExtensionResults(flow.extensionResults, credential, Object.keys(options.publicKey.extensions ?? {}).length > 0);
    if (!verified) {
      if (creating) {
        lastBrowserCredential = { type: credential.type, id: credential.id, transports: credential.response.getTransports?.() ?? [] };
        if (!authentication.customOptions) writeDraft(authentication);
      }
      if (!flow.customOptions) writeDraft(flow);
      const detail = describeBrowserResponse(credential);
      status(flow.status, `${creating ? "Passkey created in browser" : "Assertion received from browser"}.${detail ? ` ${detail}.` : ""}`, "good");
      return;
    }
    const result = await api(`${flow.kind}/verify`, { challengeId, credential: serializeResponse(flow.kind, credential) }, controller.signal);
    if (creating) authentication.input.value = result.username;
    status(flow.status, `${creating ? "Registration response verified" : "Assertion verified"}. User verified: ${result.userVerified ? "yes" : "no"}.`, "good");
    await refreshSession();
  } catch (error) {
    status(flow.status, userMessage(error), "bad");
  } finally {
    activeCeremony = undefined;
    setBusy(false);
  }
}

async function refreshSession() {
  const list = $("#credential-list");
  try {
    const response = await fetch("/api/session", { cache: "no-store", credentials: "same-origin" });
    if (!response.ok) throw new Error("Session unavailable");
    const { credentials } = await response.json();
    const names = credentials.map((record) => record.displayName === record.username ? record.username : `${record.displayName} (${record.username})`);
    list.replaceChildren(...(names.length ? names : ["No verified passkeys in this session."]).map((name) => {
      const item = document.createElement("li");
      item.textContent = name;
      return item;
    }));
  } catch {
    status($("#session-status"), "Session unavailable.", "warn");
  }
}

for (const flow of flows) {
  flow.editor.addEventListener("input", () => {
    rememberDraft(flow);
    flow.picker.sync(mode.value);
    if (flow === registration) syncRegistrationUsername();
  });
  flow.form.addEventListener("submit", (event) => { event.preventDefault(); void run(flow); });
}
registration.input.addEventListener("input", () => {
  try {
    const options = readOptions(registration.editor.value, registration.kind, hostname);
    if (options.publicKey.user?.name === undefined) return;
    const user = options.publicKey.user;
    const previous = user.name;
    user.name = registration.input.value.trim() || (mode.value === "browser" ? "dev-test" : "");
    if (user.displayName === previous) user.displayName = user.name;
    registration.editor.value = JSON.stringify(options, null, 2);
    if (registration.customOptions) rememberDraft(registration);
    registration.picker.sync(mode.value, { preserveInvalid: true });
  } catch { /* Leave invalid options available for the user to correct. */ }
});
mode.addEventListener("change", setMode);
cancel.addEventListener("click", () => activeCeremony?.abort());
reset.addEventListener("click", async () => {
  if (busy) return;
  setBusy(true);
  try {
    await api("reset", {});
    lastBrowserCredential = undefined;
    drafts.clear();
    authentication.input.value = "";
    setMode();
    status($("#session-status"), "Session reset.", "good");
    await refreshSession();
  } catch (error) {
    status($("#session-status"), userMessage(error), "bad");
  } finally {
    setBusy(false);
  }
});
setMode();
setBusy(false);
void refreshSession();
