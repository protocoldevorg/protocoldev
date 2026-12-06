import {
  FORMATS, DOCUMENT_TYPES, MDL_CLAIMS, MDL_NAMESPACE, DC_PROTOCOLS,
  buildInvocation, createRequest, freshNonce, inspectInput, inspectRequest, inspectResponse, parseObject, parseResponseInput,
} from "./protocol.js";

const byId = (id) => document.getElementById(id);
const requestInput = byId("request-input");
const responseInput = byId("response-input");
const format = byId("format");
const typeValue = byId("type-value");
const claimPaths = byId("claim-paths");
const queryId = byId("query-id");
const requestButton = byId("request-wallet");
const cancelButton = byId("cancel-wallet");
const usedNonces = new Set();
const usedGeneratedKeys = new Set();
let active;
let sentRequest;
let sentProtocol;
let sentRecipient;
let draftRecipient;
let editVersion = 0;
let verificationVersion = 0;
let availableProtocols = [];
let crossDevice;

function status(id, message, tone = "info") {
  const target = byId(id);
  target.textContent = message;
  target.dataset.tone = tone;
  target.hidden = !message;
}

function json(value) {
  return JSON.stringify(value, null, 2);
}

function currentDraft() {
  if (!requestInput.value.trim()) return createRequest();
  const draft = parseObject(requestInput.value, "Editable authorization request");
  if (Object.hasOwn(draft, "request") || Object.hasOwn(draft, "request_uri") || (Object.hasOwn(draft, "payload") && Object.hasOwn(draft, "signatures"))) {
    throw new Error("Use unsigned authorization JSON for guided edits. Create a new signed object at the verifier to change its parameters.");
  }
  return draft;
}

function writeDraft(request) {
  requestInput.value = json(request);
  byId("parsed-request").hidden = true;
  editVersion++;
  if (!sentRequest) clearVerification();
}

function clearVerification() {
  verificationVersion++;
  byId("verification-result").textContent = "";
  byId("verification-result").hidden = true;
  status("verification-status", "");
}

function inspect() {
  const details = byId("parsed-request");
  details.hidden = true;
  try {
    const parsed = inspectInput(requestInput.value);
    const errors = inspectRequest(parsed);
    const findings = [...errors, ...parsed.notes];
    byId("findings").replaceChildren(...findings.map((message) => {
      const item = document.createElement("li");
      item.textContent = message;
      return item;
    }));
    byId("parsed-data").textContent = json({ header: parsed.header, protected_headers: parsed.protectedHeaders, request: parsed.request, outer_parameters: parsed.outer });
    details.hidden = false;
    details.open = true;
    let finding = "Structure read";
    if (errors.length) finding = `${errors.length} structural ${errors.length === 1 ? "finding" : "findings"}`;
    if (parsed.reference && !errors.length) finding = "Request Object referenced";
    status("request-status", `${parsed.source}. ${finding}.`, errors.length ? "error" : "info");
  } catch (error) {
    status("request-status", error.message, "error");
  }
}

function populateChoices() {
  for (const [value, name] of Object.entries(FORMATS)) format.add(new Option(`${name} (${value})`, value));
  for (const [value, name] of Object.entries(DOCUMENT_TYPES)) byId("document-types").append(new Option(name, value));
  for (const claim of MDL_CLAIMS) byId("mdl-claim").add(new Option(claim, claim));
}

function updateFormat() {
  const mdoc = format.value === "mso_mdoc";
  const sdJwt = format.value === "dc+sd-jwt";
  byId("type-label").textContent = mdoc ? "Document type" : sdJwt ? "Accepted credential types" : "Format metadata";
  typeValue.placeholder = mdoc ? "org.iso.18013.5.1.mDL" : sdJwt ? "One or more type identifiers, separated by commas" : '{"type_values": [["https://…"]]}';
  if (mdoc) typeValue.setAttribute("list", "document-types");
  else typeValue.removeAttribute("list");
  byId("type-help").textContent = mdoc ? "Choose a known mdoc type or enter your own." : sdJwt ? "Use the vct values published for your issuer's credential." : "Enter a JSON object with this format's metadata fields.";
  byId("claim-presets").hidden = !mdoc;
  typeValue.value = "";
  claimPaths.value = "";
}

function makeQuery() {
  const selected = format.value;
  const value = typeValue.value.trim();
  const query = { id: queryId.value.trim(), format: selected, meta: {} };
  if (selected === "mso_mdoc") query.meta = { doctype_value: value };
  else if (selected === "dc+sd-jwt") query.meta = { vct_values: value.split(",").map((item) => item.trim()).filter(Boolean) };
  else if (value) query.meta = parseObject(value, "Format metadata");
  if (claimPaths.value.trim()) {
    const paths = JSON.parse(claimPaths.value);
    if (!Array.isArray(paths)) throw new Error("Claim paths must be a JSON array.");
    query.claims = paths.map((path) => ({ path }));
  }
  query.require_cryptographic_holder_binding = byId("holder-binding").checked;
  if (byId("multiple").checked) query.multiple = true;
  return query;
}

function showResponse() {
  try {
    const response = parseResponseInput(responseInput.value);
    let request = sentRequest?.request;
    if (!request && requestInput.value.trim()) {
      try {
        const parsed = inspectInput(requestInput.value);
        if (!parsed.reference && inspectRequest(parsed).length === 0) request = parsed.request;
      } catch {
        // A captured response can be inspected independently of a request draft.
      }
    }
    const result = inspectResponse(response, request);
    byId("parsed-response").hidden = false;
    byId("parsed-response-data").textContent = json(response);
    const scope = result.validShape && !request ? " No readable request was used for comparison." : "";
    status("response-status", result.message + scope, result.validShape ? "info" : "error");
  } catch (error) {
    byId("parsed-response").hidden = true;
    status("response-status", error.message, "error");
  }
}

function syncWalletControls() {
  requestButton.disabled = availableProtocols.length === 0 || Boolean(active || crossDevice);
  cancelButton.hidden = !active;
  byId("start-cross-device").disabled = Boolean(active || crossDevice);
  byId("stop-cross-device").hidden = !crossDevice;
}

function checkSupport() {
  const api = globalThis.DigitalCredential;
  if (isSecureContext && typeof api === "function" && typeof navigator.credentials?.get === "function") {
    availableProtocols = DC_PROTOCOLS.filter((protocol) => typeof api.userAgentAllowsProtocol !== "function" || api.userAgentAllowsProtocol(protocol));
  }
  byId("capture-origin").value = location.origin;
  byId("wallet-support").textContent = availableProtocols.length
    ? "This browser supports the request API. Wallet and credential availability depend on your device."
    : "This browser cannot open an OpenID4VP wallet here. You can still build requests and inspect captured data.";
  syncWalletControls();
}

function walletError(error) {
  if (error.name === "AbortError") return "Wallet request canceled.";
  if (error.name === "NotAllowedError") return "The browser or wallet declined the request. Check your wallet, credential availability, and permissions.";
  if (error.name === "NetworkError") return "The browser could not complete the wallet connection.";
  if (error.name === "SecurityError") return "The browser blocked the wallet request on this page.";
  return `The wallet request ended with ${error.name || "an error"}.`;
}

async function requestWallet() {
  if (!availableProtocols.length || active || crossDevice) return;
  let options;
  const controller = new AbortController();
  try {
    const parsed = inspectInput(requestInput.value);
    options = buildInvocation(parsed, usedNonces, controller.signal, location.origin);
    const [{ protocol }] = options.digital.requests;
    if (!availableProtocols.includes(protocol)) throw new Error(`This browser does not support ${protocol}.`);
    const generatedKeyId = draftRecipient?.jwk.kid;
    if (parsed.request.response_mode === "dc_api.jwt" && generatedKeyId && parsed.request.client_metadata.jwks.keys.some((key) => key.kid === generatedKeyId)) {
      if (usedGeneratedKeys.has(generatedKeyId)) throw new Error("Generate a new ephemeral encryption key before sending another request.");
      usedGeneratedKeys.add(generatedKeyId);
    }
    usedNonces.add(parsed.request.nonce);
    sentRequest = parsed;
    sentProtocol = protocol;
    sentRecipient = draftRecipient;
  } catch (error) {
    status("request-status", error.message, "error");
    return;
  }
  active = controller;
  clearVerification();
  responseInput.value = "";
  byId("parsed-response").hidden = true;
  byId("parsed-response-data").textContent = "";
  status("request-status", "");
  status("response-status", "Waiting for the browser and wallet.");
  syncWalletControls();
  try {
    const credential = await navigator.credentials.get(options);
    if (controller.signal.aborted) return;
    if (!credential || credential.protocol !== sentProtocol || !credential.data) {
      status("response-status", "The browser returned no matching OpenID4VP credential data.", "error");
      return;
    }
    const serialized = json(credential.data);
    if (serialized.length > 512_000) {
      status("response-status", "The wallet response exceeds the display limit.", "error");
      return;
    }
    responseInput.value = serialized;
    showResponse();
  } catch (error) {
    if (!controller.signal.aborted) status("response-status", walletError(error), "error");
  } finally {
    active = undefined;
    syncWalletControls();
  }
}

function closeCrossDevice(exchange = crossDevice) {
  if (!exchange || exchange !== crossDevice) return;
  crossDevice = undefined;
  clearTimeout(exchange.timer);
  exchange.controller.abort();
  byId("wallet-link").value = "";
  byId("wallet-qr").hidden = true;
  byId("cross-device-link").hidden = true;
  syncWalletControls();
  if (exchange.session) exchange.api.sessionResponse(exchange.session, { method: "DELETE" }).catch(() => {});
}

function queueCrossDevicePoll(exchange, delay = 4_000) {
  exchange.timer = setTimeout(() => { pollCrossDevice(exchange); }, delay);
}

async function pollCrossDevice(exchange) {
  const { session, api, controller } = exchange;
  if (exchange !== crossDevice) return;
  if (Date.now() >= session.expiresAt) {
    closeCrossDevice(exchange);
    status("cross-device-status", "The receiver expired. Create a new wallet link to try again.");
    return;
  }
  let result;
  try {
    result = await api.sessionResponse(session, { signal: controller.signal });
  } catch {
    if (exchange !== crossDevice) return;
    status("cross-device-status", "The receiver could not be reached. Retrying while this link is active.");
    queueCrossDevicePoll(exchange, 8_000);
    return;
  }
  if (exchange !== crossDevice) return;
  try {
    if (result.expired) {
      closeCrossDevice(exchange);
      status("cross-device-status", "This receiver closed or expired. Create a new wallet link to try again.");
      return;
    }
    if (!result.response) {
      queueCrossDevicePoll(exchange, result.limited ? 15_000 : undefined);
      return;
    }
    const response = result.response;
    const { decryptWalletEnvelope } = await import("./verification.js");
    const envelope = response.error ? response : (await decryptWalletEnvelope(response, session.request, session.recipient)).envelope;
    if (exchange !== crossDevice) return;
    if (envelope.state !== session.request.state) throw new Error("The wallet response state does not match this exchange.");
    closeCrossDevice(exchange);
    sentRequest = { request: session.request };
    sentProtocol = undefined;
    sentRecipient = session.recipient;
    clearVerification();
    responseInput.value = json(response);
    showResponse();
    status("cross-device-status", envelope.error ? `Wallet reported ${envelope.error}.` : "Received an encrypted response with the matching state. Verify its presentation proofs below.", envelope.error ? "error" : "info");
  } catch (error) {
    if (exchange !== crossDevice) return;
    closeCrossDevice(exchange);
    status("cross-device-status", error.message, "error");
  }
}

async function startCrossDevice() {
  if (active || crossDevice) return;
  const exchange = { controller: new AbortController() };
  crossDevice = exchange;
  syncWalletControls();
  status("cross-device-status", "Starting temporary receiver.");
  try {
    const draft = currentDraft();
    const version = editVersion;
    const base = byId("wallet-base").value.trim();
    const encryption = byId("cross-device-encryption").value;
    if (location.protocol !== "https:") throw new Error("Open the workbench over HTTPS to receive a wallet response.");
    exchange.api = await import("./cross-device.js");
    const session = await exchange.api.startPresentation(draft, base, encryption);
    if (exchange !== crossDevice) {
      await exchange.api.sessionResponse(session, { method: "DELETE" });
      return;
    }
    exchange.session = session;
    if (version === editVersion) writeDraft(session.request);
    byId("wallet-link").value = session.link;
    byId("cross-device-link").hidden = false;
    status("cross-device-status", "Waiting for your test wallet to send a response.");
    queueCrossDevicePoll(exchange, 0);
    const qr = byId("wallet-qr");
    try {
      const { default: encoder } = await import("qrcode");
      if (exchange !== crossDevice) return;
      await encoder.toCanvas(qr, session.link, { errorCorrectionLevel: "M", width: 260 });
      if (exchange === crossDevice) qr.hidden = false;
    } catch {
      if (exchange === crossDevice) status("cross-device-status", "Copy the wallet link to continue. A QR code could not be generated for this request.");
    }
  } catch (error) {
    if (exchange !== crossDevice) return;
    closeCrossDevice(exchange);
    status("cross-device-status", error.message, "error");
  }
}

async function prepareEncryption() {
  const button = byId("prepare-encryption");
  const start = editVersion;
  button.disabled = true;
  try {
    const request = currentDraft();
    const method = byId("content-encryption").value;
    const { applyEncryption, generateRecipient } = await import("./verification.js");
    const recipient = await generateRecipient();
    if (start !== editVersion) return;
    recipient.replaces = draftRecipient?.jwk.kid;
    const next = applyEncryption(request, recipient, method);
    draftRecipient = recipient;
    writeDraft(next);
    status("request-status", `Generated an ephemeral ECDH-ES key for ${method} and refreshed the nonce.`);
  } catch (error) {
    if (start === editVersion) status("request-status", error.message, "error");
  } finally {
    button.disabled = false;
  }
}

function addIssuerCertificate() {
  try {
    const editor = byId("issuer-trust");
    const certificate = byId("issuer-certificate");
    const queries = (sentRequest ?? inspectInput(requestInput.value)).request.dcql_query?.credentials;
    const id = byId("trust-query-id").value.trim() || (queries?.length === 1 ? queries[0].id : "");
    if (!queries?.some((query) => query.id === id)) throw new Error("Enter a credential query ID from the request.");
    const pem = certificate.value.trim();
    if (!pem) throw new Error("Paste a certificate from your issuer or trust list first.");
    const trust = editor.value.trim() ? parseObject(editor.value, "Issuer trust") : {};
    const entry = Object.hasOwn(trust, id) ? trust[id] : {};
    if (!entry || typeof entry !== "object" || Array.isArray(entry) || (entry.certificates !== undefined && !Array.isArray(entry.certificates))) {
      throw new Error(`Fix the issuer trust entry for ${id} first.`);
    }
    const certificates = [...new Set([...(entry.certificates ?? []), pem])];
    editor.value = json({ ...trust, [id]: { ...entry, certificates } });
    certificate.value = "";
    clearVerification();
    status("verification-status", `Added a certificate for ${id}.`);
  } catch (error) {
    status("verification-status", error.message, "error");
  }
}

async function verifyPresentation() {
  clearVerification();
  const start = verificationVersion;
  try {
    const parsed = sentRequest ?? inspectInput(requestInput.value);
    const response = parseResponseInput(responseInput.value);
    const rawTrust = byId("issuer-trust").value;
    if (!rawTrust.trim()) throw new Error("Add issuer trust for each credential query in the response.");
    const options = {
      parsed, response, rawTrust,
      origin: sentRequest ? location.origin : byId("capture-origin").value.trim(),
      protocol: sentProtocol ?? byId("capture-protocol").value,
      recipient: sentRequest ? sentRecipient : draftRecipient,
      privateJwk: byId("private-jwk").value.trim(),
    };
    byId("private-jwk").value = "";
    const { verifyWalletPresentation } = await import("./verification.js");
    const result = await verifyWalletPresentation(options);
    if (start !== verificationVersion) return;
    const output = byId("verification-result");
    output.hidden = false;
    output.textContent = json(result);
    const message = result.valid ? "Presentation proofs verified with the supplied issuer trust. Credential status and revocation were not checked." : "Presentation verification failed. See the proof and DCQL findings below.";
    status("verification-status", message, result.valid ? "info" : "error");
  } catch (error) {
    if (start === verificationVersion) status("verification-status", error.message, "error");
  }
}

async function decryptPresentation() {
  clearVerification();
  const start = verificationVersion;
  try {
    const parsed = sentRequest ?? inspectInput(requestInput.value);
    const response = parseResponseInput(responseInput.value);
    const field = byId("private-jwk");
    const privateJwk = field.value.trim();
    field.value = "";
    const recipient = sentRequest ? sentRecipient : draftRecipient;
    const { decryptWalletEnvelope } = await import("./verification.js");
    const { envelope } = await decryptWalletEnvelope(response, parsed.request, recipient, privateJwk);
    if (start !== verificationVersion) return;
    const output = byId("verification-result");
    output.hidden = false;
    output.textContent = json(envelope);
    status("verification-status", "Response decrypted. Use Verify presentation to check its proofs and issuer trust.");
  } catch (error) {
    if (start === verificationVersion) status("verification-status", error.message, "error");
  }
}

function addQuery(query) {
  const request = currentDraft();
  if (!Object.hasOwn(request, "dcql_query")) request.dcql_query = { credentials: [] };
  if (!Array.isArray(request.dcql_query?.credentials)) throw new Error("Fix dcql_query.credentials in the request JSON first.");
  request.dcql_query.credentials.push(query);
  const errors = inspectRequest({ request });
  if (errors.length) throw new Error(errors.join("\n"));
  if (["dc_api", "dc_api.jwt"].includes(request.response_mode)) {
    request.client_metadata ??= {};
    request.client_metadata.vp_formats_supported ??= {};
    const available = request.client_metadata.vp_formats_supported;
    if (!Object.hasOwn(available, query.format)) available[query.format] = {};
  }
  writeDraft(request);
}

byId("builder").addEventListener("submit", (event) => {
  event.preventDefault();
  try {
    const query = makeQuery();
    addQuery(query);
    status("request-status", `Added credential query ${query.id}.`);
  } catch (error) {
    status("request-status", error.message, "error");
  }
});
byId("add-claim").addEventListener("click", () => {
  try {
    const claims = claimPaths.value.trim() ? JSON.parse(claimPaths.value) : [];
    if (!Array.isArray(claims)) throw new Error("Claim paths must be a JSON array.");
    const name = byId("mdl-claim").value;
    const path = [MDL_NAMESPACE, name];
    if (!claims.some((item) => JSON.stringify(item) === JSON.stringify(path))) claims.push(path);
    claimPaths.value = json(claims);
    status("request-status", `Added the ${name} path to the guided query.`);
  } catch (error) {
    status("request-status", error.message, "error");
  }
});
byId("age-request").addEventListener("click", () => {
  try {
    addQuery({
      id: "age_check", format: "mso_mdoc", meta: { doctype_value: "org.iso.18013.5.1.mDL" },
      claims: [{ path: [MDL_NAMESPACE, "age_over_18"] }],
    });
    status("request-status", "Added a mobile driver's license query for age_over_18.");
  } catch (error) {
    status("request-status", error.message, "error");
  }
});
byId("new-nonce").addEventListener("click", () => {
  try {
    const request = currentDraft();
    request.nonce = freshNonce();
    writeDraft(request);
    status("request-status", "Generated a fresh nonce.");
  } catch (error) {
    status("request-status", error.message, "error");
  }
});
requestInput.addEventListener("input", () => {
  editVersion++;
  if (!sentRequest) clearVerification();
  byId("parsed-request").hidden = true;
  status("request-status", "");
});
responseInput.addEventListener("input", () => {
  sentRequest = undefined;
  sentProtocol = undefined;
  sentRecipient = undefined;
  clearVerification();
  byId("parsed-response").hidden = true;
  byId("parsed-response-data").textContent = "";
  status("response-status", "");
});
format.addEventListener("change", updateFormat);
byId("inspect").addEventListener("click", inspect);
byId("inspect-response").addEventListener("click", showResponse);
byId("prepare-encryption").addEventListener("click", prepareEncryption);
byId("add-certificate").addEventListener("click", addIssuerCertificate);
byId("verify-response").addEventListener("click", verifyPresentation);
byId("decrypt-response").addEventListener("click", decryptPresentation);
for (const input of ["capture-origin", "capture-protocol", "issuer-trust", "private-jwk"]) byId(input).addEventListener("input", clearVerification);
requestButton.addEventListener("click", requestWallet);
byId("start-cross-device").addEventListener("click", startCrossDevice);
byId("stop-cross-device").addEventListener("click", () => {
  closeCrossDevice();
  status("cross-device-status", "Receiver closed.");
});
byId("copy-wallet-link").addEventListener("click", async () => {
  const field = byId("wallet-link");
  try {
    await navigator.clipboard.writeText(field.value);
    if (crossDevice) status("cross-device-status", "Wallet link copied. Waiting for your test wallet.");
  } catch {
    field.select();
  }
});
cancelButton.addEventListener("click", () => { active?.abort(); status("response-status", "Wallet request canceled."); });
byId("clear").addEventListener("click", () => {
  active?.abort();
  closeCrossDevice();
  status("cross-device-status", "");
  byId("wallet-base").value = "openid4vp://";
  byId("cross-device-encryption").selectedIndex = 0;
  sentRequest = undefined;
  sentProtocol = undefined;
  sentRecipient = undefined;
  draftRecipient = undefined;
  editVersion++;
  clearVerification();
  for (const input of ["issuer-trust", "trust-query-id", "issuer-certificate", "private-jwk"]) byId(input).value = "";
  byId("capture-origin").value = location.origin;
  byId("capture-protocol").selectedIndex = 0;
  requestInput.value = "";
  responseInput.value = "";
  byId("parsed-request").hidden = true;
  byId("parsed-response").hidden = true;
  byId("parsed-data").textContent = "";
  byId("parsed-response-data").textContent = "";
  byId("findings").replaceChildren();
  byId("builder").reset();
  updateFormat();
  status("request-status", "");
  status("response-status", "");
});

populateChoices();
updateFormat();
checkSupport();
