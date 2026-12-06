import { encodeBinary, readOptions } from "./options.js";

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const elements = (parent, selector) => Array.from(parent.querySelectorAll(selector));
const parts = (value) => value.split(",").map((item) => item.trim()).filter(Boolean);
const inspectOnly = "[data-inspect-only]";
const credentialAPI = globalThis.PublicKeyCredential;
const clientCapabilities = credentialAPI?.getClientCapabilities?.().catch(() => ({}));

function markInvalid(field, invalid) {
  if (invalid) field.setAttribute("aria-invalid", "true");
  else field.removeAttribute("aria-invalid");
}

const extensionPresets = {
  registration: [
    ["credProps", "Discoverable credential properties", true],
    ["prf", "PRF availability", {}],
    ["largeBlob", "Large blob support (preferred)", { support: "preferred" }],
    ["largeBlob", "Large blob support (required)", { support: "required" }],
    ["appidExclude", "FIDO U2F AppID exclusion", () => location.origin],
  ],
  authentication: [
    ["prf", "Evaluate PRF with a random salt", () => ({ eval: { first: encodeBinary(crypto.getRandomValues(new Uint8Array(32))) } })],
    ["largeBlob", "Read large blob", { read: true }],
    ["appid", "FIDO U2F AppID", () => location.origin, true],
  ],
};

function formatValue(field, value) {
  if (value === undefined) return "";
  switch (field.dataset.format) {
    case "algorithms": return Array.isArray(value) ? value.map((entry) => entry?.alg).join(", ") : JSON.stringify(value);
    case "list": return Array.isArray(value) ? value.join(", ") : JSON.stringify(value);
    case "array":
    case "object": return JSON.stringify(value, null, 2);
    default: return String(value);
  }
}

function parseValue(field) {
  const value = field.value.trim();
  if (!field.validity.valid) throw new Error("Use a whole timeout from 0 to 4,294,967,295 milliseconds.");
  if (!value) return undefined;
  switch (field.dataset.format) {
    case "algorithms": {
      const ids = parts(value).map(Number);
      if (!ids.length || ids.some((id) => !Number.isSafeInteger(id) || id < -2147483648 || id > 2147483647)) {
        throw new Error("Enter comma-separated COSE algorithm integers.");
      }
      return ids.map((alg) => ({ type: "public-key", alg }));
    }
    case "list": return parts(value);
    case "boolean": return value === "true";
    case "array":
    case "object": {
      const array = field.dataset.format === "array";
      let json;
      try { json = JSON.parse(value); } catch { /* Report the field's expected shape below. */ }
      if (!(array ? Array.isArray(json) : isObject(json))) {
        throw new Error(array ? "Enter excluded credentials as a JSON array." : "Enter extension inputs as a JSON object.");
      }
      return json;
    }
    default: return field.type === "number" ? Number(value) : value;
  }
}

function extensionControls(kind, details) {
  const controls = document.querySelector("#extension-controls").content.cloneNode(true);
  for (const label of elements(controls, "[data-for]")) label.htmlFor = `${kind}-${label.dataset.for}`;
  for (const field of elements(controls, "[data-id]")) field.id = `${kind}-${field.dataset.id}`;
  const select = controls.querySelector("select");
  const presets = extensionPresets[kind];
  for (const [index, [key, label, , browserOnly]] of presets.entries()) {
    const option = new Option(`${label} [${key}]`, String(index));
    if (browserOnly) option.setAttribute("data-inspect-only", "");
    select.add(option);
    void clientCapabilities?.then((capabilities) => {
      const supported = capabilities[`extension:${key}`];
      if (typeof supported === "boolean") option.textContent += supported ? " · browser supported" : " · browser unavailable";
    });
  }
  details.querySelector(`#${kind}-extensions`).append(controls);
  return { select, presets };
}

export function setupPicker({ kind, details, editor }, hostname, saveDraft) {
  const { select, presets } = extensionControls(kind, details);
  const fields = elements(details, "[data-option]");
  const scope = elements(details, "[data-option], [data-append], select[data-id], option[data-inspect-only]");
  const messages = new Map();
  const status = details.querySelector(`#${kind}-picker-status`);
  let options;
  let rawError = "";
  let inspecting = false;
  let busy = false;

  function showStatus() {
    status.textContent = rawError || messages.values().next().value || "";
  }

  function updateAvailability() {
    for (const field of scope) {
      field.disabled = busy || !options || (!inspecting && Boolean(field.closest(inspectOnly)));
    }
    for (const note of elements(details, "[data-verified-only]")) note.hidden = inspecting;
  }

  function readDraft() {
    rawError = "";
    try { options = readOptions(editor.value, kind, hostname); }
    catch (error) {
      options = undefined;
      rawError = `Fix the options JSON to use the picker. ${error.message}`;
    }
    markInvalid(editor, Boolean(rawError));
    updateAvailability();
    showStatus();
  }

  function setField(field) {
    const [key, ...parents] = field.dataset.option.split(".").reverse();
    let target = options;
    try {
      const value = parseValue(field);
      for (const parent of parents.reverse()) target = (target[parent] ??= {});
      if (value === undefined) delete target[key];
      else target[key] = value;
      editor.value = JSON.stringify(options, null, 2);
      saveDraft();
      readDraft();
      messages.delete(field);
    } catch (error) {
      messages.set(field, error.message);
    }
    markInvalid(field, messages.has(field));
    showStatus();
  }

  for (const field of fields) {
    field.addEventListener(field.tagName === "SELECT" ? "change" : "input", () => setField(field));
  }
  for (const add of elements(details, "[data-append]")) {
    add.addEventListener("change", () => {
      if (!add.value) return;
      const field = document.getElementById(add.dataset.append);
      field.value = [...new Set([...parts(field.value), add.value])].join(", ");
      add.value = "";
      setField(field);
    });
  }
  select.addEventListener("change", () => {
    if (!select.value) return;
    const [key, , value] = presets[Number(select.value)];
    const field = details.querySelector("[data-option='publicKey.extensions']");
    if (messages.has(field)) {
      select.value = "";
      return;
    }
    const current = options.publicKey.extensions;
    field.value = JSON.stringify({ ...(isObject(current) ? current : {}), [key]: typeof value === "function" ? value() : value }, null, 2);
    select.value = "";
    setField(field);
  });

  return {
    sync(mode, { preserveInvalid = false } = {}) {
      inspecting = mode === "browser";
      if (!preserveInvalid) messages.clear();
      readDraft();
      for (const field of fields) {
        if (messages.has(field)) continue;
        field.removeAttribute("aria-invalid");
        if (!options) continue;
        const value = field.dataset.option.split(".").reduce((entry, key) => entry?.[key], options);
        const formatted = formatValue(field, value);
        if (field.tagName === "SELECT") {
          field.querySelector("[data-custom]")?.remove();
          if (!Array.from(field.options).some((option) => option.value === formatted)) {
            const custom = new Option(`JSON value: ${formatted}`, formatted);
            custom.dataset.custom = "";
            field.add(custom);
          }
        }
        field.value = formatted;
      }
    },
    setBusy(value) {
      busy = value;
      updateAvailability();
    },
    check() {
      if (messages.size) {
        const [field, message] = messages.entries().next().value;
        for (let group = field.closest("details"); group; group = group.parentElement.closest("details")) group.open = true;
        throw new Error(message);
      }
    },
  };
}

export function showExtensionResults(container, credential, requested) {
  container.replaceChildren();
  if (!credential) return;
  const results = credential.getClientExtensionResults();
  if (!requested && !Object.keys(results).length) return;
  const view = document.querySelector("#extension-results").content.cloneNode(true);
  view.querySelector("pre").textContent = Object.keys(results).length
    ? JSON.stringify(results, (_, value) => value instanceof ArrayBuffer ? encodeBinary(value) : value, 2)
    : "The browser returned no extension results.";
  container.append(view);
}
