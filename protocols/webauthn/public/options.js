export function encodeBinary(value) {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function decodeBinary(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/u.test(value) || value.length % 4 === 1) {
    throw new Error("Use unpadded base64url for the challenge, user ID, and credential IDs.");
  }
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const randomField = () => encodeBinary(crypto.getRandomValues(new Uint8Array(32)));

export function draftOptions(kind, mode, hostname, username, credential) {
  const full = mode === "browser";
  const registration = kind === "registration";
  const rp = { ...(full ? { id: hostname } : {}), name: "ProtocolDev" };
  const algorithms = full ? [-7, -257, -8] : [-7];
  const common = { timeout: 60_000, hints: [], extensions: {} };
  const publicKey = registration ? {
    rp,
    ...(full ? { user: { id: randomField(), name: username || "dev-test", displayName: username || "dev-test" }, challenge: randomField() } : {}),
    pubKeyCredParams: algorithms.map((alg) => ({ type: "public-key", alg })),
    ...common,
    ...(full ? { excludeCredentials: [] } : {}),
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
    attestation: "none",
    attestationFormats: [],
  } : {
    ...(full ? { challenge: randomField(), rpId: hostname, allowCredentials: credential ? [credential] : [] } : {}),
    ...common,
    userVerification: "required",
  };
  return { publicKey, mediation: "optional" };
}

export function readOptions(raw, kind, hostname) {
  if (raw.length > 65_536) throw new Error("Keep the options JSON under 64 KiB.");
  let options;
  try { options = JSON.parse(raw); } catch { throw new Error("Enter valid JSON in the options editor."); }
  if (!object(options) || !object(options.publicKey) || Object.keys(options).some((key) => !["publicKey", "mediation"].includes(key))) {
    throw new Error("Enter an options object with a publicKey object and optional mediation.");
  }
  const { publicKey } = options;
  const registration = kind === "registration";
  if (registration && ((publicKey.rp !== undefined && !object(publicKey.rp)) || (publicKey.user !== undefined && !object(publicKey.user)) || (publicKey.authenticatorSelection !== undefined && !object(publicKey.authenticatorSelection)))) {
    throw new Error("The rp, user, and authenticatorSelection options must be objects.");
  }
  const rpId = registration ? publicKey.rp?.id : publicKey.rpId;
  if (rpId !== undefined && rpId !== hostname) throw new Error(`Use ${hostname} as the RP ID on this page.`);
  return options;
}

export function checkVerifiedOptions(kind, publicKey, mediation) {
  const registration = kind === "registration";
  if (registration && (mediation === "conditional" || mediation === "silent")) {
    throw new Error("Choose Inspect browser response to try conditional or silent registration.");
  }
  if (!registration && publicKey.extensions?.appid !== undefined) {
    throw new Error("Choose Inspect browser response to try FIDO U2F AppID sign-in.");
  }
  if (publicKey.challenge !== undefined || (registration && publicKey.user?.id !== undefined)) {
    throw new Error("ProtocolDev issues the challenge and user ID. Choose Inspect browser response to supply your own.");
  }
  if (registration && (
    (publicKey.attestation !== undefined && publicKey.attestation !== "none") ||
    (publicKey.pubKeyCredParams !== undefined && (!Array.isArray(publicKey.pubKeyCredParams) || !publicKey.pubKeyCredParams.length ||
      publicKey.pubKeyCredParams.some((item) => item?.alg !== -7 || item?.type !== "public-key")))
  )) {
    throw new Error("ProtocolDev verifies ES256 with no attestation. Choose Inspect browser response to try other algorithms or attestation.");
  }
}

export function mergeIssuedOptions(kind, edited, issued) {
  return kind === "registration" ? {
    ...issued,
    ...edited,
    rp: { ...issued.rp, ...edited.rp, id: issued.rp.id },
    user: issued.user,
    authenticatorSelection: edited.authenticatorSelection === undefined ? issued.authenticatorSelection : {
      ...edited.authenticatorSelection,
      userVerification: issued.authenticatorSelection.userVerification,
    },
    challenge: issued.challenge,
  } : { ...issued, ...edited, challenge: issued.challenge, rpId: issued.rpId };
}

export function browserOptions(kind, options, api = globalThis.PublicKeyCredential) {
  const registration = kind === "registration";
  const parse = registration ? api.parseCreationOptionsFromJSON : api.parseRequestOptionsFromJSON;
  if (typeof parse === "function") {
    try { return { ...options, publicKey: parse.call(api, options.publicKey) }; }
    catch (error) { throw new Error(`The browser could not read these WebAuthn options: ${error.message}`); }
  }

  const { publicKey: json } = options;
  if (json.extensions && Object.keys(json.extensions).length) {
    throw new Error("Use a browser that supports WebAuthn JSON parsing to test extension inputs.");
  }
  const publicKey = { ...json, challenge: decodeBinary(json.challenge) };
  if (registration) publicKey.user = { ...json.user, id: decodeBinary(json.user?.id) };
  const list = registration ? "excludeCredentials" : "allowCredentials";
  if (json[list] !== undefined) publicKey[list] = json[list].map((item) => ({ ...item, id: decodeBinary(item.id) }));
  return { ...options, publicKey };
}

export function describeBrowserResponse(credential) {
  const { response } = credential;
  const data = response.authenticatorData ?? response.getAuthenticatorData?.();
  const flags = data && new Uint8Array(data)[32];
  const algorithm = response.getPublicKeyAlgorithm?.();
  const extensions = Object.keys(credential.getClientExtensionResults());
  return [
    credential.authenticatorAttachment,
    algorithm === undefined ? "" : `COSE algorithm ${algorithm}`,
    flags === undefined ? "" : `User present: ${Boolean(flags & 1) ? "yes" : "no"}`,
    flags === undefined ? "" : `User verified: ${Boolean(flags & 4) ? "yes" : "no"}`,
    extensions.length ? `Extensions: ${extensions.join(", ")}` : "",
  ].filter(Boolean).join(" · ");
}
