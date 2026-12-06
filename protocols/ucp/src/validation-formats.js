import formatModule from "ajv-formats/dist/formats.js";

function isCalendarDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(date.valueOf()) && date.toISOString().slice(0, 10) === value;
}

function isHttpsUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && Boolean(url.hostname) && !url.username && !url.password;
  } catch {
    return false;
  }
}

function isDocumentUri(value) {
  if (!formatModule.fullFormats.uri(value)) return false;
  if (!/^https?:/iu.test(value)) return true;
  if (!/^https?:\/\/[^/]/iu.test(value)) return false;
  try {
    const url = new URL(value);
    return Boolean(url.hostname) && !url.username && !url.password;
  } catch {
    return false;
  }
}

export const workbenchFormats = {
  uri: isDocumentUri,
  date: { type: "string", validate: isCalendarDate },
  "https-url": { type: "string", validate: isHttpsUrl },
};
