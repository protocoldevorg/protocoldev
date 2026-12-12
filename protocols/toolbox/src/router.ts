import { toolById } from "./tools";

/**
 * The Toolbox is mounted under `/tools/` on protocoldev.org. It also runs from
 * the root when the legacy subdomain build is used, so every URL is derived
 * from the detected base path instead of being hard coded.
 */
export const TOOLBOX_MOUNT = "/tools";

export function basePath(pathname: string = window.location.pathname): string {
  if (pathname === TOOLBOX_MOUNT || pathname.startsWith(`${TOOLBOX_MOUNT}/`)) return `${TOOLBOX_MOUNT}/`;
  return "/";
}

export function toolIdFromLocation(pathname: string = window.location.pathname, hash: string = window.location.hash): string | null {
  const base = basePath(pathname);
  const segment = pathname.slice(base.length).split("/").filter(Boolean)[0];
  if (segment) {
    const decoded = decodeURIComponent(segment);
    if (toolById.has(decoded)) return decoded;
  }
  // Legacy deep links used a hash on the single-page build.
  const legacy = hash.replace(/^#/, "").trim();
  if (legacy && toolById.has(legacy)) return legacy;
  return null;
}

export function toolPath(id: string, base: string = basePath()): string {
  return `${base}${encodeURIComponent(id)}/`;
}

export function indexPath(base: string = basePath()): string {
  return base;
}
