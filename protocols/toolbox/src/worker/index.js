const MOUNT = "/tools";
const LEGACY_HOST = "tools.protocoldev.org";
const CANONICAL_ORIGIN = "https://protocoldev.org";

export default {
  async fetch(request, environment) {
    const url = new URL(request.url);

    // The Toolbox now lives on protocoldev.org/tools/. The old subdomain is
    // kept as a permanent redirect so existing links keep working.
    if (url.hostname === LEGACY_HOST) {
      const target = new URL(`${MOUNT}/`, CANONICAL_ORIGIN);
      return new Response(null, {
        status: 301,
        headers: {
          location: target.toString(),
          "cache-control": "no-store"
        }
      });
    }

    const target = new URL(url);
    if (target.pathname === MOUNT || target.pathname.startsWith(`${MOUNT}/`)) {
      const rest = target.pathname.slice(MOUNT.length) || "/";
      // Static assets live at the root of the bundle, the per-tool pages live
      // under `tools/<id>/index.html`.
      if (rest.startsWith("/assets/") || rest.startsWith("/brand/")) {
        target.pathname = rest;
      } else if (rest === "/") {
        target.pathname = `${MOUNT}/index.html`;
      } else if (rest.endsWith("/")) {
        target.pathname = `${MOUNT}${rest}index.html`;
      } else if (!rest.includes(".")) {
        // Keep one canonical URL per tool page.
        const canonical = new URL(url);
        canonical.pathname = `${MOUNT}/${rest}/`;
        return Response.redirect(canonical.toString(), 301);
      }
    }

    return environment.ASSETS.fetch(new Request(target, request));
  }
};
