import { describe, expect, it } from "vitest";
import worker from "../src/worker/public-pap";

const assets = { fetch: async () => new Response("app-shell", { headers: { "content-type": "text/html" } }) };
function request(path: string, init?: RequestInit) {
  return worker.fetch(new Request(`https://poppy.protocoldev.org${path}`, init), { ASSETS: assets });
}
function rpc(method: string, id: number, params: Record<string, unknown> = {}, version = "2025-11-25") {
  return request("/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(method === "initialize" ? {} : { "MCP-Protocol-Version": version }) },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
}

describe("Poppy public PAP endpoints", () => {
  it("publishes a same-origin manifest, read-only OpenAPI API, and current live catalog", async () => {
    const discovery = await request("/.well-known/poppy.json");
    const manifest = await discovery.json() as any;
    expect(manifest).toMatchObject({ protocol_version: "1.0", organization: { name: "ProtocolDev", domain: "poppy.protocoldev.org" } });
    expect(manifest.apis.map((api: { type: string }) => api.type)).toEqual(["openapi", "mcp"]);
    expect(discovery.headers.get("access-control-allow-origin")).toBe("*");
    expect(discovery.headers.get("x-content-type-options")).toBe("nosniff");

    const openapi = await request("/openapi.json");
    expect((await openapi.json() as any).openapi).toBe("3.1.0");
    const catalog = await (await request("/api/protocols")).json() as any;
    expect(catalog.protocols.length).toBeGreaterThan(0);
    expect(catalog.protocols.every((item: { status: string }) => item.status === "Live")).toBe(true);
    expect((await request("/api/protocols/unknown-protocol")).status).toBe(404);
  });

  it("supports MCP initialization and tools that only read the live catalog", async () => {
    const initialized = await rpc("initialize", 1);
    expect(initialized.headers.get("mcp-protocol-version")).toBe("2025-11-25");
    expect((await initialized.json() as any).result.protocolVersion).toBe("2025-11-25");
    const listed = await rpc("tools/list", 2);
    const tools = (await listed.json() as any).result.tools;
    expect(tools.map((tool: { name: string }) => tool.name)).toEqual(["list_live_protocols", "get_protocol_workbench"]);
    expect(tools.every((tool: { annotations: { readOnlyHint: boolean; destructiveHint: boolean; openWorldHint: boolean } }) => tool.annotations.readOnlyHint && !tool.annotations.destructiveHint && !tool.annotations.openWorldHint)).toBe(true);
    const called = await rpc("tools/call", 3, { name: "list_live_protocols", arguments: {} });
    expect((await called.json() as any).result.structuredContent.count).toBeGreaterThan(0);
  });

  it("rejects unsupported MCP versions, unrecognized arguments, large payloads, and retired demo routes", async () => {
    expect((await (await rpc("tools/list", 1, {}, "2024-11-05")).json() as any).error.code).toBe(-32600);
    const extra = await rpc("tools/call", 2, { name: "list_live_protocols", arguments: { endpoint: "http://127.0.0.1" } });
    expect((await extra.json() as any).error.code).toBe(-32602);
    expect((await request("/mcp", { method: "POST", headers: { "Content-Type": "application/json" }, body: "x".repeat(16_385) })).status).toBe(413);
    expect((await request("/api/demo/orders")).status).toBe(404);
    expect((await request("/oauth/token")).status).toBe(404);
    expect((await request("/mcp", { method: "GET" })).status).toBe(405);
  });

  it("uses the static asset binding only for page routes", async () => {
    expect(await (await request("/")).text()).toBe("app-shell");
    expect(await (await request("/api/demo/orders")).text()).not.toBe("app-shell");
  });
});
