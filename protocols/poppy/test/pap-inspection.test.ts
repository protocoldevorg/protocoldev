import { afterEach, expect, test, vi } from "vitest";
import { discoveryEndpoints, openApiOperations, readMcp } from "../src/client/pap-inspection";

afterEach(() => vi.unstubAllGlobals());

test("returns OpenAPI operations with inheritable parameters and the actual operation override", () => {
  const global = { name: "id", in: "path", required: true, schema: { type: "string" } };
  const override = { ...global, schema: { type: "integer" } };
  const common = { name: "language", in: "query", schema: { type: "string" } };
  const operations = openApiOperations({ paths: { "/items/{id}": {
    parameters: [global, common], summary: "Path metadata", get: { parameters: [override] }, "x-trace": {},
  } } });
  expect(operations.map(({ method, path }) => [method, path])).toEqual([["GET", "/items/{id}"]]);
  expect(operations[0].parameters).toEqual([override, common]);
});

test("deduplicates an endpoint that is declared as both an API and an agent protocol", () => {
  const url = "https://example.com/mcp";
  expect(discoveryEndpoints({
    apis: [null, { type: "mcp", url }],
    agent: { protocols: [false, { type: "MCP", endpoint: url }] },
  })).toEqual([{ type: "mcp", url, description: "", role: "API and agent" }]);
});

test("reads an SSE initialize response without waiting for the stream to close, then lists advertised MCP tools", async () => {
  const calls: string[] = [];
  const cancel = vi.fn();
  vi.stubGlobal("fetch", vi.fn(async (_url: URL, request: RequestInit) => {
    const { method, id } = JSON.parse(String(request.body));
    const headers = new Headers(request.headers);
    calls.push(method);
    expect(request.credentials).toBe("omit");
    expect(request.redirect).toBe("error");
    if (method === "initialize") {
      const result = { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "Test server" } };
      const encoder = new TextEncoder();
      const payload = JSON.stringify({ jsonrpc: "2.0", id, result });
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode("event: message\r\ndata: " + payload));
          controller.enqueue(encoder.encode("\r\n\r\n"));
        },
        cancel,
      });
      return new Response(stream, { headers: { "Content-Type": "text/event-stream", "Mcp-Session-Id": "test-session" } });
    }
    expect(headers.get("Mcp-Session-Id")).toBe("test-session");
    expect(headers.get("MCP-Protocol-Version")).toBe("2025-06-18");
    if (method === "notifications/initialized") {
      expect(id).toBeUndefined();
      return new Response(null, { status: 202 });
    }
    return Response.json({ jsonrpc: "2.0", id, result: { tools: [{ name: "read_catalog" }] } });
  }));
  const read = await readMcp(new URL("https://example.com/mcp"), () => {});
  expect(calls).toEqual(["initialize", "notifications/initialized", "tools/list"]);
  expect(cancel).toHaveBeenCalledOnce();
  expect(read.tools?.result).toEqual({ tools: [{ name: "read_catalog" }] });
});
