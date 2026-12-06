import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { advertisedBrowserInterfaces, applyTaskToRequestParams, buildHttpJsonCall, discoveryUrl, extractTasks, interfaceBinding, parseSseBlock, requestTemplate, validateAgentCard } from "../src/protocol/workbench.ts";

const cardPath = fileURLToPath(new URL("./fixtures/agent-card-example.json", import.meta.url));
const card = JSON.parse(await readFile(cardPath, "utf8")) as Record<string, unknown>;

test("accepts the official v1.0.1 Agent Card example shape and selects its browser interfaces", () => {
  const result = validateAgentCard(card);
  assert.deepEqual(result.findings, []);
  assert.equal(advertisedBrowserInterfaces(result.card!).length, 1);
});

test("selects only supported JSON-RPC and HTTP+JSON interfaces", () => {
  const interfaces = advertisedBrowserInterfaces({ supportedInterfaces: [
    { url: "https://agent.example/grpc", protocolBinding: "GRPC", protocolVersion: "1.0" },
    { url: "https://agent.example/rpc", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
    { url: "https://agent.example/api", protocolBinding: "HTTP+JSON", protocolVersion: "1.0" },
  ] });
  assert.equal(interfaces.length, 2);
  assert.equal(interfaceBinding(interfaces[0]), "JSONRPC");
  assert.equal(interfaceBinding(interfaces[1]), "HTTP+JSON");
});

test("reports missing required Agent Card fields", () => {
  const result = validateAgentCard({ name: "Incomplete" });
  assert.ok(result.findings.some((item) => item.includes("supportedInterfaces")));
  assert.ok(result.findings.some((item) => item.includes("defaultInputModes")));
});

test("discovers at the v1.0.1 well-known Agent Card URI and blocks insecure remote origins", () => {
  assert.equal(discoveryUrl("https://agent.example"), "https://agent.example/.well-known/agent-card.json");
  assert.equal(discoveryUrl("http://localhost:9999"), "http://localhost:9999/.well-known/agent-card.json");
  assert.throws(() => discoveryUrl("http://agent.example"), /HTTPS/);
});

test("method templates are editable JSON-RPC requests with v1.0.1 push method names", () => {
  const request = JSON.parse(requestTemplate("ListTaskPushNotificationConfigs"));
  assert.equal(request.jsonrpc, "2.0");
  assert.equal(request.method, "ListTaskPushNotificationConfigs");
  assert.equal(request.params.taskId, "task-id");
});

test("parses multi-line SSE data and ignores comments", () => {
  assert.deepEqual(parseSseBlock(": heartbeat\nevent: message\nid: 7\ndata: {\ndata: \"ok\"\n"), {
    event: "message", id: "7", data: "{\n\"ok\"", raw: ": heartbeat\nevent: message\nid: 7\ndata: {\ndata: \"ok\"\n",
  });
});

test("extracts tasks from JSON-RPC task results", () => {
  const tasks = extractTasks({ jsonrpc: "2.0", result: { task: { id: "t-1", status: { state: "TASK_STATE_WORKING" } } } });
  assert.equal(tasks[0]?.id, "t-1");
});

test("inserts a selected task into method-specific request fields", () => {
  const task = { id: "task-123", contextId: "context-456" };
  assert.deepEqual(applyTaskToRequestParams("GetTask", {}, task), { id: "task-123" });
  assert.deepEqual(applyTaskToRequestParams("ListTasks", { pageSize: 10 }, task), { pageSize: 10, contextId: "context-456" });
  assert.deepEqual(applyTaskToRequestParams("ListTasks", { pageSize: 10 }, { id: "task-123" }), { pageSize: 10 });
  assert.deepEqual(applyTaskToRequestParams("CreateTaskPushNotificationConfig", {}, task), { taskId: "task-123" });
  assert.throws(() => applyTaskToRequestParams("GetTask", {}, {}), /task ID/u);
});

test("builds A2A HTTP+JSON routes and keeps query fields in the URL", () => {
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "SendMessage", { message: { messageId: "m-1" } }), {
    url: "https://agent.example/api/message:send", method: "POST", body: JSON.stringify({ message: { messageId: "m-1" } }, null, 2),
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "ListTasks", { pageSize: 20, includeArtifacts: true, tenant: "tenant-a" }), {
    url: "https://agent.example/api/tasks?pageSize=20&includeArtifacts=true&tenant=tenant-a", method: "GET",
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "GetTask", { id: "task/a", historyLength: 10 }), {
    url: "https://agent.example/api/tasks/task%2Fa?historyLength=10", method: "GET",
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "DeleteTaskPushNotificationConfig", { taskId: "task-1", id: "config-1" }), {
    url: "https://agent.example/api/tasks/task-1/pushNotificationConfigs/config-1", method: "DELETE",
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "SendStreamingMessage", { message: {} }), {
    url: "https://agent.example/api/message:stream", method: "POST", body: JSON.stringify({ message: {} }, null, 2),
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "CancelTask", { id: "task-1", metadata: { reason: "test" } }), {
    url: "https://agent.example/api/tasks/task-1:cancel", method: "POST", body: JSON.stringify({ metadata: { reason: "test" } }, null, 2),
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "SubscribeToTask", { id: "task-1", tenant: "tenant-a" }), {
    url: "https://agent.example/api/tasks/task-1:subscribe", method: "POST", body: JSON.stringify({ tenant: "tenant-a" }, null, 2),
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "CreateTaskPushNotificationConfig", { taskId: "task-1", config: { url: "https://receiver.example/hook" } }), {
    url: "https://agent.example/api/tasks/task-1/pushNotificationConfigs", method: "POST", body: JSON.stringify({ url: "https://receiver.example/hook" }, null, 2),
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "GetTaskPushNotificationConfig", { taskId: "task-1", id: "config-1", tenant: "tenant-a" }), {
    url: "https://agent.example/api/tasks/task-1/pushNotificationConfigs/config-1?tenant=tenant-a", method: "GET",
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "ListTaskPushNotificationConfigs", { taskId: "task-1", pageSize: 10 }), {
    url: "https://agent.example/api/tasks/task-1/pushNotificationConfigs?pageSize=10", method: "GET",
  });
  assert.deepEqual(buildHttpJsonCall("https://agent.example/api", "GetExtendedAgentCard", { tenant: "tenant-a" }), {
    url: "https://agent.example/api/extendedAgentCard?tenant=tenant-a", method: "GET",
  });
  assert.throws(() => buildHttpJsonCall("https://agent.example/api", "GetTask", {}), /id is required/u);
});
