#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of the messages of OCPP.
 *
 * Two kinds of fixture come out of this script:
 *
 *  - The messages that the reference implementation uses in its own tests.
 *    The suite of tests of the package typed-ocpp (MIT) holds real messages
 *    of the protocol, some of them valid and some of them broken on purpose.
 *    The script reads the files of the suite with the parser of TypeScript,
 *    takes the messages out of them, and keeps them.
 *
 *  - A session of charging, whose messages are built from the schemas of the
 *    protocol and are then checked by the reference implementation, so that
 *    every message of the session is one that a charge point may send.
 *
 * Every message is stored as the frame that travels on the wire: two bytes
 * of length, then the JSON of the message.
 */

import { readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));

const SOURCE = "https://raw.githubusercontent.com/jacoscaz/typed-ocpp/master";

/** The files of the suite of tests of the reference implementation. */
const SUITES = [
  { version: "1.6", file: "src/ocpp16/call.test.ts", name: "ocpp16-call" },
  { version: "1.6", file: "src/ocpp16/callresult.test.ts", name: "ocpp16-result" },
  { version: "2.0.1", file: "src/ocpp20/call.test.ts", name: "ocpp20-call" },
  { version: "2.0.1", file: "src/ocpp20/callresult.test.ts", name: "ocpp20-result" }
];

/** The names of the actions of the protocol, for the reference of the files. */
const ACTIONS = new Set();

/** Reads the value of a node of TypeScript, when it is a constant. */
function valueOf(node, context) {
  if (ts.isNumericLiteral(node)) return Number(node.text);
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (node.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (node.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (ts.isPropertyAccessExpression(node)) {
    const name = node.name.getText();
    const owner = node.expression.getText();
    if (owner.endsWith("MessageType")) {
      if (name === "CALL") return 2;
      if (name === "CALLRESULT") return 3;
      if (name === "CALLERROR") return 4;
    }
    if (owner.endsWith("Action")) return name;
    return undefined;
  }
  if (ts.isArrayLiteralExpression(node)) {
    const list = [];
    for (const element of node.elements) {
      const value = valueOf(element, context);
      if (value === undefined) return undefined;
      list.push(value);
    }
    return list;
  }
  if (ts.isObjectLiteralExpression(node)) {
    const object = {};
    for (const property of node.properties) {
      if (!ts.isPropertyAssignment(property) || !property.name) return undefined;
      const key = property.name.getText().replace(/^['"]|['"]$/gu, "");
      const value = valueOf(property.initializer, context);
      if (value === undefined) return undefined;
      object[key] = value;
    }
    return object;
  }
  return undefined;
}

/** Takes the messages out of a file of TypeScript. */
function messagesOf(text) {
  const file = ts.createSourceFile("suite.ts", text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const found = [];
  const visit = (node) => {
    if (ts.isArrayLiteralExpression(node) && node.elements.length >= 3) {
      const value = valueOf(node, null);
      if (Array.isArray(value) && [2, 3, 4].includes(Number(value[0])) && typeof value[1] === "string") {
        found.push(value);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}

/** Builds a value that follows the schema of a property. */
function exampleOf(schema, name, depth = 0) {
  if (!schema || depth > 3) return undefined;
  if (schema.enum?.length) return schema.enum[0];
  const type = schema.type ?? (schema.properties ? "object" : undefined);
  if (type === "integer" || type === "number") {
    if (/connectorid/iu.test(name)) return 1;
    if (/transactionid/iu.test(name)) return 1705987302;
    if (/id$/iu.test(name)) return 1;
    if (/interval/iu.test(name)) return 300;
    if (/meter/iu.test(name)) return 1000;
    return 1;
  }
  if (type === "boolean") return true;
  if (type === "array") {
    const item = exampleOf(schema.items, name, depth + 1);
    return item === undefined ? [] : [item];
  }
  if (type === "object" || schema.properties) {
    const object = {};
    for (const key of schema.required ?? []) {
      const value = exampleOf(schema.properties?.[key], key, depth + 1);
      if (value !== undefined) object[key] = value;
    }
    return object;
  }
  if (type === "string") {
    if (/timestamp/iu.test(name) || /time$/iu.test(name)) return "2026-01-01T00:00:00.000Z";
    if (/idtag/iu.test(name)) return "DE12345678";
    if (/reason/iu.test(name)) return undefined;
    return "ACME";
  }
  return undefined;
}

/** Builds a request and its answer from the schemas of the reference. */
function buildPair(lib, action, version) {
  const requestSchema = lib.schemas[`${action}Request`];
  const responseSchema = lib.schemas[`${action}Response`];
  if (!requestSchema) return undefined;
  const request = exampleOf(requestSchema, action);
  if (!request) return undefined;
  const response = responseSchema ? exampleOf(responseSchema, action) : {};
  return { request, response: response ?? {} };
}

/** The bytes of a frame of the protocol. */
function frameOf(message) {
  const json = JSON.stringify(message);
  const bytes = Buffer.from(json, "utf8");
  const frame = Buffer.alloc(2 + bytes.length);
  frame.writeUInt16BE(bytes.length, 0);
  bytes.copy(frame, 2);
  return frame;
}

async function main() {
  const { OCPP16, OCPP20 } = await import("typed-ocpp");
  const libs = {
    "1.6": { lib: OCPP16, validate: OCPP16.validate },
    "2.0.1": { lib: OCPP20, validate: OCPP20.validate }
  };

  const messages = [];
  for (const suite of SUITES) {
    const response = await fetch(`${SOURCE}/${suite.file}`);
    if (!response.ok) throw new Error(`The file ${suite.file} could not be read: ${response.status}`);
    const text = await response.text();
    await writeFile(resolve(here, `${suite.name}.suite.ts.txt`), text, "utf8");
    let index = 0;
    for (const message of messagesOf(text)) {
      const action = typeof message[2] === "string" ? message[2] : "";
      if (action) ACTIONS.add(action);
      const { validate } = libs[suite.version];
      const valid = validate(message);
      const errors = [...(validate.errors ?? [])];
      messages.push({
        name: `${suite.name}-${index}`,
        version: suite.version,
        source: suite.file,
        action,
        kind: message[0] === 2 ? "call" : message[0] === 3 ? "callResult" : "callError",
        valid,
        errors: valid ? [] : [...errors],
        message,
        frame: frameOf(message).toString("base64")
      });
      index += 1;
    }
  }

  // The session of charging, built from the schemas and checked by the
  // reference implementation.
  const session = [];
  const steps = [
    ["BootNotification", "boot"],
    ["Heartbeat", "heartbeat"],
    ["Authorize", "authorize"],
    ["StartTransaction", "start"],
    ["MeterValues", "meter"],
    ["StopTransaction", "stop"]
  ];
  let number = 1;
  for (const [action] of steps) {
    const pair = buildPair(libs["1.6"].lib, action, "1.6");
    if (!pair) continue;
    const request = [2, `session-${number}`, action, pair.request];
    const answer = [3, `session-${number}`, pair.response];
    session.push({ frame: frameOf(request).toString("base64"), message: request });
    session.push({ frame: frameOf(answer).toString("base64"), message: answer });
    number += 1;
  }
  const sessionValid = session.every((entry) => libs["1.6"].validate(entry.message));
  if (!sessionValid) throw new Error("The session that was built does not follow the protocol.");

  const fixtures = { messages, session };
  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`, "utf8");
  const expectations = {
    messages: messages.length,
    validMessages: messages.filter((message) => message.valid).length,
    brokenMessages: messages.filter((message) => !message.valid).length,
    sessionMessages: session.length,
    actions: [...ACTIONS].sort()
  };
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
  process.stdout.write(
    `Wrote ${messages.length} messages and a session of ${session.length} messages.\n`
  );
}

main().catch((error) => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
