"use strict";

/**
 * Generates the STUN fixtures of the WebRTC inspector with the `stun`
 * package (MIT), a STUN and TURN implementation.
 *
 *     npm install stun@2.1.0
 *     node gen_stun.cjs
 */

const fs = require("node:fs");
const path = require("node:path");
const stun = require("stun");

const constants = stun.constants;
const target = __dirname;

function write(name, message) {
  const buffer = Buffer.from(message.toBuffer());
  fs.writeFileSync(path.join(target, name), buffer.toString("hex"));
  console.log(`${name}: ${buffer.length} bytes`);
}

// A Binding request with the USERNAME, SOFTWARE, and FINGERPRINT attributes.
// The message type has to be set before the attributes, because the
// fingerprint and the message integrity cover the complete message.
const request = stun.createMessage();
request.setType(constants.STUN_BINDING_REQUEST);
request.addUsername("alice:alice");
request.addSoftware("ProtocolDev Fixture");
request.addFingerprint();
write("binding-request.hex", request);

// A Binding success response with an XOR-MAPPED-ADDRESS, a message integrity,
// and a fingerprint.
const response = stun.createMessage();
response.setType(constants.STUN_BINDING_RESPONSE);
response.addXorAddress("203.0.113.42", 54321);
response.addSoftware("ProtocolDev Fixture");
response.addMessageIntegrity("protocoldev-secret");
response.addFingerprint();
write("binding-response.hex", response);

// A Binding error response with the 401 code, a realm, and a nonce.
const error = stun.createMessage();
error.setType(constants.STUN_BINDING_ERROR_RESPONSE);
error.addError(constants.STUN_CODE_UNAUTHORIZED, constants.STUN_REASON_UNAUTHORIZED);
error.addRealm("example.org");
error.addNonce("nonce-2f7a1c");
error.addFingerprint();
write("binding-error.hex", error);
