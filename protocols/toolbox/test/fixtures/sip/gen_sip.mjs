#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of SIP.
 *
 * The messages come from the examples of RFC 3261, the session descriptions
 * from the examples of RFC 3264, the packets of RTP from the test vectors of
 * the package rtp-parser, and the reports of RTCP from the media stack of
 * werift. Every reading is taken a second time by an implementation that is
 * independent of the engine: sip.js for the messages, sdp-transform for the
 * session descriptions, rtp-parser and werift for the media.
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures.
 */

import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));

const { Parser } = require("sip.js/lib/core/messages/parser.js");
const sdpTransform = require("sdp-transform");
const { parseRtpPacket } = require("rtp-parser");
const werift = require("werift-rtp");

const logger = { warn() {}, error() {}, info() {}, debug() {}, trace() {} };

/** Reads the text of an RFC. */
async function readRfc(number) {
  const response = await fetch(`https://www.rfc-editor.org/rfc/rfc${number}.txt`);
  if (!response.ok) throw new Error(`The RFC ${number} could not be read: ${response.status}`);
  return response.text();
}

/**
 * Extracts the blocks of the examples of an RFC.
 *
 * The blocks start with a marker line, such as "F1 INVITE ...", and hold the
 * text of a message until the empty line. The continuation lines of the
 * folded headers are joined with the header that they continue.
 */
function extractBlocks(text, marker) {
  marker = /^\s*F\d+\s/u;
  const lines = text.split("\n").filter((line) => !/^Rosenberg/.test(line) && !/^RFC \d+/.test(line) && !/^\f/.test(line));
  const blocks = [];
  for (let index = 0; index < lines.length; index += 1) {
    if (!marker.test(lines[index])) continue;
    let cursor = index + 1;
    while (cursor < lines.length && lines[cursor].trim() === "") cursor += 1;
    const start = cursor;
    while (cursor < lines.length && lines[cursor].trim() !== "") cursor += 1;
    const raw = lines.slice(start, cursor);
    const base = raw.length ? (raw[0].match(/^[ \t]*/u)?.[0].length ?? 0) : 0;
    const unfolded = [];
    for (const line of raw) {
      const indentation = line.match(/^[ \t]*/u)?.[0].length ?? 0;
      if (indentation > base && unfolded.length) {
        unfolded[unfolded.length - 1] += line.slice(base).trim();
        continue;
      }
      unfolded.push(line.slice(base).replace(/[ \t]+$/u, ""));
    }
    blocks.push({ label: lines[index].trim(), text: `${unfolded.join("\r\n")}\r\n\r\n` });
  }
  return blocks;
}

/** Reads the block of an example that starts with a given line. */
function extractExample(text, start) {
  const index = text.indexOf(start);
  if (index < 0) throw new Error(`The example "${start}" was not found.`);
  const lineStart = text.lastIndexOf("\n", index) + 1;
  const rest = text.slice(lineStart);
  const lines = rest.split("\n");
  const collected = [];
  for (const line of lines) {
    if (/^Rosenberg/.test(line) || /^RFC \d+/.test(line) || /^\f/.test(line)) continue;
    if (line.trim() === "") {
      if (collected.length) break;
      continue;
    }
    // The lines that stand further to the right continue the line above.
    if (/^[ \t]/.test(line) && collected.length) {
      collected[collected.length - 1] += ` ${line.trim()}`;
      continue;
    }
    collected.push(line.trim());
  }
  return collected.join("\r\n");
}

/** Reads the session description of an example of RFC 3264. */
function extractSdp(text, firstLine) {
  const lines = text.split("\n");
  const start = lines.findIndex((line) => line.trim() === firstLine);
  if (start < 0) throw new Error(`The example "${firstLine}" was not found.`);
  const collected = [];
  for (const line of lines.slice(start)) {
    if (/^Rosenberg/.test(line) || /^RFC \d+/.test(line) || /^\f/.test(line)) continue;
    if (line.trim() === "") {
      if (collected.length) break;
      continue;
    }
    collected.push(line.trim());
  }
  return collected.join("\r\n");
}

/** Reads the reading of a message by sip.js. */
function readWithSipJs(text) {
  const message = Parser.parseMessage(text, logger);
  return {
    method: message.method,
    statusCode: message.statusCode,
    requestUri: message.ruri ? message.ruri.toString() : undefined,
    branch: message.viaBranch,
    callId: message.callId,
    cseq: message.getHeader("CSeq"),
    cseqNumber: message.cseq,
    contentType: message.getHeader("Content-Type"),
    contentLength: message.getHeader("Content-Length"),
    bodyLength: message.body ? message.body.length : 0,
    from: message.from ? { uri: message.from.uri.toString(), tag: message.from.tag, displayName: message.from.displayName } : undefined,
    to: message.to ? { uri: message.to.uri.toString(), tag: message.to.tag, displayName: message.to.displayName } : undefined,
    headerNames: Object.keys(message.headers)
  };
}

/**
 * Builds a message that carries the credentials of the digest.
 *
 * The digest is computed with the algorithm of RFC 2617, with the library of
 * hashes of Node, so that the engine is checked against a second
 * implementation of the algorithm.
 */
function buildDigest() {
  const md5hex = (text) => createHash("md5").update(text).digest("hex");
  const username = "alice";
  const realm = "atlanta.com";
  const password = "secret";
  const nonce = "f84f1cec41e6cbe5aea9c8e88d359";
  const cnonce = "0a4f113b";
  const nc = "00000001";
  const uri = "sip:biloxi.com";
  const method = "INVITE";
  const ha1 = md5hex(`${username}:${realm}:${password}`);
  const ha2 = md5hex(`${method}:${uri}`);
  const response = md5hex(`${ha1}:${nonce}:${nc}:${cnonce}:auth:${ha2}`);
  const header = `Authorization: Digest username="${username}", realm="${realm}", nonce="${nonce}", uri="${uri}", response="${response}", opaque="", cnonce="${cnonce}", qop=auth, nc=${nc}`;
  const message = [
    "INVITE sip:bob@biloxi.com SIP/2.0",
    "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds",
    "Max-Forwards: 70",
    "To: Bob <sip:bob@biloxi.com>",
    "From: Alice <sip:alice@atlanta.com>;tag=1928301774",
    "Call-ID: a84b4c76e66710",
    "CSeq: 314159 INVITE",
    header,
    "Content-Length: 0",
    "",
    ""
  ].join("\r\n");
  return { message, header, response, password, username, realm, nonce };
}

async function main() {
  const rfc3261 = await readRfc(3261);
  const rfc3264 = await readRfc(3264);

  const sessionSetup = extractBlocks(
    rfc3261.slice(rfc3261.indexOf("24.2 Session Setup"), rfc3261.indexOf("24.3", rfc3261.indexOf("24.2 Session Setup"))),
    /^F\d+\s/
  );
  const registration = extractBlocks(
    rfc3261.slice(rfc3261.indexOf("24.1 Registration"), rfc3261.indexOf("24.2 Session Setup")),
    /^F\d+\s/
  );

  const authorization = extractExample(rfc3261, "Authorization: Digest username=\"Alice\", realm=\"atlanta.com\",");
  const challenge = extractExample(rfc3261, "WWW-Authenticate: Digest realm=\"atlanta.com\",");

  const capabilities = extractSdp(rfc3264, "v=0");
  const offer = extractSdp(rfc3264.slice(rfc3264.indexOf("v=0", rfc3264.indexOf("caller, Alice"))), "v=0");
  const answer = extractSdp(rfc3264.slice(rfc3264.indexOf("v=0", rfc3264.indexOf("The callee, Bob"))), "v=0");

  const messages = [];
  for (const block of registration) {
    messages.push({ label: block.label, section: "registration", text: block.text, reference: readWithSipJs(block.text) });
  }
  for (const block of sessionSetup) {
    let reference;
    try {
      reference = readWithSipJs(block.text);
    } catch (error) {
      throw new Error(`The block "${block.label}" could not be read: ${error?.message}\n${block.text}`);
    }
    messages.push({ label: block.label, section: "session-setup", text: block.text, reference });
  }

  const digestChallengeMessage = [
    "SIP/2.0 401 Unauthorized",
    "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds",
    "To: Bob <sip:bob@biloxi.com>;tag=1",
    "From: Alice <sip:alice@atlanta.com>;tag=1928301774",
    "Call-ID: a84b4c76e66710",
    "CSeq: 314159 INVITE",
    challenge,
    "Content-Length: 0",
    "",
    ""
  ].join("\r\n");
  const digestCredentialsMessage = [
    "INVITE sip:bob@biloxi.com SIP/2.0",
    "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds",
    "Max-Forwards: 70",
    "To: Bob <sip:bob@biloxi.com>",
    "From: Alice <sip:alice@atlanta.com>;tag=1928301774",
    "Call-ID: a84b4c76e66710",
    "CSeq: 314159 INVITE",
    authorization,
    "Content-Length: 0",
    "",
    ""
  ].join("\r\n");
  const digestChallenge = {
    label: "WWW-Authenticate of RFC 3261 section 20.44",
    section: "digest",
    text: digestChallengeMessage,
    reference: readWithSipJs(digestChallengeMessage)
  };
  const digestCredentials = {
    label: "Authorization of RFC 3261 section 20.7",
    section: "digest",
    text: digestCredentialsMessage,
    reference: readWithSipJs(digestCredentialsMessage)
  };

  const digest = buildDigest();

  const sessionDescriptions = [];
  for (const [name, text] of [["offer", offer], ["answer", answer], ["capabilities", capabilities]]) {
    const parsed = sdpTransform.parse(text);
    sessionDescriptions.push({
      name,
      text,
      reference: {
        session: { name: parsed.name, version: parsed.version, origin: parsed.origin },
        media: parsed.media.map((media) => ({
          type: media.type,
          port: media.port,
          protocol: media.protocol,
          payloads: Array.isArray(media.payloads)
            ? media.payloads
            : typeof media.payloads === "string"
              ? media.payloads.split(" ").map(Number)
              : [media.payloads],
          rtp: media.rtp ?? [],
          fmtp: media.fmtp,
          direction: media.direction ?? null,
          attributes: media.attributes ?? []
        }))
      }
    });
  }

  const rtpVectors = [];
  const vectorFiles = ["pcmu", "pcma", "h264", "dynamic"];
  for (const name of vectorFiles) {
    const url = `https://raw.githubusercontent.com/fleg/rtp-parser/master/test/fixtures/${name}.js`;
    const response = await fetch(url);
    if (!response.ok) throw new Error(`The vector ${name} could not be read: ${response.status}`);
    const source = await response.text();
    const chunks = [...source.matchAll(/'([0-9a-f]+)'/g)].map((match) => match[1]);
    const hex = chunks.join("");
    const parsed = parseRtpPacket(Buffer.from(hex, "hex"));
    const expected = source.slice(source.indexOf("exports.parsed"));
    const expectedSequence = Number(expected.match(/sequenceNumber:\s*(\d+)/u)?.[1]);
    const expectedTimestamp = Number(expected.match(/timestamp:\s*(\d+)/u)?.[1]);
    const ssrcHex = expected.match(/ssrc:\s*0x([0-9a-f]+)/u)?.[1];
    const expectedSsrc = ssrcHex ? Number.parseInt(ssrcHex, 16) : Number(expected.match(/ssrc:\s*(\d+)/u)?.[1]);
    const expectedPayloadType = Number(expected.match(/payloadType:\s*(\d+)/u)?.[1]);
    const expectedMarker = Number(expected.match(/marker:\s*(\d+)/u)?.[1]);
    rtpVectors.push({
      name,
      hex: hex.toUpperCase(),
      reference: {
        version: parsed.version,
        payloadType: parsed.payloadType,
        sequenceNumber: parsed.sequenceNumber,
        timestamp: parsed.timestamp,
        ssrc: parsed.ssrc,
        marker: parsed.marker,
        expectedSequence,
        expectedTimestamp,
        expectedSsrc,
        expectedPayloadType,
        expectedMarker
      }
    });
  }

  const senderReport = new werift.RtcpSrPacket({});
  senderReport.ssrc = 0x11223344;
  const senderInfo = new werift.RtcpSenderInfo();
  senderInfo.ntpTimestamp = 0x1122334455667788n;
  senderInfo.rtpTimestamp = 123456;
  senderInfo.packetCount = 42;
  senderInfo.octetCount = 4321;
  senderReport.senderInfo = senderInfo;
  const senderReportBytes = Buffer.from(senderReport.serialize());
  const parsedReport = werift.RtcpPacketConverter.deSerialize(senderReportBytes)[0];

  const receiverReport = new werift.RtcpRrPacket({});
  receiverReport.ssrc = 0x55667788;
  const receiverInfo = new werift.RtcpReceiverInfo();
  receiverInfo.ssrc = 0x11223344;
  receiverInfo.fractionLost = 0;
  receiverInfo.packetsLost = 0;
  receiverInfo.highestSequence = 59149;
  receiverInfo.jitter = 12;
  receiverInfo.lastSr = 0x11223344;
  receiverInfo.dlsr = 160;
  receiverReport.reports = [receiverInfo];
  const receiverReportBytes = Buffer.from(receiverReport.serialize());
  const parsedReceiver = werift.RtcpPacketConverter.deSerialize(receiverReportBytes)[0];

  const fixtures = {
    messages: [...messages, digestChallenge, digestCredentials],
    digest: {
      challenge: digestChallengeMessage,
      challengeHeader: challenge,
      credentialsHeader: authorization,
      credentials: digest.message,
      header: digest.header,
      response: digest.response,
      password: digest.password,
      username: digest.username,
      realm: digest.realm,
      nonce: digest.nonce
    },
    sessionDescriptions,
    rtp: rtpVectors,
    rtcp: {
      senderReport: {
        hex: senderReportBytes.toString("hex").toUpperCase(),
        reference: {
          type: parsedReport.type,
          ssrc: parsedReport.ssrc,
          ntpTimestamp: parsedReport.senderInfo.ntpTimestamp.toString(),
          rtpTimestamp: parsedReport.senderInfo.rtpTimestamp,
          packetCount: parsedReport.senderInfo.packetCount,
          octetCount: parsedReport.senderInfo.octetCount
        }
      },
      receiverReport: {
        hex: receiverReportBytes.toString("hex").toUpperCase(),
        reference: {
          type: parsedReceiver.type,
          ssrc: parsedReceiver.ssrc,
          reportSsrc: parsedReceiver.reports[0].ssrc,
          highestSequence: parsedReceiver.reports[0].highestSequence,
          jitter: parsedReceiver.reports[0].jitter,
          delaySinceLastSenderReport: parsedReceiver.reports[0].dlsr
        }
      }
    }
  };

  const expectations = {
    sessionSetupMessages: 14,
    registrationMessages: 2,
    callId: "a84b4c76e66710",
    branches: 3,
    participants: ["alice", "bob"],
    sessionDescriptions: 3,
    rtpVectors: 4,
    senderReportType: 200,
    receiverReportType: 201,
    senderReportPacketCount: 42,
    senderReportOctetCount: 4321,
    receiverReportJitter: 12
  };

  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`, "utf8");
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
  process.stdout.write(`Wrote ${fixtures.messages.length} messages, ${fixtures.sessionDescriptions.length} descriptions and ${fixtures.rtp.length} packets.\n`);
}

main().catch((error) => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
