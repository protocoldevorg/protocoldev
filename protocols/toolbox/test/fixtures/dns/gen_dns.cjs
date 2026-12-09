"use strict";

/**
 * Captures real DNS packets with the `dns-packet` package (MIT) and a public
 * resolver. The queries are encoded with `dns-packet`, the responses are the
 * bytes that the resolver sent, so the fixtures are the wire format that a
 * developer sees on the network.
 *
 *     npm install dns-packet@5.6.1
 *     node gen_dns.mjs
 */

const dgram = require("node:dgram");
const fs = require("node:fs");
const path = require("node:path");
const dnsPacket = require("dns-packet");

const RESOLVER = process.env.DNS_RESOLVER ?? "1.1.1.1";

function encodeQuery(name, type, { dnssec = true } = {}) {
  return dnsPacket.encode({
    type: "query",
    id: 0x1234,
    flags: dnsPacket.RECURSION_DESIRED,
    questions: [{ type, name }],
    additionals: dnssec
      ? [{ type: "OPT", name: ".", udpPayloadSize: 4096, flags: dnsPacket.DNSSEC_OK, rdata: [] }]
      : []
  });
}

function query(name, type, options) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket("udp4");
    const timer = setTimeout(() => {
      socket.close();
      reject(new Error(`The query for ${name} timed out`));
    }, 10000);
    socket.on("message", (message) => {
      clearTimeout(timer);
      socket.close();
      resolve(message);
    });
    socket.on("error", (error) => {
      clearTimeout(timer);
      socket.close();
      reject(error);
    });
    socket.send(encodeQuery(name, type, options), 53, RESOLVER, (error) => {
      if (error) {
        clearTimeout(timer);
        socket.close();
        reject(error);
      }
    });
  });
}

async function capture(file, name, type, options) {
  const message = await query(name, type, options);
  fs.writeFileSync(path.join(__dirname, file), message);
  const decoded = dnsPacket.decode(message);
  console.log(
    `${file}: ${message.length} bytes, ${(decoded.answers ?? []).length} answers, ` +
      `${(decoded.authority ?? []).length} authority, ${(decoded.additionals ?? []).length} additional`
  );
}

async function main() {
  fs.writeFileSync(path.join(__dirname, "query-a.bin"), encodeQuery("cloudflare.com", "A"));
  console.log("query-a.bin: the encoded query");
  await capture("response-a-dnssec.bin", "cloudflare.com", "A");
  await capture("response-mx-dnssec.bin", "gmail.com", "MX");
  await capture("response-ds-org.bin", "org", "DS");
  await capture("response-root-dnskey.bin", ".", "DNSKEY");
  await capture("response-nxdomain.bin", "does-not-exist.protocoldev.example", "A");
  await capture("response-plain-a.bin", "example.com", "A", { dnssec: false });
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
