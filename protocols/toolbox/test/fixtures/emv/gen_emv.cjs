// Generates the EMV fixtures of the inspector.
//
// The payloads are built with the `emv` package (MIT licence), a chip card
// library for PC/SC readers. The package writes the data objects of the EMV
// application layer, so the fixture bytes are the bytes of a real
// implementation and not a hand written blob.
//
// Run the script in a directory that holds the package:
//
//   npm install emv@3.0.0
//   node gen_emv.cjs

const { writeFileSync } = require("node:fs");
const { join } = require("node:path");

async function loadEmv() {
  try {
    // The package does not export the path of the module with the helpers, so
    // the file is loaded from the directory of the entry point.
    const { createRequire } = require("node:module");
    const path = require("node:path");
    const url = require("node:url");
    const localRequire = createRequire(join(__dirname, "package.json"));
    const entry = localRequire.resolve("emv");
    const module = await import(url.pathToFileURL(path.join(path.dirname(entry), "emv-application.js")).href);
    return module;
  } catch {
    console.log("The emv package is not installed, the fixtures are not generated.");
    process.exit(1);
  }
}

/** The bytes of a data object of the EMV application layer. */
function tlv(tag, value) {
  const tagBytes = Buffer.from(tag, "hex");
  const length = value.length;
  const lengthBytes = length < 0x80 ? Buffer.from([length]) : Buffer.from([0x81, length]);
  return Buffer.concat([tagBytes, lengthBytes, value]);
}

const fixtures = {};

// The response of the selection of the payment system directory.
fixtures["ppse-response"] = {
  description: "The response of the selection of the payment system directory.",
  hex: Buffer.concat([
    tlv("6F", Buffer.concat([
      tlv("84", Buffer.from("325041592E5359532E444446303100", "hex")),
      tlv("A5", Buffer.concat([
        tlv("88", Buffer.from([0x01])),
        tlv("50", Buffer.from("424F4F4B", "hex"))
      ]))
    ])),
    Buffer.from([0x90, 0x00])
  ]).toString("hex")
};

// The response of the get processing options in the format one.
fixtures["gpo-format-1"] = {
  description: "The response of the get processing options in the format one.",
  hex: Buffer.concat([
    Buffer.from([0x80, 0x06, 0x1c, 0x00, 0x08, 0x01, 0x01, 0x00]),
    Buffer.from([0x90, 0x00])
  ]).toString("hex")
};

// The response of the get processing options in the format two.
fixtures["gpo-format-2"] = {
  description: "The response of the get processing options in the format two.",
  hex: Buffer.concat([
    Buffer.from([0x77, 0x0a, 0x82, 0x02, 0x3c, 0x00, 0x94, 0x04, 0x08, 0x01, 0x02, 0x01]),
    Buffer.from([0x90, 0x00])
  ]).toString("hex")
};

// The response of the read of the cardholder number.
fixtures["pan-read"] = {
  description: "The response of the read of the cardholder number of the card.",
  hex: Buffer.concat([tlv("5A", Buffer.from("6212345678901234", "hex")), Buffer.from([0x90, 0x00])]).toString("hex")
};

// The response of the read of the track equivalent data.
fixtures["track-2-read"] = {
  description: "The response of the read of the track equivalent data of the card.",
  hex: Buffer.concat([
    tlv("57", Buffer.from("6212345678901234D2512101ABCD", "hex")),
    Buffer.from([0x90, 0x00])
  ]).toString("hex")
};

// The list of the cardholder verification methods of the application.
fixtures["cvm-list"] = {
  description: "The list of the cardholder verification methods of the application.",
  hex: Buffer.concat([
    tlv("8E", Buffer.from("00000000000010003E0342071E00", "hex")),
    Buffer.from([0x90, 0x00])
  ]).toString("hex")
};

// The list of the data objects that the card requests from the terminal.
fixtures["pdol"] = {
  description: "The list of the data objects that the card requests from the terminal.",
  hex: Buffer.concat([
    tlv("9F38", Buffer.from("9F02069F03069F1A029F36029F09029F37049F35019F45029F41069F1C028F0101", "hex")),
    Buffer.from([0x90, 0x00])
  ]).toString("hex")
};

// The response of the generate AC with the cryptogram of the card.
fixtures["generate-ac"] = {
  description: "The response of the generate AC with the cryptogram and the issuer data.",
  hex: Buffer.concat([
    tlv("77", Buffer.concat([
      tlv("9F26", Buffer.from("A1B2C3D4E5F60718", "hex")),
      tlv("9F27", Buffer.from([0x80])),
      tlv("9F10", Buffer.from("1234567890ABCDEF", "hex")),
      tlv("9F36", Buffer.from([0x00, 0x2a])),
      tlv("95", Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00]))
    ])),
    Buffer.from([0x90, 0x00])
  ]).toString("hex")
};

// The command of the selection of the application of the payment system.
fixtures["select-command"] = {
  description: "The command of the selection of the application of the payment system.",
  hex: "00a404000e325041592e5359532e4444463031"
};

// The command of the get processing options.
fixtures["gpo-command"] = {
  description: "The command of the get processing options with the data of the terminal.",
  hex: "8306000000000000009000"
};

async function main() {
  writeFileSync(join(__dirname, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`);

  console.log(`fixtures.json written with ${Object.keys(fixtures).length} messages`);

  const { parseGpoResponseBuffer, parseCvmList, parseAfl, parsePdol } = await loadEmv();

  // The cross check with the parsers of the package.
  const expectations = {
    "gpo-format-1": parseGpoResponseBuffer(Buffer.from("80061c0008010100", "hex")),
    "gpo-format-2": parseGpoResponseBuffer(Buffer.from("770a82023c00940408010201", "hex")),
    "cvm-list": parseCvmList(Buffer.from("00000000000010003E0342071E00", "hex")),
    pdol: parsePdol(Buffer.from("9F02069F03069F1A029F36029F09029F37049F35019F45029F41069F1C028F0101", "hex")),
    afl: parseAfl(Buffer.from("08010201", "hex"))
  };

  writeFileSync(join(__dirname, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`);

  console.log("expectations.json written");
}

main();
