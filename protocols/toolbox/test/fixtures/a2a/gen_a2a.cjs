// Generates the A2A fixtures of the inspector.
//
// The Agent Card is signed with the @a2a-js/sdk package (Apache-2.0), the
// reference JavaScript SDK of the protocol. The signature uses the JCS
// canonicalization of section 8.4.1 of the specification, so the fixture is
// the output of a real implementation.
//
// Run the script in a directory that holds the package:
//
//   npm install @a2a-js/sdk@1.3.0 jose@6.3.1
//   node gen_a2a.cjs

const { writeFileSync } = require("node:fs");
const { join } = require("node:path");

async function load() {
  try {
    const { createRequire } = require("node:module");
    const path = require("node:path");
    const url = require("node:url");
    const localRequire = createRequire(join(__dirname, "package.json"));
    const entry = localRequire.resolve("@a2a-js/sdk");
    const sdk = await import(url.pathToFileURL(entry).href);
    const jose = await import("jose");
    return { sdk, jose };
  } catch {
    console.log("The @a2a-js/sdk package is not installed, the fixtures are not generated.");
    process.exit(1);
  }
}

/** The sample Agent Card of section 8.5 of the specification. */
function sampleCard() {
  return {
    name: "GeoSpatial Route Planner Agent",
    description:
      "Provides advanced route planning, traffic analysis, and custom map generation services. This agent can calculate optimal routes, estimate travel times considering real-time traffic, and create personalized maps with points of interest.",
    supportedInterfaces: [
      { url: "https://georoute-agent.example.com/a2a/v1", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
      { url: "https://georoute-agent.example.com/a2a/grpc", protocolBinding: "GRPC", protocolVersion: "1.0" },
      { url: "https://georoute-agent.example.com/a2a/json", protocolBinding: "HTTP+JSON", protocolVersion: "1.0" }
    ],
    provider: {
      organization: "Example Geo Services Inc.",
      url: "https://www.examplegeoservices.com"
    },
    iconUrl: "https://georoute-agent.example.com/icon.png",
    version: "1.2.0",
    documentationUrl: "https://docs.examplegeoservices.com/georoute-agent/api",
    capabilities: {
      streaming: true,
      pushNotifications: true,
      extendedAgentCard: true
    },
    securitySchemes: {
      google: {
        openIdConnectSecurityScheme: {
          openIdConnectUrl: "https://accounts.google.com/.well-known/openid-configuration"
        }
      }
    },
    securityRequirements: [{ schemes: { google: { list: ["openid", "profile", "email"] } } }],
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json", "image/png"],
    skills: [
      {
        id: "route-optimizer-traffic",
        name: "Traffic-Aware Route Optimizer",
        description:
          "Calculates the optimal driving route between two or more locations, taking into account real-time traffic conditions, road closures, and user preferences (e.g., avoid tolls, prefer highways).",
        tags: ["maps", "routing", "navigation", "directions", "traffic"],
        examples: [
          "Plan a route from '1600 Amphitheatre Parkway, Mountain View, CA' to 'San Francisco International Airport' avoiding tolls.",
          '{"origin": {"lat": 37.422, "lng": -122.084}, "destination": {"lat": 37.7749, "lng": -122.4194}, "preferences": ["avoid_ferries"]}'
        ]
      }
    ]
  };
}

/** The trace of a task that asks the client for more input. */
function multiTurnTrace() {
  return {
    events: [
      {
        task: {
          id: "task-uuid",
          contextId: "context-uuid",
          status: { state: "TASK_STATE_SUBMITTED" }
        }
      },
      { statusUpdate: { taskId: "task-uuid", contextId: "context-uuid", status: { state: "TASK_STATE_WORKING" } } },
      {
        statusUpdate: {
          taskId: "task-uuid",
          contextId: "context-uuid",
          status: {
            state: "TASK_STATE_INPUT_REQUIRED",
            message: {
              messageId: "msg-agent-1",
              role: "ROLE_AGENT",
              parts: [{ text: "I need more details. Where would you like to fly from and to?" }]
            }
          }
        }
      },
      { statusUpdate: { taskId: "task-uuid", contextId: "context-uuid", status: { state: "TASK_STATE_WORKING" } } },
      { statusUpdate: { taskId: "task-uuid", contextId: "context-uuid", status: { state: "TASK_STATE_COMPLETED" } } }
    ]
  };
}

/** The trace of a task that is canceled after it reached a terminal state. */
function illegalTrace() {
  return {
    events: [
      { task: { id: "task-uuid", status: { state: "TASK_STATE_COMPLETED" } } },
      { statusUpdate: { taskId: "task-uuid", status: { state: "TASK_STATE_WORKING" } } }
    ]
  };
}

async function main() {
  const { sdk, jose } = await load();

  const card = sampleCard();
  const { publicKey, privateKey } = await jose.generateKeyPair("ES256", { extractable: true });
  const jwk = await jose.exportJWK(publicKey);
  jwk.kid = "key-1";
  jwk.alg = "ES256";
  jwk.use = "sig";

  const signer = sdk.generateAgentCardSignature(privateKey, { alg: "ES256", kid: "key-1", typ: "JOSE" });
  const signedCard = await signer(card);

  const fixtures = {
    "signed-card": {
      description: "The sample Agent Card of the specification with the signature of the reference SDK.",
      card: signedCard,
      publicKey: jwk
    },
    "unsigned-card": {
      description: "The sample Agent Card of the specification without a signature.",
      card
    },
    "invalid-card": {
      description: "An Agent Card that misses the required fields and uses an unknown security scheme.",
      card: {
        name: "",
        description: "An agent card with errors.",
        supportedInterfaces: [{ url: "not a url", protocolBinding: "JSONRPC" }],
        version: "1.0.0",
        capabilities: {},
        defaultInputModes: [],
        defaultOutputModes: [],
        securityRequirements: [{ schemes: { missing: { list: ["scope"] } } }],
        skills: [
          { id: "duplicate", name: "First", description: "A skill.", tags: [] },
          { id: "duplicate", name: "Second", description: "A skill.", tags: ["tag"] }
        ]
      }
    },
    "multi-turn-trace": {
      description: "The trace of a task that asks the client for more input.",
      trace: multiTurnTrace()
    },
    "illegal-trace": {
      description: "The trace of a task that leaves a terminal state.",
      trace: illegalTrace()
    }
  };

  writeFileSync(join(__dirname, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`);

  // The cross check with the verification of the SDK.
  const verifier = sdk.verifyAgentCardSignature(async () => jwk);
  let verified = false;
  try {
    await verifier(signedCard);
    verified = true;
  } catch {
    verified = false;
  }

  const expectations = {
    signedCardVerifies: verified,
    canonicalPayload: sdk.canonicalizeAgentCard(signedCard),
    taskStates: {
      submitted: sdk.taskStateFromJSON("TASK_STATE_SUBMITTED"),
      working: sdk.taskStateFromJSON("TASK_STATE_WORKING"),
      completed: sdk.taskStateFromJSON("TASK_STATE_COMPLETED"),
      inputRequired: sdk.taskStateFromJSON("TASK_STATE_INPUT_REQUIRED"),
      authRequired: sdk.taskStateFromJSON("TASK_STATE_AUTH_REQUIRED")
    }
  };

  writeFileSync(join(__dirname, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`);

  console.log(`fixtures.json written with ${Object.keys(fixtures).length} entries`);
  console.log(`the signature of the card verifies: ${verified}`);
}

main();
