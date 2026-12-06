# A2A Workbench

A browser based client for discovering and inspecting real A2A agents. The page fetches an Agent Card, lets the user choose an advertised browser-supported interface, sends requests directly to the agent, and displays HTTP results, SSE frames, and observed task state. It contains no local task simulator or synthetic network responses.

## Protocol scope

- **Specification:** [A2A Protocol Specification v1.0.1](https://a2a-protocol.org/v1.0.1/specification/).
- **Discovery:** `GET /.well-known/agent-card.json`, direct Agent Card JSON paste, required-field checks, interface selection for JSON-RPC and HTTP+JSON, skills/capability/security review.
- **Bindings:** A2A JSON-RPC 2.0 and HTTP+JSON over HTTP(S), wire version from the selected `AgentInterface.protocolVersion`, `A2A-Version` header, optional extension header, selected `tenant` applied to the request, and editable JSON templates for every v1.0.1 operation exposed in these bindings. HTTP+JSON requests are mapped to the standard REST paths and query parameters.
- **Responses:** actual HTTP status, browser-visible response headers, JSON body, SSE event frames, and task state collected from the endpoint response.
- **Push:** Push configuration methods can be sent as real JSON-RPC operations. ProtocolDev does not operate a callback receiver; configure a callback only when you own and secure the receiving service. There is no synthetic push validator.

This is an endpoint inspector, not an A2A conformance suite or SDK. The Agent Card checks are local required-field and shape checks, not full validation against the v1.0.1 Protocol Buffer/ProtoJSON definitions. Agent Card JWS signatures are displayed but not cryptographically verified. gRPC is not implemented. OAuth/OIDC credential acquisition is not implemented; credentials are supplied by the operator as request headers and kept in the current page memory. Do not use credentials you are not authorized to send to the selected endpoint.

## Browser and security behavior

Requests run from the user's browser to the explicitly selected endpoint. There is no ProtocolDev network relay, no server-side target fetch, and no persistent credential storage. Remote HTTP targets are refused; HTTPS is required except for localhost development. Redirects are rejected. The browser and target's CORS policy, TLS configuration, authentication rules, and network access restrictions still apply. A failed browser fetch may mean CORS blocked access to the response; it is not evidence that the agent itself returned an error.

Credentials are redacted from visible request/response traces. Response headers are limited to those the browser exposes, which may require the agent to send `Access-Control-Expose-Headers`. Request and stream response displays are capped at 2 MB. Click **Stop stream** to cancel an active request. No entered values are saved across reloads.

## Run against the official sample

The official A2A Python sample server is an independently runnable test target. The workbench was exercised in Chrome against [`a2a-samples`](https://github.com/a2aproject/a2a-samples) commit `81e5f1bec7f6e47ff3e48ad4c3d405479337e002`, using the official [Python server tutorial](https://a2a-protocol.org/v1.0.1/tutorials/python/5-start-server/):

```sh
python samples/python/agents/helloworld/__main__.py
```

The sample server listened on `http://127.0.0.1:9999`, published an Agent Card, and provided JSON-RPC. With exact-origin local CORS enabled, Chrome verified card discovery, preflight, `SendMessage`, `SendStreamingMessage` SSE, `GetTask`, and `ListTasks`. `SubscribeToTask` and `CancelTask` returned the sample's expected protocol errors for a task that was already terminal; successful active-task subscribe/cancel behavior has not been verified. The extended card operation requires the sample's own authentication setup.

The HTTP+JSON binding was also exercised in Chrome against the independently hosted [AgentCard.net toolkit](https://www.agentcard.net/agent-card-api): discovered its live Agent Card, selected the advertised HTTP+JSON interface, and sent a real `message:send` request to its published Agent Card validation skill. It returned HTTP 200 and a valid result for its public card. The production browser check can repeat this live request with `npm run test:browser --workspace=@protocoldev/a2a -- --production --real-endpoint` after deployment.

## Development

From the repository root:

```sh
npm install
npm run dev --workspace=@protocoldev/a2a
npm run test --workspace=@protocoldev/a2a
npm run build --workspace=@protocoldev/a2a
```

## Known scope gaps

- Add schema-driven field assistance and validation from the official Protocol Buffer/ProtoJSON definitions while preserving raw JSON editing.
- Add Agent Card JWS verification and the gRPC binding.
- Verify successful subscribe and cancel operations on a non-terminal task, and verify each push-configuration operation against an independent server before treating those methods as validated against real implementations.
- Add OAuth/OIDC acquisition flows if supported by the endpoint's security schemes; the current workbench accepts operator-supplied credentials only.
- Add a protected callback receiver before presenting server push notification handling as a complete flow.
- The inspector still depends on each remote agent's CORS policy, supported operations, and authentication configuration. Those are endpoint-specific and can prevent a browser-side call even when the endpoint is otherwise reachable.
