# SIP fixtures

The fixtures hold the messages, the session descriptions, and the packets of the
media that the inspector of SIP reads. Every value was produced by a real
implementation, and every reading was taken a second time by an implementation
that is independent of the engine.

## Sources

| Part | Source | Independent reading |
| --- | --- | --- |
| `messages` | The examples of the registration and of the session setup of RFC 3261, and the examples of the digest authentication of the sections 20.7 and 20.44. | `sip.js` (MIT) |
| `sessionDescriptions` | The offer, the answer, and the description of the capabilities of RFC 3264. | `sdp-transform` (MIT) |
| `rtp` | The test vectors of the project `rtp-parser` (MIT). | `rtp-parser` (MIT) |
| `rtcp` | The reports that the media stack `werift-rtp` (MIT) built. | `werift-rtp` (MIT) |
| `digest` | The digest of the authentication, computed with the library of hashes of Node, following the algorithm of RFC 2617. | The library of hashes of Node |

The messages keep the folding of the headers of the specification: the
continuation lines of a header are joined with the header that they continue,
and the indentation of the examples of the document is removed. The reference
reading of every message holds the method, the status code, the address of the
request, the branch of the transaction, the call identifier, the header CSeq,
and the length of the body.

## Generation

```sh
node protocols/toolbox/test/fixtures/sip/gen_sip.mjs
```

The script reads the two documents of the specification from
`www.rfc-editor.org`, the test vectors of RTP from the repository of
`rtp-parser`, and it writes `fixtures.json` and `expectations.json` next to
itself. The four libraries that check the fixtures are development
dependencies of the workspace; they never reach the browser.
