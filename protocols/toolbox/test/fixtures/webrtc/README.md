# WebRTC fixtures

The session descriptions and the STUN packets in this directory were produced
by real implementations, not by hand.

## `offer.sdp` and `answer.sdp`

Both files are the local and remote descriptions of a real WebRTC session that
Chromium created in Chrome. The generator opened two `RTCPeerConnection`
instances in the browser, added a microphone and a camera track through
`getUserMedia()`, exchanged the offer and the answer, and waited until the ICE
gathering completed. The session therefore contains the codecs, the header
extensions, the ICE candidates, the DTLS fingerprint, and the SSRC groups that
a browser produces in practice.

The generator was run with the fake media devices of Chrome
(`--use-fake-device-for-media-stream`), so the fixtures contain no private
data.

## `answer-mismatch.sdp`

A copy of `answer.sdp` in which the video payload type 96 is mapped to VP9
instead of VP8. The file documents the kind of mismatch the comparison reports:
the payload type exists in the offer, but the codec behind it differs.

## `binding-request.hex`, `binding-response.hex`, and `binding-error.hex`

The three packets were encoded with the [`stun`](https://www.npmjs.com/package/stun)
package (MIT), a STUN and TURN implementation. The request carries the
`USERNAME`, `SOFTWARE`, and `FINGERPRINT` attributes, the success response
carries an `XOR-MAPPED-ADDRESS`, a `SOFTWARE` attribute, a `MESSAGE-INTEGRITY`,
and a `FINGERPRINT`, and the error response carries the `401` code with the
realm and the nonce of a TURN server.

`gen_stun.cjs` regenerates the three packets. It needs the package:

```sh
npm install stun@2.1.0
node gen_stun.cjs
```

## Expected results

| Fixture | Expected result |
| --- | --- |
| `offer.sdp` | Two media sections (`audio`, `video`), the codecs `opus`, `VP8`, `VP9`, `H264`, and `AV1`, ICE candidates of the type `host`, and a `sha-256` DTLS fingerprint. |
| `answer.sdp` | The same codecs as the offer, the direction `sendrecv`, and the DTLS role `active`. |
| `answer-mismatch.sdp` | The comparison reports that the payload type 96 uses VP9 instead of VP8. |
| `binding-request.hex` | A `Binding` request with a valid fingerprint, the username `alice:alice`, and the software `ProtocolDev Fixture`. |
| `binding-response.hex` | A `Binding` success response with the XOR mapped address `203.0.113.42:54321` and a valid fingerprint. |
| `binding-error.hex` | A `Binding` error response with the code `401` and the reason `Unauthorized`. |
