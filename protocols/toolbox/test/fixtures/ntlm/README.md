# NTLM test fixtures

These fixtures are NTLMSSP messages generated with [Impacket](https://github.com/fortra/impacket)
(Apache-2.0) so the decoder is exercised against an independent implementation
instead of hand-written blobs.

| File | Content |
| --- | --- |
| `type1.b64` | `NEGOTIATE_MESSAGE` (type 1) with the `UNICODE`, `EXTENDED_SESSION_SECURITY`, `TARGET_INFO` and `VERSION` flags. |
| `type2.b64` | `CHALLENGE_MESSAGE` (type 2) with the target name `EXAMPLE`, the server challenge `0123456789abcdef` and a target info AV_PAIR list (NetBIOS and DNS names, timestamp, flags). |
| `type3.b64` | `AUTHENTICATE_MESSAGE` (type 3) for `EXAMPLE\alice` with an NTLMv2 response in the Impacket layout, where the NT proof string precedes the response blob. |
| `type3-canonical.b64` | The same authenticate message with the MS-NLMP 3.3.3.5 layout, where the NT proof string follows the AV pairs. |

The credentials used by the generator are `EXAMPLE\alice` with the password
`Password123!`, the server challenge is `0123456789abcdef` and the client
challenge is `aabbccddeeff0011`. The NT proof string of the NTLMv2 response is
`1cb20a453078831c17f5e952ed0f6d33`; the tests assert that the decoder extracts
exactly those bytes from both layouts.
