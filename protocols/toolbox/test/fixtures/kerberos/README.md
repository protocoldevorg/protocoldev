# Kerberos test fixtures

These fixtures are DER/Binary blobs generated with [Impacket](https://github.com/fortra/impacket)
(Apache-2.0) so the decoder is exercised against an independent Kerberos
implementation rather than against hand-written blobs.

| File | Content |
| --- | --- |
| `ap-req.b64` | `AP-REQ` with an AES256 ticket and authenticator (`use-session-key` AP option, RFC 4120 flag 1). |
| `ap-rep.b64` | `AP-REP` with an encrypted part. |
| `tgs-req.b64` | `TGS-REQ` with `PA-PAC-REQUEST` pre-authentication data, `forwardable | renewable | renewable-ok | canonicalize` KDC options (`0x40810010`), cname/realm/sname, three requested etypes, a client address and an additional ticket. |
| `as-rep.b64` | `AS-REP` with cname, ticket and encrypted part. |
| `krb-error.b64` | `KRB-ERROR` for `KDC_ERR_S_PRINCIPAL_UNKNOWN` with client/server principals and an error string. |
| `pac.b64` | Windows PAC (`MS-PAC`) containing a `LOGON_INFO` buffer with a domain SID, three group RIDs, an extra SID and account strings, plus `CLIENT_INFO`, `UPN_DNS_INFO` and the two checksum buffers. |

The `LOGON_INFO` buffer is marshaled through Impacket's NDR implementation, which
produces the same MIDL `TypeSerialization1` header and deferred-referent layout
that Active Directory emits, so the group SID extraction is validated against
the real on-the-wire format rather than a simplified one.

Kerberos flag bit strings are built with Impacket's `encodeFlags()` helper, so
the DER bytes use the RFC 4120 numbering (flag 1 is the second most significant
bit) that MIT krb5, Impacket and Windows agree on.
