# DNS fixtures

The fixtures are real DNS messages that were captured from a live resolver.
The generator builds the queries with [`dns-packet`](https://www.npmjs.com/package/dns-packet)
(MIT licence) and sends them over UDP to a public resolver with the `DO` bit
set, so every answer carries the DNSSEC records of the zone.

| Fixture | Message |
| --- | --- |
| `query-a.bin` | The query for `cloudflare.com. A` with the EDNS0 `DO` bit. |
| `response-a-dnssec.bin` | The signed answer: two A records and the RRSIG of the set. |
| `response-mx-dnssec.bin` | The answer for `cloudflare.com. MX` without a signature. |
| `response-ds-org.bin` | The DS records of `org.` as they are served by the root. |
| `response-root-dnskey.bin` | The DNSKEY records of the root zone and their RRSIG. |
| `response-dnskey-org.bin` | The DNSKEY records of `org.` and their RRSIG. |
| `response-ds-cloudflare.bin` | The DS records of `cloudflare.com.` as they are served by `org.`. |
| `response-dnskey-cloudflare.bin` | The DNSKEY records of `cloudflare.com.` and their RRSIG. |
| `response-nxdomain.bin` | The signed NXDOMAIN answer for `events.cloudflare.com.` with the NSEC proof. |
| `response-plain-a.bin` | The unsigned answer for `example.com. A`. |

The root zone uses the RSA/SHA-256 algorithm 8 with the key tag 20326, the
zone `cloudflare.com.` uses ECDSA P-256 with the algorithm 13, so both the
RSA and the ECDSA paths of the verifier are covered.

## Regenerating the fixtures

```sh
npm install dns-packet@5.6.1
node gen_dns.cjs
```

The resolver can be changed with the environment variable `DNS_RESOLVER`, for
example `DNS_RESOLVER=9.9.9.9 node gen_dns.cjs`.

## Expected results

The signatures of the fixtures were cross-checked with
[dnspython](https://github.com/rthalley/dnspython) 2.7.0, which validates the
same messages as valid:

| Fixture | Expected result |
| --- | --- |
| `response-a-dnssec.bin` | `NOERROR`, three answers, EDNS0 with 1232 bytes, the RRSIG of the A set is valid with the DNSKEY of `cloudflare.com.` and the key tag 34505. |
| `response-root-dnskey.bin` | Three DNSKEY records (the key tags 8763, 20326 and 38696) and the RRSIG of the set is valid with the key tag 38696. |
| `response-nxdomain.bin` | `NXDOMAIN` with six authority records; the signatures of the SOA and of the two NSEC records are valid with the root key. |
| `response-ds-org.bin` | The DS record of `org.` with the key tag 725, the algorithm 8 and the SHA-256 digest. |
| `response-ds-cloudflare.bin` | The DS record of `cloudflare.com.` with the key tag 2371 and the SHA-256 digest. |

With the DNSKEY and the DS messages of the chain, the inspector rebuilds the
chain of trust from the root key tag 20326 down to `cloudflare.com.` and
reports every delegation as signed.
