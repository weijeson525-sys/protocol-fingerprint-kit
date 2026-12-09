# Protocol Fingerprint Kit

Identify an unknown network listener without credentials, detect whether it
has been swapped, and locate which layer a connection actually fails on.

## The four tools

| Tool | Question it answers |
|---|---|
| `scripts/tls_fingerprint.sh` | Is this the same server I measured before, or has the operator swapped it? |
| `scripts/http_fingerprint.py` | Is this listener a proxy, or an empty service with no registered routes? |
| `scripts/quic_vn_probe.py` | Is UDP silent because nothing listens, or because my packet never left my network? |
| `scripts/layered_443_probe.py` | Which layer is the connection actually stuck on — TCP, TLS, or HTTP? |

## Rules

- No credentials are needed, or used, by any tool here.
- Never present "TCP connects" as "service is up". A port can accept TCP
  while TLS and HTTP both return nothing.
- Always run a positive control first: the same probe against a known-good
  endpoint (Cloudflare, Google) must succeed, or that leg's negative result
  is void.
- Compare fingerprints across at least two periods separated by 30 minutes
  or more (T1 and T2).
- Record exactly six items for every TLS fingerprint: subject, issuer,
  validity period, SHA-256 fingerprint, TLS version, Verify result.

## Workflow

1. TLS fingerprint — fix the identity of the endpoint.
2. HTTP fingerprint — classify the service.
3. QUIC VN trigger — check the UDP face.
4. Layered 443 probe — locate the failure layer.
5. Re-run all four after at least 30 minutes and compare verbatim.

## Method

`SKILL.md` is the full method: the exact response shapes, packet layout
(QUIC VN trigger: version `0x12345678`, DCID/SCID 8 bytes each, token
length 0, 1200 bytes total), calibration rules, and the field record from
the 22-round attack it was developed in.

## Field record

Developed during a 22-round paywall-break attack (Dec 2026). It identified
a Go empty service behind a reachable TLS endpoint, distinguished a
middlebox that accepts TCP from a real service, proved five known servers
dead on 443 from two independent hosts, and — combined with a credential
control — located a relay failure behind an authenticated proxy front-end
whose credential itself was valid.
