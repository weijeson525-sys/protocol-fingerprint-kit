# Protocol Fingerprint Kit

Identify an unknown network listener without credentials, detect whether it
has been swapped, and locate which layer a connection actually fails on.

## When to use it

- A new endpoint is reachable but its service is unknown: proxy, empty
  service, CDN edge, or something else.
- A node, server, or subscription endpoint stops working and you must decide
  whether the fault is on your side, the credential, the relay, or the
  operator's backend.
- A service must be re-checked over time to see whether the operator changed
  the server, certificate, or backend behind the same address.

## Rules

- Never send a credential you do not own. All four tools below work without
  any credential and prove what they prove before any authenticated probe.
- Never present "TCP connects" as "service is up". A port can accept TCP
  while TLS and HTTP both return nothing.
- Always run a positive control first: the same probe against a known-good
  endpoint (Cloudflare, Google) must succeed, or that leg's negative result
  is void.
- Compare fingerprints across at least two periods separated by 30 minutes
  or more (T1 and T2) before concluding an endpoint is stable or has changed.
- Record exactly six items for every TLS fingerprint: subject, issuer,
  validity period, SHA-256 fingerprint, TLS version, Verify result.

## Tool 1 — TLS certificate fingerprint

Fetch the certificate and compare six items verbatim across hosts and
periods: subject, issuer, validity, SHA-256 fingerprint, TLS version,
Verify result. Zero changes across T1 and T2 means the same service and the
same certificate; any change shortens the re-check interval and requires a
per-item diff.

Use it to answer: is this the same server I measured before, or has the
operator swapped it behind the same address?

Script: `scripts/tls_fingerprint.sh`

## Tool 2 — HTTP empty-service fingerprint

A Go `net/http` empty service is recognised by a group of responses, not
one:

- `OPTIONS *` returns 200.
- Other requests return 404 with an empty body.
- `CONNECT` returns 404.
- The 400 response bytes match the Go source byte for byte.
- ALPN is `h2` only; HTTP/2 SETTINGS has 6 items.

The plaintext variant: a known Host returns 404 with a 19-byte body; an
unknown Host returns 400 with 13 bytes (`Invalid Host`); an IP-literal Host
returns 400; a missing Host returns 400 with 45 bytes. Response headers
carry `nosniff` and no `Server` header.

The HTTP/3 variant (UDP 8443): 12/12 QUIC handshakes succeed, 12/12 are
404 with the 19-byte Go default NotFound body.

Use it to answer: is this listener a proxy, or an empty service with no
registered routes? An empty service and a proxy have completely different
response shapes, and no credential is needed to tell them apart.

Script: `scripts/http_fingerprint.py`

## Tool 3 — QUIC Version Negotiation trigger

To test whether UDP 443 has a QUIC listener, send a Version Negotiation
trigger packet first, not a handshake:

- version field `0x12345678` (the value `0x00000000` is invalid and the
  server will ignore it),
- DCID 8 bytes, SCID 8 bytes,
- token length 0,
- total length 1200 bytes.

Calibrate every round against Cloudflare and Google: calibration must be
2/2 before a negative result on the target counts as evidence. If
calibration fails on a leg, that leg is an egress problem, not a server
result.

Use it to answer: is UDP silent because nothing listens, or because my
packet never left my own network?

Script: `scripts/quic_vn_probe.py`

## Tool 4 — Layered 443 probe

Peel one port in three layers, in order:

1. TCP layer: connect only.
2. TLS layer: send a ClientHello (three SNI variants), record only the
   certificate, version, ALPN, and handshake result.
3. HTTP layer: send `GET /` and `OPTIONS *` only, record status code,
   response headers, and body md5.

Stop when a layer fails. Probing further is a protocol handshake, which
needs a credential. A typical dead-service result is TCP 20/20 connected,
TLS handshakes failing immediately after ClientHello with no certificate,
and HTTP probes returning empty responses with no status code.

Use it to answer: which layer is the connection actually stuck on?

Script: `scripts/layered_443_probe.py`

## Workflow

1. Take a TLS fingerprint (Tool 1) to fix the identity of the endpoint.
2. Take an HTTP fingerprint (Tool 2) to classify the service.
3. Trigger QUIC (Tool 3) to check the UDP face.
4. Peel the port layer by layer (Tool 4) to locate the failure.
5. Re-run all four after at least 30 minutes (T2) and compare verbatim.

## Field record

Developed during a 22-round paywall-break attack (Dec 2026). It identified
a Go empty service behind a reachable TLS endpoint, distinguished a
middlebox that accepts TCP from a real service, proved five known servers
dead on 443 from two independent hosts, and — combined with a credential
control — located a relay failure behind an authenticated proxy front-end
whose credential itself was valid. The failure was in the operator's
backend SOCKS proxy, not in the probe and not in the credential.

## Available connectors

- Use `muse.connector_search` to find other connectors and
  `muse.skill_search` to find related skills.
