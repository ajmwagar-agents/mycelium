# Ingress topology

Status: **cutover, 2026-11-24.** Supersedes the implicit rule that every path
into palisade is the same path.

Three kinds of caller reach a service, and only one of them has an identity we
can prove. Keeping them distinct is the whole design.

```text
        public                      edge node                    fleet
cloudflared ─┐
CF AOP ──────┼──→ thyra ──→ palisade ──→ iroh ──→ loam / Spore
LAN browser ─┘   (mTLS)
```

## The three paths

| Path | Who calls thyra/palisade | What palisade can assert | Metric label |
|---|---|---|---|
| **Tunnel** — `cloudflared` → thyra `edge` → palisade | Cloudflare, then a local process | `tunnel`. The node that accepted it, from the mTLS peer certificate. No end-user identity. | `tunnel` |
| **AOP direct** — Cloudflare authenticated origin pull → palisade | Cloudflare's edge | `direct_mtls` if the AOP certificate chains to the configured CA, otherwise anonymous | `direct_mtls` |
| **Mesh** — a client with a mesh certificate → palisade, or thyra `lan` → palisade | an enrolled node or a browser with a client certificate | the leaf SHA-256 | `thyra_mtls` / `direct_mtls` |

A tunnel session is **provenance, not identity**. It carries a node fingerprint
so logs can say which ingress published the name, and it carries no
authorization value. In particular `mtls` routes refuse it even when their
allowlist is empty ("any verified certificate"):

```rust
AuthConfig::Mtls(config).authorizes_origin(&RequestOrigin::tunnel(..)) // false
```

The node fingerprint is taken from the certificate that completed the TLS
handshake, never from a header: a forwarded header can be forged, a peer
certificate cannot. Palisade strips `x-palisade-origin` and `x-palisade-auth`
off every inbound request before deciding anything, so a caller cannot claim to
be a tunnel, a node, or a browser.

## Thyra has two profiles

```toml
# The tunnel connector's origin. Loopback by default: the caller is a process on
# this host, and Cloudflare authenticated the tunnel, not the request.
[thyra]
palisade_addr = "127.0.0.1:444"
mode = "edge"          # listen 127.0.0.1:8443 unless listen_addr says otherwise
```

```toml
# The LAN endpoint browsers trust. Real TLS; an optional client certificate is
# real identity when a device can present one.
[thyra]
palisade_addr = "127.0.0.1:444"
mode = "lan"           # listens on the top-level listen_addr
listen_addr = "0.0.0.0:443"
```

`mode` defaults to `lan`, which is the historical behaviour: bind the public
listener, allow unauthenticated callers, forward the client fingerprint when one
was presented.

`cloudflared` cannot present a client certificate to its origin: its
`originRequest` TLS options are server-auth only (`caPool`, `originServerName`,
`noTLSVerify`). So the edge hop is either loopback plaintext or pinned-CA TLS,
and the *port* carries the provenance. Do not try to give that hop an identity;
it has none.

## Trust stores are not interchangeable

| Store | Used for |
|---|---|
| **System roots** | thyra `lan` server certificate, so browsers trust it. Use ACME DNS-01, or a thyra-local CA installed on devices. |
| **Mesh CA** | thyra → palisade client certificates, palisade → thyra server certificates, and any enrolled node calling directly. Never `noTLSVerify`, never system roots. |

## Palisade ingress policy

The TLS boundary accepts callers without a certificate, because browsers and
Cloudflare's origin pull cannot present one. That is not an authorization rule:
a route still decides whether an anonymous caller is sufficient, and an `mtls`
route rejects an origin that carries no verified certificate. Certificates that
*are* presented are still verified against the configured CA.

See `docs/rollout.md` for how a change to this policy reaches a running ingress.

## What is deliberately not here yet

- **Mesh CA from mycelium.** Thyra still mints from its configured intermediate
  CA. The cutover replaces that with the mesh CA (key held in `geode`, purpose
  `thyra-ingress`) so there is one root and one revocation story. Palisade's
  verifier already accepts the mesh CA today; it is the issuing half that moves.
- **cloudflared supervision.** Connector lifecycle, the geode-held tunnel token,
  and health aggregation belong in `myceliumd`, not in this process.
- **palisade → iroh.** Today palisade forwards to an HTTP upstream over TLS. The
  transport cutover makes the last hop an iroh stream (`soil/streams/1`), which
  removes the per-host public listener entirely.
- **Nearest ingress.** Anycast (Cloudflare) is the only real geographic
  selection for strangers. Fleet clients do not need it: they use iroh.

## Non-goals

- thyra speaking iroh. It is the plaintext→mTLS adapter.
- palisade trusting a header for identity.
- cloudflared pointing at a service directly. It points at thyra, so there is one
  place that authenticates the node.
- anything in the fleet listening publicly except palisade (and Cloudflare, which
  is not ours).
