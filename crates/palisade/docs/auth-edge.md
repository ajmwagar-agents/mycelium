---
title: "Authentication edge"
description: "The three auth modes Palisade enforces per route, the identity headers it injects upstream, and the shared ingress proof used by the FPL edge contract."
section: "Reference"
weight: 20
visibility: company
provenance: generated
source_commit: "5a5250818610be32b88e0840167e79c55b71d145"
watches:
  - src/auth.rs
  - src/gateway.rs
---

# Authentication edge

Palisade authenticates callers before forwarding to an upstream. Most FPL
services therefore have no authentication code of their own: they trust what
Palisade puts in front of them. Understanding which mode a route uses, and what
each mode does to an unauthenticated request, is the difference between a
service being callable by a script and being browser-only.

## Three modes

`AuthConfig` is per-route and has exactly three variants:

| Mode | Credential | Unauthenticated result |
| --- | --- | --- |
| `Basic` | HTTP Basic in `Authorization` | `401` + `WWW-Authenticate: Basic realm="Restricted"` |
| `Mtls` | client certificate fingerprint | `401`, no challenge header |
| `Vouch` | `palisade_token` cookie, checked against FPL Auth | **`302` to the SSO login page** |

The mode determines whether a non-browser client can use the route at all. This
is the single most consequential fact in this document.

## Why Vouch routes are browser-only

`AuthConfig::authorize` handles an unauthenticated Vouch request by returning
`AuthDecision::VouchRedirect`, which the gateway turns into a `302` with a
`Location` pointing at `https://sso.fpl.dev/login?redirect=<original url>`.

There is no bearer branch. A caller that presents `Authorization: Bearer …` to
a Vouch route gets the same redirect as a browser with no cookie, because the
Vouch path never inspects that header for its own decision — it forwards the
header to the vouch endpoint, but the accept/reject outcome is cookie-driven.

For a CLI, an agent, CI, or an infrastructure provider, the result is an HTML
login page where an API response was expected. The request is not rejected in
any way the client can act on: there is no `WWW-Authenticate` header naming what
credential would work, and a client that follows redirects receives `200 OK`
with a login form.

`is_authorized` makes this explicit — it returns `false` unconditionally for
both `Mtls` and `Vouch`, because neither can be decided from the `Authorization`
header alone.

## mTLS

`MtlsAuth` authorizes on the client certificate fingerprint, taken either from a
direct TLS connection or from a Thyra-forwarded `ThyraClient::Mtls` fingerprint.
An anonymous Thyra client has no fingerprint and is refused.

**An empty `allowed_fingerprints` list allows any client certificate.** This is
the opposite of the deny-by-default convention used elsewhere in FPL — Bifrost's
`mcp_servers` allowlist, for instance, grants nothing when empty. A route
configured with `Mtls` and no fingerprints is authenticated only in the sense
that the caller presented *some* certificate.

Populate `allowed_fingerprints` unless "any client with a cert we would complete
a handshake with" is genuinely the intended policy.

## Vouch scope denial and fail-closed responses

The `vouch_url` may carry the route's required scope (for example
`http://fpl-auth:4000/vouch?scope=mcp%3Awrite`). FPL Auth returns `403` when the
session lacks that grant. Palisade treats any non-`200` response as
unauthenticated and redirects to sign-in; it never forwards the request. A
`200` response is accepted only with an explicit `"ok": true` and a non-empty
email — a malformed, empty, or `"ok": false` body is not an anonymous
pass-through. This is still the existing Vouch mode; Palisade does not maintain
a second scope table.

## What the upstream receives

On an authorized Vouch request, `insert_identity_headers` runs before the
request is forwarded. The identity headers are exactly:

```
x-fpl-auth-method: vouch
x-fpl-user-email:  <email>
x-fpl-user-scopes: <space-separated scopes>
```

When an ingress secret is configured, the gateway adds one more header:

```
x-fpl-ingress-secret: <configured secret>
```

The critical detail is the first line of that function: **`strip_identity_headers`
runs first, unconditionally.** Any inbound copy of these headers from the client
is removed before Palisade's own values are set, so a caller cannot forge an
identity or an ingress proof by sending the header itself. This is what makes
the trusted-header pattern safe, and it is why upstreams may treat these headers
as authoritative.

Identity headers are only set when an identity is present and its email is
non-empty. An authorized request with no identity — `Basic` and `Mtls` both
return `Authorized(None)` — forwards with identity headers **stripped and not
replaced**. An upstream that infers "no header means local/trusted" will
misread those requests.

Palisade does not emit a subject or name header. `x-fpl-user-email` is the
durable user key: it is already present in every Vouch identity, and downstream
services should key authorization and audit records off it rather than assuming
a separate `sub` or display-name header exists.

Signed actor assertions are configured through `signed_actor_config`, which
returns a config **only for `Vouch` routes**. `Basic` and `Mtls` routes cannot
produce a signed actor.

## Shared ingress proof

`x-fpl-ingress-secret` is a shared proof that a request reached the upstream
through the FPL ingress. It is **not identity** and says nothing about the user;
it must never be used on its own to authorize a user action. Identity remains
`x-fpl-auth-method` plus `x-fpl-user-email` and `x-fpl-user-scopes`.

The secret is a pair of environment variables, one on each side:

| Component | Env var |
| --- | --- |
| Palisade | `PALISADE_INGRESS_IDENTITY_SECRET` |
| fabd | `FABD_INGRESS_IDENTITY_SECRET` |

Palisade reads its value once at startup through `ingress_identity_secret_env`
in `config.toml`. An unset or empty value disables emission; the value is never
logged. The header is stripped from every inbound request, then injected only
after an authorized Vouch identity with a non-empty email. Basic, mTLS, and
authorized-without-identity requests neither carry an inbound copy nor receive a
new one.

## Two-phase rollout with fabd

The ingress-secret contract is deliberately rolled out in two phases so that a
mixed fleet never drops legitimate traffic:

1. **Palisade emits first.** All Palisade instances get the secret and start
   emitting `x-fpl-ingress-secret` on authorized Vouch requests. fabd continues
   to accept either the correct secret or its temporary loopback fallback.
2. **fabd requires the secret.** Once every ingress instance emits it, fabd
   drops the fallback and rejects requests that lack a matching secret.

Do not reverse the order. A fabd that requires the header before Palisade emits
it rejects every proxied request; a Palisade that emits before fabd knows the
header is harmless because fabd ignores it.

Network placement — private addresses, loopback binding, security groups, or
mTLS between hosts — is **defense in depth, not authentication**. It reduces
exposure but can be bypassed by anything that can reach the upstream directly,
so services must still verify the ingress proof and the identity headers rather
than treating "the request came from the network" as a user identity.

## Failure modes

**A Vouch upstream that is down fails as `502`, not `401`.** When the vouch check
itself errors, the decision is `VouchUnavailable` and the gateway returns
`502 Bad Gateway` with a warning logged. An FPL Auth outage therefore presents as
a gateway error rather than an authentication error, which is correct but worth
knowing when triaging.

**Header-name mismatch between Palisade and upstreams is not detected.**
Palisade emits `x-fpl-user-email` and `x-fpl-user-scopes`. An upstream expecting
a different name — for example `x-auth-request-email`, `x-vouch-user`,
`x-forwarded-email`, `cf-access-authenticated-user-email`, or
`x-palisade-user` — will see no identity at all and fall back to whatever its
own default is. Nothing in either component reports the mismatch; the request
simply arrives anonymous. Verify the header contract when placing a service
behind Palisade.

**`401` from `Mtls` carries no challenge.** A client cannot learn from the
response that a certificate was expected.

## Related

- `cli-access-model.md` in `fpl-auth` — the proposal to add a bearer-terminating
  mode so Vouch-fronted APIs become callable without a browser.
- FPL edge contract v1 — the fabd half of the ingress-secret rollout, including
  the constant-time comparison of `x-fpl-ingress-secret`.
