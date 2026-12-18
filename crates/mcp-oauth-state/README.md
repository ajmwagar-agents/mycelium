# mcp-oauth-state

Native authoritative OAuth state for an anycast MCP front door.

Status: **native authority + follower; isolated live qualification passed; production
gateway integration is being rolled out.** Opaque-token mode preserves the existing
gateway token contract and needs no new signing key or credential. The current public OAuth gateway remains the
rollback path and no production route, token, grant, TTL, key, or credential was
changed by this crate.

## Why this exists

The public MCP failover moved `/mcp` and `/token` between origins that each kept
their own `state.json`. A token minted on one origin was rejected by the other
(`401 invalid_token` / `400 invalid_grant`), forcing repeated reauthorization.
Copying the JSON snapshot made the symptom intermittent but also allowed a
rotated refresh token to be replayed on the other node and a revoked token to
remain valid there.

This crate makes state a single authority:

```text
edge / anycast OAuth gateway
        |
        | authenticated Mycelium/HTTP transport
        v
mcp-oauth-state authority  (single writer, fenced epoch, Records)
        |                         |
        |                         +--> Geode: signing key + admin credential
        |                         +--> Records: grants, hashes, refresh, revoke
        +--> Unibus: mcp.oauth.invalidate.v1
```

Stateless `--upstream URL` followers may be placed on any node. They forward
state operations to the authority and fail closed (`503 authority_unavailable`)
when it is unavailable. They never keep a second token or grant store.

## Security invariants

- Records contains **no plaintext access token, refresh token, or signing key**.
  Entity ids and `token_hash` fields are SHA-256 digests. The private signing key
  is leased from Geode by reference and purpose (`oauth2.id`); the admin
  service credential is leased from Geode (`mcp.invoke`) or read from an
  explicit 0600 file for a fixture.
- The authority holds an exclusive process lock and writes a fenced epoch into
  Records. A second authority on the same Records root is refused. Every
  mutation checks that its in-memory epoch still matches Records.
- Refresh rotation is serialized by the authority mutex. The old refresh is
  marked `consumed` before the replacement is written, so concurrent refreshes
  have exactly one winner and a crash cannot let the same refresh mint twice.
  A replayed old refresh returns `400`/`state_error`.
- Revocation is family-wide: every access and refresh token carries a
  `family_id`, and `revoke` writes `revoked_at` on that family. All nodes forward
  to the same authority, so revocation is global.
- Access tokens are opaque by default, matching the current gateway contract and
  requiring no new signing key. `--opaque-tokens` hashes the token but never
  persists it. JWT/JWKS mode remains available when a Geode signing key is
  configured; the previous public key stays in JWKS during rotation.
- Internal service auth may use `--admin-token-sha256` with existing service
  token hashes. No new shared secret has to be copied to every node.
- Self-service Mycelium-only admin keys (`sk-mycelium-*`) are verified live at
  use time through FPL Auth introspection, never stored in Records, and never
  accepted as Bifrost keys (`sk-fpl-*`). Validation requires the exact Mycelium
  key audience/resource, issuer, explicit Desktop/company/project bindings,
  bounded scopes, current consent revision, and an unexpired consent/key. If no
  introspection URL is configured, static keys fail closed; OAuth behavior is
  unchanged.
- The follower requires the admin credential and has no local state. It does not
  synthesize a fallback authority.
- `--import-state FILE` migrates redacted legacy gateway state: token hashes and
  metadata only. No plaintext access/refresh token is needed or read.

## HTTP API

Public:

```text
GET  /health
GET  /.well-known/jwks.json
```

Admin bearer required:

```text
POST /v1/token/issue      grant -> access JWT + opaque refresh
POST /v1/token/refresh    client_id + refresh -> rotated pair
POST /v1/token/validate   access + required_scope -> typed principal/view
POST /v1/token/revoke     token -> family revoked
POST /v1/key/reload       re-lease Geode key; rotate current/previous JWKS
```

All requests and responses are JSON. Plaintext tokens exist only in the HTTP
request/response and in process memory; they are hashed before persistence.

## Run

Authority:

```sh
mcp-oauth-state \
  --records-root ~/.local/share/mycelium/mcp-oauth-state \
  --owner studio-oauth-authority \
  --listen 127.0.0.1:18831 \
  --geode-socket ~/.geode/geode.sock \
  --key-ref geode://mcp/oauth/signing-key --key-purpose oauth2.id \
  --admin-ref geode://mcp/oauth/state-admin --admin-purpose mcp.invoke \
  --mycelium-key-introspect-url https://sso.fpl.dev/api/mycelium/keys/introspect
```

Opaque production mode (no signing key; existing service token hashes):

```sh
mcp-oauth-state --records-root ... --listen 100.80.85.86:18831 \
  --opaque-tokens \
  --admin-token-sha256 <sha256-of-agora-backend-token> \
  --admin-token-sha256 <sha256-of-pris-backend-token>
```

Legacy migration (run before starting the authority):

```sh
mcp-oauth-state --records-root ... --book mcp/oauth --opaque-tokens \
  --import-state /path/to/agora/state.json \
  --import-state /path/to/pris/state.json
```

Follower (any node, no local state):

```sh
mcp-oauth-state --listen 127.0.0.1:18832 \
  --upstream http://127.0.0.1:18831 \
  --admin-token-file /path/to/mode-0600/admin.token
```

Unibus invalidation is opt-in with `--unibus-config FILE`. The authority
publishes `mcp.oauth.invalidate.v1` after issue/refresh/revoke. The live
qualification below did not publish to the production bus.

## Qualification performed (2026-12-14)

Isolated Geode store/socket, isolated Records root, authority on
`127.0.0.1:18841`, follower on `127.0.0.1:18842`, synthetic canary principal.
No production secret or token was used.

```text
authority health                    ok, epoch 1, stable issuer/audience/resource
follower health                     ok, same key id
issue + validate on authority       valid
same access on follower             valid (cross-node)
concurrent refresh                  1x 200, 1x 400; one winner
replay old refresh                  400
revoke new access                   200; family rejected
stop authority                      follower /v1 -> 503 authority_unavailable
restart authority (same Records)    epoch 2; same access still valid, no reauth
Geode key rotation                  reload -> new kid; JWKS has current + previous
new JWT after rotation              kid = new key; validate via follower passes
old access after rotation           still validates (hash authority)
```

Rust tests cover issue/validate/refresh/revoke, concurrent refresh
single-winner, restart with epoch advance and key rotation/JWKS overlap,
refusal of a second authority lock, and static FPL Auth Mycelium key validation
with audience/resource/binding/scope/expiry/consent/revocation denials plus
Bifrost-key rejection and fail-closed unconfigured introspection.

## Remaining blockers / owner actions

1. **Production Records placement.** The authority keeps canonical Records on
   one node. Replacing that node with a different host requires shared or
   replicated Records storage (existing Records sync/Unibus). A follower does
   not solve authority loss; it only makes edge nodes stateless. Until shared
   Records is authorized, authority failover must be a controlled restart or a
   same-Records-root re-host, not an arbitrary node promotion.
2. **Gateway cutover.** The current OAuth edge is still the existing MJS gateway
   for compatibility/rollback. It must be switched to call this native state
   API (issue/refresh/validate/revoke/JWKS) and then be removed as the state
   authority. This crate does not claim a production MJS retirement without that
   edge migration.
3. **Unibus live test.** The invalidation publisher is implemented but was not
   pointed at an isolated live hub in this qualification; production config was
   left unset deliberately.
4. **Key rotation custody.** The operator action that writes a new key into the
   Geode reference is not automated here. The authority reloads and overlaps
   JWKS; the credential owner must authorize the actual rotation.
5. **Records replication semantics.** `family`/token records are normal Records
   entities. If a second authority is ever started over a replicated copy, the
   single-writer lock and fenced epoch must be enforced by the shared transport,
   not by CRDT convergence alone.
