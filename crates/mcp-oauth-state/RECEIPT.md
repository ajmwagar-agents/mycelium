# mcp-oauth-state qualification receipt — 2026-12-14

Host: Studio (aarch64-apple-darwin). Isolated fixture only; no production
service, route, token, grant, TTL, key, or credential was changed.

Source: `pi/mcp-oauth-state-1214`, crate `crates/mcp-oauth-state`.

Build:

```text
cargo test -p mcp-oauth-state           4 passed; 0 failed
cargo build --release -p mcp-oauth-state
binary sha256 efdf3f04750ecdf7124f0afdbe27f4f6d6929d61511b50a426986bdb1f383b97
```

Live fixture:

```text
authority 127.0.0.1:18841, follower 127.0.0.1:18842
Geode socket /tmp/mcp-oauth-state-live/geode.sock (isolated encrypted FileBackend)
Records root /tmp/mcp-oauth-state-live/records
issuer https://mcp.fpl.dev
audience/resource https://mcp.fpl.dev/mcp
```

Observed:

```text
epoch 1 initial; epoch 2 after first authority restart; epoch 3 after failover restart
key A kid mcp-oauth-882e71e15ff86343
key B kid mcp-oauth-20c58fea92686d64, JWKS count 2 after reload
cross-node validate via follower: valid
concurrent refresh: codes 200 and 400; replay old refresh: 400
revoke new access: family revoked; validate fails
authority stopped: follower returns 503 authority_unavailable
authority restarted on same Records: same access validates; no reauth
```

No plaintext token, refresh token, signing key, admin token, or Geode secret is
included in this receipt or in Records. Records stores SHA-256 token hashes and
scope/session metadata only.
