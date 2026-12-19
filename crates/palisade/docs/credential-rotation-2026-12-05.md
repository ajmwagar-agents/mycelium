# Credential exposure notice (redacted) — 2026-12-05

This note records a credential-hygiene finding from the read-only ingress audit.
**No secret value is written here or anywhere in the audit output.**

## Affected config

- File: `thyra.toml` (tracked in this repository, not ignored)
- Field: the literal `client_secret` under `[thyra.oidc]`
- Issuer referenced by that block: `https://auth.bldrnr.dev`

The value is committed to version control and predates the audit
(`git log -- thyra.toml` begins at `edab6af`). It was surfaced during the audit
but not copied into the audit report, the fixture, commit messages, or this note.

## Recommended action

Rotate the OIDC client secret through the **existing owner/Geode path** — do not
handle the value in the audit lane:

1. Rotate/revoke the client secret at the issuer (`https://auth.bldrnr.dev`).
2. Replace the literal in `thyra.toml` with a reference, not a value:
   `client_secret_env = "THYRA_OIDC_CLIENT_SECRET"`, or a Geode `ref:` if the
   owning config supports it.
3. Re-deploy the reference-bearing config through the existing secret store.
4. If the repository history must be cleaned, do it as a separate authorized
   operation; rotation is the primary containment, history rewrite is secondary.
5. Record the rotation receipt in the owning tracker/Geode audit log.

## Owner

The authorized credential owner for the FPL/Thyra OIDC client — not the audit
lane. This note exists so the finding is actionable without reproducing the
secret.

## Redaction status

- Audit report: names the file/field only; no value.
- Fixture PR: unrelated to this file; no value.
- This note: no value.
- Any shell output used during the audit redacts the field (`client_secret =
  <redacted>`).
