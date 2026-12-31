# Security Policy — bloodstack-auth

Authentication for Blood applications: OAuth2/OIDC client flows,
WebAuthn, SAML, and signed session cookies. This package is
**unaudited** and Blood itself is early pre-alpha with unaudited
cryptography and TLS. **Do not use it for production login before
external review.** No tagged release exists yet; the only supported
code is `main` HEAD.

Known limits that are yours to cover until they land in the
package: there is no transport and no storage — fetching discovery
and JWKS, posting to token endpoints, and calling userinfo are the
caller's job over HTTPS with certificate verification, short
timeouts, and no redirect following on token requests; pending
state, nonce, verifier, refresh tokens, and session revocation
lists live in the caller's store. Sessions are stateless signed
values (signed, not encrypted — the client can read the subject,
session id, and `data`), so logout and password change only take
effect if your application keeps its own revocation/epoch check,
and rotating a session does not by itself kill the old token.
Rotate the session id at login and at every privilege change.
Keep the master secret at 32–512 bytes from a secret manager; an
empty or placeholder secret must never reach production
configuration.

## Reporting a vulnerability

Do not open a public issue. Use this repository's Security tab →
Report a vulnerability, or contact the maintainer through the
repository owner profile. Include the commit SHA, Blood toolchain
version, affected component (OIDC / WebAuthn / SAML / session),
a minimal reproduction, and observed impact. Redact real secrets
and real user data.

## What to expect

Targets for an independently maintained project, not a contractual
SLA: acknowledge within 7 days (72 hours if apparently
exploitable), confirm or dispute within 14 days, fix or a dated
plan within 90 days, public advisory together with the fixed
release. Coordinated disclosure window: 90 days or until the fix
ships, whichever comes first. Good-faith reporters are credited
unless they ask otherwise. There is no paid bug-bounty program.

## Supported versions

Before the first tagged release: `main` HEAD only; no released
version exists yet and no backports are made. After tagging: the
latest release only — upgrade. Vulnerabilities in the Blood
toolchain or its standard library are upstream; report those to
the Blood project, and tell us too if this package's use of them
is affected.
