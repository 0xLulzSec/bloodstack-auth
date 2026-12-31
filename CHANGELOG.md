# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## Unreleased

- **Breaking: binding hardening.** `Client` gains a required
  `issuer` (filled by `client_from_discovery`); `PendingAuth`
  carries issuer/client_id/redirect_uri, `parse_callback` checks a
  presented RFC 9207 `iss` against it, and the new
  `token_request_pending` refuses code exchange through a different
  configuration. Discovery issuers and endpoints must name public
  hosts (private/loopback/link-local/CGNAT/reserved literals,
  non-canonical numeric IPs, and local names are refused as SSRF).
  `parse_jwks` refuses symmetric `oct` keys and
  `verify_id_token_jwks` refuses HS256, since a public JWKS secret
  lets anyone forge tokens. `Claims` gains `email_verified`
  (strict JSON boolean; absent means unverified). WebAuthn
  ceremonies take a purpose (`"registration"`/`"authentication"`)
  as the first `webauthn_ceremony` argument and refuse cross-purpose
  options/verification. CBOR boundary vectors (i64 extremes,
  duplicate byte-string keys, truncated heads) are in the suite.

- Unified crypto primitives: SHA-256, HMAC-SHA256, constant-time
  comparison, and operating-system randomness now have the one
  canonical implementation in `primitives.blood` (standard
  library); scattered direct calls and the duplicate wrappers are
  removed. `valid_header_value` guards cookie path/domain and
  the Cookie header, `sanitize_log_field` escapes audit-log
  fields against forging, and negative vectors (every
  flip/truncation of JWT, session, and CSRF values, malformed
  CBOR, truncated WebAuthn inputs) are in the test suite.

- `begin_auth` refuses overlapping state/nonce/verifier entropy
  (equal or prefix), so published state/nonce can never reveal the
  PKCE verifier. Session entropy boundary (32/48/64) round-trips
  through `verify_session`; 65 bytes is refused.

- **Breaking: canonical session/CSRF wire format.** Session payloads
  move from JSON to the canonical v1 field format and both MAC
  domain labels become `bloodstack/session/v1` /
  `bloodstack/csrf/v1` (see README), so session values and CSRF
  tokens minted by earlier versions do not verify; users sign in
  again and CSRF tokens are re-issued. API signatures are
  unchanged, `rotate_session` is added, entropy is bounded to
  32-64 bytes, and golden vectors in the test suite pin the wire
  format.

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

## [Unreleased]

## [0.3.0] - 2026-12-31

### Added

- Pure-Blood public-key verification in `crypto.blood`: Montgomery bignum on 26-bit limbs, RSA PKCS#1 v1.5 verification (2048-4096 bits, full EMSA encoding compared in constant time), ECDSA verification for P-256/P-384/P-521 with on-curve checks, strict DER-to-raw conversion, and SHA-384/SHA-512. Verification only; no signing, no private keys, not constant-time (all inputs are public).
- ID-token verification for RS256/RS384/RS512 and ES256/ES384/ES512: direct `verify_id_token_rs256` / `verify_id_token_es256`, and JWKS dispatch for RSA (`n`/`e`) and EC (`crv`/`x`/`y`) keys with key-type and curve matching. `Jwk` gained `y`, `n`, and `e` fields.
- WebAuthn credentials for ES256/ES384/ES512 and RS256/RS384/RS512 in registration (none and packed self-attestation) and authentication, alongside EdDSA; registration options advertise all verifiable algs, and EC/RSA credential keys are validated before storage.
- SAML XML Signature verification: `verify_saml_response_signed` and `verify_saml_response_post_signed` verify enveloped exclusive-c14n signatures on the Assertion and/or Response against a caller-pinned IdP RSA or EC key (`saml_idp_key_rsa` / `saml_idp_key_ec`), with namespace-URI binding in the parser and signature-wrapping refusals. KeyInfo is ignored; inclusive c14n, extra transforms, and SHA-1 fail closed.

### Changed

- `verify_saml_response` without a pinned key still fails closed, now pointing at `verify_saml_response_signed`.
- The XML parser records element namespace URIs and byte spans (`XmlNode.ns_uri`, `start_pos`, `end_pos`, `ns_prefixes`, `ns_uris`) and refuses undeclared prefixes.

## [0.2.0] - 2026-12-31

### Added

- WebAuthn/passkey relying-party stage: strict CBOR decoding, COSE_Key parsing, registration and authentication option JSON, clientDataJSON and authenticatorData validation, `none` and `packed` self-attestation, and EdDSA assertion verification with signature-counter clone detection. ES256/RSA credentials and other attestation formats fail closed.
- SAML 2.0 first stage: AuthnRequest generation for the HTTP-POST binding, strict XML parsing, structural response parsing, and profile checks. Response verification always refuses until XML Signature verification lands.

## [0.1.0] - 2026-12-31

### Added

- Authorization-code flow with PKCE (S256), state and nonce handling, and callback validation.
- OpenID Connect discovery parsing with issuer pinning and ID-token verification.
- Signed session cookies with expiry and key rotation.
- CSRF synchronizer tokens, Origin checking, and Fetch Metadata checking.

Tested with Blood toolchain 0.0.28.
