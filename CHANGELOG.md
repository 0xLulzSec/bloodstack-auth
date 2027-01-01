# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## Unreleased

- **WebAuthn chain attestation + X.509 chain validation.**
  `verify_webauthn_registration_with_trust` verifies `packed`
  x5c and `fido-u2f` attestation against caller-pinned DER
  trust anchors; the anchorless entry point keeps failing
  closed for both. New `x509.blood` validates chains fail-closed
  (strict DER, v3 only, SHA-1/RSA-PSS/DSA refused, issuer order,
  validity at `now` for leaf/intermediates/anchor,
  basicConstraints CA + pathLen, keyUsage, restricted EKU and
  unknown/duplicate critical extensions refused, RSA 2048-4096 /
  EC P-256/P-384/P-521 / Ed25519 key floor) and is also exposed
  as `verify_x509_certificate_chain`. Packed leaf subject
  (C/O/OU=Authenticator Attestation/CN, CA:false) and AAGUID
  extension are checked; `attestation_trust` gains `"chain"` and
  `aaguid_authenticated` is set only for a matching AAGUID
  extension at chain level. No revocation or FIDO metadata
  lookup; tpm/android-key/android-safetynet/apple/ECDAA still
  fail closed. Package version 0.6.0.

- **SAML expansion.** `InclusiveNamespaces` PrefixList is now
  honoured on both the CanonicalizationMethod and the
  exclusive-c14n Transform (malformed lists refused by name).
  The pinned IdP key can be extracted from trusted metadata as
  a SubjectPublicKeyInfo or X.509 certificate
  (`saml_idp_key_from_spki_b64` /
  `saml_idp_key_from_certificate_b64`, RSA and EC
  P-256/P-384/P-521, strict DER, policy floor enforced; no
  chain validation, KeyInfo in the message still ignored), and
  weak/malformed hand-built pinned keys are refused at
  verification time. Anti-wrapping: duplicate or malformed `ID`
  attributes anywhere, a second Assertion or an
  EncryptedAssertion at any depth, and unknown wrapper elements
  (Extensions, Advice, ...) are refused. Conditions/@NotBefore
  and SubjectConfirmationData/@InResponseTo may be omitted
  (both optional in SAML 2.0; NotOnOrAfter, Destination,
  Recipient, and the Response InResponseTo remain required and
  exact). New `verify_saml_response_*_replay` entry points fold
  the assertion replay cache into verification (entry expiry
  NotOnOrAfter + clock skew, malformed caches fail closed), so
  one-time use cannot be forgotten.

- **Audit hardening, second pass (tickets 01-20).** Ed25519
  points are now checked on-curve and in the prime-order
  subgroup ([L]P = identity), not only against a blacklist.
  Discovery hosts refuse single-label and internal-suffix
  names; secure-URL validation parses IPv6 literals and DNS
  labels properly. JWKS stores start the unknown-kid negative
  cache, cross-type/symmetric key material and empty kids are
  refused, and `key_ops` may include public-key operations
  beside `verify`. JWT/logout time checks cannot overflow on
  extreme `exp`/`iat`. SAML: byte-safe base64, NameID
  format/qualifier binding, IssueInstant freshness, bounded
  conditions, SessionNotOnOrAfter, a replay-cache API, nested
  AttributeValue refusal, transform-order and DigestMethod
  strictness, `xml` namespace C14N handling, and a stricter
  XML parser (QNames, expanded-attribute duplicates, literal
  controls, `]]>`, declaration/BOM, mixed content).
  `subject_types_supported` is required, hand-built discovery
  and revoke/userinfo/end-session endpoints are host-bound,
  charset/Cache-Control parameters tolerate spaces around
  `=`, callback URLs accept query-bearing redirect URIs,
  pending expiry is exclusive, Origin comparison normalizes
  case/default-port/trailing-slash, `fetch_site_allowed`
  refuses `same-site`, WebAuthn refuses common public-suffix
  RP IDs and unknown extensions, and examples no longer print
  authorization URLs or session cookies.

## [0.5.1] - 2027-01-01

### Changed

- Workspace toolchain pin moved from Blood 0.0.28 to Blood 0.0.29; package patch version bumped for the 0.0.29 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

## [0.5.0] - 2027-01-01

- **Audit hardening.** Ed25519 point validation now refuses all
  small-order encodings (including the four order-8 points; the
  hex comparison is case-normalized) and accepts the prime-order
  base point. Discovery/JWKS host classification expands IPv6
  literals and refuses non-global forms plus mixed-radix numeric
  IPv4 spellings. SAML: signature verification precedes profile
  checks, `AudienceRestriction` elements combine with AND,
  unsolicited responses and duplicate attribute names are
  refused, RelayState is compared via the new
  `verify_saml_response_signed_relay` /
  `verify_saml_response_post_signed_relay` entry points, and
  exclusive-c14n handles the WithComments URI, namespace-URI
  escaping, and empty default namespaces correctly. JWKS cache
  stores preserve an active refresh cooldown and `no-store`
  keys get no stale window (`JwksCache.stale_until`). Session
  data is capped at 1900 bytes so a maximum-size value always
  fits the 4096-byte cookie budget. WebAuthn authentication
  checks `ceremony.user_handle` against the stored and
  presented handles.

- **Wave-3 remaining lanes.** Explicit `ClientKind`
  (public/confidential, never inferred from the secret;
  `client_from_discovery` now takes the kind, returns `Result`,
  and checks advertised auth methods). HTTP response context
  parsers (`HttpResponseContext`, `parse_*_http`): error status,
  non-JSON content type, non-UTF-8 charset, and cacheable token
  responses are refused; strict Cache-Control parsing.
  `at_hash`/`c_hash`/`sid`/`jti` on `Claims` with
  `validate_at_hash`/`validate_c_hash`/`check_token_hashes` and
  `verify_id_token_*_bound` verifiers. Logout: `end_session_url`,
  `parse_post_logout_callback`, back-channel logout request and
  token verification (JWKS and HS256), `parse_revocation_response`,
  and discovery logout/revocation-auth metadata. JWKS cache state
  machine with TTL, refresh cooldown/negative cache, and bounded
  stale use. WebAuthn: tokenBinding `not-supported` accepted and
  recorded (`supported`/`present` refused), typed authenticator
  and client extension outputs on registration/authentication
  results (empty ED map refused).

- **Binding hardening, wave 2 (Luna review).** Ceremony/pending
  invariants are revalidated at verify time; WebAuthn ceremonies
  carry `issued_at` and `allowed_algs`, `StoredCredential` carries
  backup eligibility/state and `rp_id` (changed BE or rp_id is
  refused, changed BS is reported, `stored_from_registered` is the
  supported copy), and registration results label attestation
  trust (`none`/`self`, AAGUID never authenticated here). CBOR
  decoding has a 4096-node budget and refuses complex/long map
  keys. Ed25519 small-order/non-canonical points and `S >= L`
  signatures are refused before the std verifier, RSA exponents
  are capped at 32 bits, and non-minimal DER lengths are refused.
  OIDC: JOSE `jku/x5u/jwk/x5c/zip` headers are refused, endpoint
  queries and non-canonical numeric/backslash URLs are refused,
  `openid` scope is required, discovery must advertise a usable
  id_token alg (never `none`) and the `code` response type and
  exposes subject types plus the RFC 9207 iss flag (which then
  makes callback `iss` mandatory), `parse_callback_url` binds the
  callback to the pending redirect URI, token responses can be
  checked for a required id_token and granted-scope subset,
  `parse_userinfo` and `verify_refresh_id_token_hs256` enforce
  subject continuity, `subject_key` keys accounts by (iss, sub),
  and JWKS ingest validates key semantics (type, curve/point,
  modulus/exponent, `key_ops`, no certificate material).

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
