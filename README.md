# bloodstack-auth

OAuth 2.0 authorization-code flow with PKCE, OpenID Connect discovery
parsing and ID-token verification (HS256, EdDSA, RS256/384/512, and
ES256/384/512), WebAuthn/passkey relying-party verification, SAML 2.0
Web Browser SSO with XML Signature verification against a pinned IdP
key, signed session cookies, and CSRF tokens for Blood applications.
Pure Blood, no dependencies beyond the standard library, and no
network I/O of its own: the package builds and validates every
message, and the caller moves bytes over HTTPS. RSA PKCS#1 v1.5 and
ECDSA verification, SHA-384/SHA-512, and exclusive XML
canonicalization are implemented in this package (`crypto.blood`,
`saml.blood`) because the standard library crypto module offers
SHA-256, HMAC, and Ed25519 only.

## What it covers

- **Authorization code + PKCE (S256 only).** 256-bit `state` and
  `nonce`, a 43-character code verifier, an expiry on the pending
  request, constant-time state comparison on the callback, duplicate
  parameter refusal, and provider error handling.
- **Token endpoint requests.** Code exchange, refresh, and revocation
  request bodies, HTTP Basic client authentication for confidential
  clients (the secret never enters the body or a URL), and strict
  token-response parsing with expiry arithmetic.
- **OIDC discovery.** Issuer pinning against the expected issuer,
  HTTPS endpoint validation, and a hard requirement that the provider
  advertise S256 PKCE and the `code` response type.
- **ID-token verification.** HS256, EdDSA, RS256/RS384/RS512, and
  ES256/ES384/ES512, including JWKS key selection by `kid` for
  OKP Ed25519, RSA, and EC keys, with the key type required to match
  the alg. Direct verifiers exist for HS256, EdDSA, RS256
  (`verify_id_token_rs256`), and ES256 (`verify_id_token_es256`).
  Issuer, audience, `azp`, nonce, `exp`, `iat`, `nbf`, `auth_time`,
  and a 24-hour lifetime cap are all checked, and signatures are
  verified before any claim is trusted.
- **Signed session cookies.** Versioned `v1.` values carrying an
  HMAC-SHA256 over a domain label, the cookie name, and the payload;
  expiry and issue-time checks; key rotation across up to eight keys;
  `__Host-` prefix rules; Secure, HttpOnly, SameSite=Lax by default.
- **WebAuthn / passkeys.** Registration and authentication option
  JSON, a strict CBOR decoder, COSE_Key parsing, clientDataJSON
  challenge/origin/type checks, authenticatorData parsing with
  rpIdHash, user-presence and user-verification flags, backup flags,
  and signature-counter clone detection. Credentials may be EdDSA
  (-8), ES256/ES384/ES512 (-7/-35/-36), or RS256/RS384/RS512
  (-257/-258/-259); registration options advertise all of them, EC
  points are checked on-curve, and ECDSA signatures are converted
  from strict DER. Registration accepts `none` attestation,
  `packed` self-attestation with a verified signature, and -
  through `verify_webauthn_registration_with_trust` with
  caller-pinned DER trust anchors - `packed` x5c and `fido-u2f`
  chain attestation: the X.509 chain is validated in this
  package (`x509.blood`: strict DER, v3, signature-algorithm
  allowlist with SHA-1 refused, issuer chaining in presented
  order, validity at `now`, CA/pathLen/keyUsage, duplicate and
  unknown-critical extension refusal, RSA/EC/Ed25519 key floor)
  and the attestation signature is verified under the leaf key,
  with the packed leaf subject (C/O/OU=Authenticator
  Attestation/CN, CA:false) and AAGUID extension checked.
  `attestation_trust` reports `"none"`, `"self"`, or `"chain"`;
  authentication
  verifies the assertion signature over
  `authenticatorData || SHA-256(clientDataJSON)`.
- **SAML 2.0.** AuthnRequest generation for the HTTP-POST binding
  with a pending-request record, a strict XML parser with no DTD or
  entity expansion and namespace-URI binding, structural response
  parsing, the Web Browser SSO profile checks (issuer, Destination,
  InResponseTo, Recipient, audience, conditions window, status), and
  XML Signature verification (`verify_saml_response_signed`) of an
  enveloped signature on the Assertion, the Response, or both,
  against an IdP public key the caller pins from trusted metadata
  (raw components, or extracted from a pinned SubjectPublicKeyInfo
  / X.509 certificate via `saml_idp_key_from_spki_b64` /
  `saml_idp_key_from_certificate_b64`): exclusive canonicalization
  with `InclusiveNamespaces` PrefixList honoured, one Reference to
  the signed element's own ID, SHA-256/384/512 digests, and
  rsa-sha256/384/512 or ecdsa-sha256/384/512 signature methods.
  The `verify_saml_response_*_replay` entry points fold the
  assertion replay cache into verification so one-time use cannot
  be forgotten.
- **CSRF defense.** Synchronizer tokens bound to the session id with
  their own expiry, a double-submit comparison, exact Origin checking,
  and Fetch Metadata (`Sec-Fetch-Site`) checking.

## Install

No release tag exists yet for this package (local development version 0.6.0), so there is no pinned `blood pkg add github:…@vX.Y.Z` install to copy today. Clone the repository next to your project and vendor it as a path dependency in `package.blood`:

```blood
Dep { name: "bloodstack_auth", source: .Path { path: "../bloodstack-auth" }, caps: [.Random] }
```

Path dependencies must be workspace members: put a `workspace.blood`
at the common ancestor of your project and the clone, declaring both
(a bare `../bloodstack-auth` path dependency without it is refused by the
toolchain):

```blood
Workspace {
    members: ["app", "bloodstack-auth"]
    toolchain: "0.0.29"
}
```

That is, `app/` (your project; replace `app` with its directory name)
sits next to `bloodstack-auth/` under that ancestor, and the `Dep` above goes in
`app/package.blood`. If your layout differs, adjust the member names
and the `Dep` path together so both still resolve to workspace members.

Grant the `Random` capability on the dependency edge; the package uses it for state, nonce, verifier, session, and CSRF entropy.


## Quick start

Add the package as a path dependency and grant it the Random
capability, which it uses for state, nonce, verifier, session, and
CSRF entropy:

```blood
Package {
    name: "my_app"
    version: "0.1.0"
    caps: [.Stdio, .Random, .Net, .Clock]
    deps: [
        Dep { name: "bloodstack_auth", source: .Path { path: "../bloodstack-auth" }, caps: [.Random] }
    ]
}
```

Begin a sign-in, store the pending request server-side bound to the
browser session, and redirect to `pending.url`:

```blood
// Each call returns Result<_, str>; match on it and fail the
// sign-in on Err. The ? below is shorthand for that handling.
let discovery = bloodstack_auth.parse_discovery(discovery_json, issuer)?
let client = bloodstack_auth.client_from_discovery(
    discovery, .Confidential, client_id, redirect_uri, client_secret,
    ["openid", "profile"])?
let pending = bloodstack_auth.begin_auth_random(client, now, 600)?

// On the callback, exactly once, then discard the pending request:
let callback = bloodstack_auth.parse_callback(query, pending, now)?
let exchange = bloodstack_auth.token_request(client, callback.code, pending.code_verifier)?
// Send exchange.method/url/body over HTTPS, without following
// redirects, then parse the response with its HTTP context
// (status, Content-Type, Cache-Control), not the body alone:
let ctx = bloodstack_auth.http_response_context(
    status, content_type, cache_control, response_body)?
let tokens = bloodstack_auth.parse_token_response_http(
    ctx, now, true, ["openid", "profile"])?
let claims = bloodstack_auth.verify_id_token_hs256(
    tokens.id_token, secret, issuer, client_id, pending.nonce, now, 60)?
```

`now` is Unix seconds from the caller's clock. Functions that draw
randomness declare `needs { std.sys.Random }` and can fail with
`std.os.Errno`; everything else returns `Result<_, str>` and performs
no I/O, which keeps the whole flow deterministic under test.

A complete runnable walkthrough lives in `main.blood` (`blood run`)
and is explained in `examples/README.md`.

WebAuthn ceremonies follow the same shape: build a ceremony, store it
server-side bound to the browser session for single use, send the
options JSON to the browser, then verify the response:

```blood
let ceremony = bloodstack_auth.webauthn_ceremony(
    "registration",
    bloodstack_auth.new_webauthn_challenge()?,
    "example.com", ["https://example.com"], now, 300, true)?
let options = bloodstack_auth.webauthn_registration_options_json(
    ceremony, "Example", user_id, user_name, display_name,
    60000, exclude_ids, "none")?
// After navigator.credentials.create(), with the raw response bytes:
let credential = bloodstack_auth.verify_webauthn_registration(
    ceremony, client_data_json, attestation_object, now, ["none"])?
// For packed x5c / fido-u2f chain attestation, pin trust anchors
// (DER roots from your trusted configuration, never from the
// authenticator) and allow those formats explicitly:
// let credential = bloodstack_auth.verify_webauthn_registration_with_trust(
//     ceremony, client_data_json, attestation_object, now,
//     ["packed", "fido-u2f"], [root_anchor_der])?
// credential.attestation_trust is then "chain" on success.
// Persist with stored_from_registered(credential, user_id,
// "example.com") so backup eligibility/state and rp_id are kept;
// a changed backup_eligible or rp_id is refused at sign-in, a
// changed backup_state and a synced-passkey counter anomaly are
// reported in the authentication result, never silently absorbed.
// Ceremonies default to allowed_algs ES256/EdDSA/RS256; widen
// ceremony.allowed_algs explicitly for ES384/ES512/RS384/RS512,
// and set ceremony.user_handle to bind the ceremony to an account.
```

SAML request generation is `saml_begin_authn_request`, which returns
the AuthnRequest XML, an auto-posting form for the IdP, and the
pending record to store. On the ACS endpoint, verify the POSTed
response against the IdP key pinned from its metadata (never a key
taken from the message itself):

```blood
let idp_key = bloodstack_auth.saml_idp_key_from_certificate_b64(
    idp_certificate_b64_from_metadata)?
// or saml_idp_key_from_spki_b64(...), saml_idp_key_rsa(modulus,
// exponent), saml_idp_key_ec("P-256", x, y)
let verified = bloodstack_auth.verify_saml_response_post_signed_relay_replay(
    saml_response_field, relay_state_field, sp, idp, idp_key, pending,
    replay_cache, now, 60)?
// verified.response.name_id / .session_index / .attributes;
// persist verified.replay_cache atomically with session creation
// and with consuming the pending request.
```

## Security properties

- PKCE `plain` is refused; only S256 challenges are produced or
  accepted, and discovery documents that fail to advertise S256 are
  rejected. A client is bound to its issuer (`Client.issuer`, filled
  by `client_from_discovery`): `PendingAuth` carries the issuer,
  client_id, and redirect_uri it was begun with, a presented RFC 9207
  `iss` callback parameter must match it, and `token_request_pending`
  refuses to exchange the code through any other configuration.
- Discovery is fetched server-side, so the issuer and every endpoint
  in the document must name a public host: loopback, private,
  link-local (cloud metadata), CGNAT, multicast, and reserved IP
  literals, non-canonical numeric IP forms, and `localhost` /
  `.local` / `.internal` names are refused (SSRF). The fetching
  caller must still refuse private DNS answers at fetch time.
- A JWKS document is public, so symmetric `oct` keys are refused in
  `parse_jwks` and HS256 is refused by `verify_id_token_jwks`:
  anyone could otherwise forge tokens with the published secret.
  HS256 remains available only with a caller-held secret via
  `verify_id_token_hs256`.
- `Claims.email_verified` is true only when the provider asserted
  the JSON boolean `true`; absent or `false` leaves the email an
  unverified claim (never use it for account linking), and a
  string/number lookalike is refused.
- WebAuthn ceremonies are bound to their purpose
  (`"registration"` or `"authentication"`) at creation; options
  generation and verification refuse the other purpose.
- Endpoints, redirect URIs, and issuers must be HTTPS. Plain HTTP is
  accepted only on loopback hosts (`localhost`, `127.0.0.1`, `[::1]`)
  for local development. Fragments, userinfo, spaces, and control
  characters in URLs are refused, as are header-injection attempts in
  tokens.
- JWT `alg` is an allowlist, never a hint taken from the token:
  each direct verifier rejects every other alg, including `none` and
  RS256 tokens carrying a valid HMAC, and the JWKS verifier
  additionally requires the key type (and EC curve) to match the alg
  and the key `use` to be signing, so an RSA key can never be used
  as an HMAC secret. A `crit` header is refused. RSA verification
  compares the full expected EMSA-PKCS1-v1_5 encoding in constant
  time; ECDSA points are checked on-curve and r/s range-checked.
- JSON is parsed strictly: duplicate keys, wrong field types, and
  trailing content are errors, for discovery documents, token
  responses, JWKS, JWT headers and payloads, and session payloads.
- Base64url decoding is canonical: padding, foreign characters, and
  non-zero trailing bits are rejected, so encodings cannot be
  smuggled past signature checks in a second form.
- SHA-256, HMAC-SHA256, constant-time comparison, and
  operating-system randomness have one canonical implementation in
  `primitives.blood` (the standard library's); no other file in the
  package implements its own hash, MAC, secret comparison, or
  random source, or calls those standard-library entry points
  directly. Every secret comparison (state, nonce, MACs,
  signatures, CSRF tokens, origins) goes through it. CSRF
  verification returns a plain `bool` so callers cannot build an
  error oracle.
- Header values and log fields have explicit guards:
  `valid_header_value` refuses CR/LF, other controls, DEL,
  non-ASCII bytes, and edge spaces (cookie path/domain and the
  Cookie header are checked with it), and `sanitize_log_field`
  escapes CR/LF, TAB, backslash, other controls, and DEL so a
  value cannot forge an extra audit-log line.
- Negative vectors are part of the suite: every single-character
  flip and every proper truncation of a JWT, session value, and
  CSRF token is refused, as are malformed CBOR (indefinite and
  reserved encodings, tags, floats, non-minimal lengths,
  duplicate keys, oversized heads, deep nesting) and truncated
  WebAuthn attestation/assertion inputs.
- Keys and shared secrets must be at least 32 bytes. Session and CSRF
  MACs are domain-separated and bound to the cookie name and session
  id respectively, so values cannot be replayed across purposes, and
  rotating the session id at sign-in invalidates earlier CSRF tokens.
- Size caps apply to URLs, queries, JSON documents, tokens, cookies,
  and claim values throughout.
- WebAuthn challenges are compared in constant time, origins must be
  exact matches from the ceremony allowlist with a host inside the
  rpId scope, cross-origin ceremonies are refused, tokenBinding
  `supported`/`present` is refused while explicit `not-supported`
  is accepted and recorded, reserved authenticator flag bits are refused, and a
  signature counter that fails to advance is refused as a possible
  cloned authenticator. CBOR decoding is strict: definite lengths,
  minimal encodings, no tags, floats, or duplicate map keys.
- Client type is explicit (`ClientKind`): a confidential client
  with an empty/short secret and a public client carrying a secret
  are both refused, and `client_from_discovery` checks the kind
  against the provider's advertised token-endpoint auth methods
  instead of inferring it from the secret.
- Response parsers take the HTTP context (`HttpResponseContext`):
  a success body on an error status, a non-JSON content type, a
  non-UTF-8 charset, or a cacheable token response (no
  `Cache-Control: no-store`) is refused. `at_hash`/`c_hash` are
  exposed on `Claims` and checked by the `*_bound` verifiers
  against the access token/code they arrived with.
- Logout is a flow, not a cookie deletion: `end_session_url`
  builds the RP-initiated logout redirect (state required with a
  post-logout redirect URI), `parse_post_logout_callback` binds
  the return state, back-channel logout tokens are verified
  (`typ: logout+jwt`, events claim, no nonce, sub and/or sid)
  separately from ID tokens, and `parse_revocation_response`
  refuses to read anything but HTTP 200 as revoked.
- The JWKS cache is a state machine (`JwksCache`): TTL from
  Cache-Control max-age (capped; no-store means immediately
  stale with no stale window), single-flight refresh with a
  cooldown that doubles as the unknown-kid negative cache and
  survives storing freshly fetched keys, and stale keys usable
  only inside a bounded window while refreshes fail.
- SAML XML parsing refuses DOCTYPE, comments, CDATA, processing
  instructions, duplicate attributes, undeclared namespace prefixes,
  and entities beyond the five predefined ones plus numeric character
  references, so entity expansion has no foothold. Every element the
  profile reads must be in its SAML namespace URI. Exactly one
  assertion is accepted anywhere in the document (a second one
  nested in a wrapper or in KeyInfo is refused), encrypted
  assertions are refused at any depth, duplicate or malformed
  `ID` attributes anywhere are refused, unknown wrapper elements
  around the profile elements (Extensions, Advice, ...) are
  refused rather than ignored, every Signature present must
  verify, and a Signature anywhere except as a direct child of
  Response or Assertion is refused (signature-wrapping defense).
  KeyInfo in the message is ignored. Signature verification runs
  before the profile checks, every `AudienceRestriction` must
  name this SP, Destination and Recipient must equal the ACS URL
  exactly, the Response `InResponseTo` must name the pending
  request (the bearer SubjectConfirmationData one must too when
  present), Conditions must cover now with a bounded window
  (`NotBefore` may be omitted, `NotOnOrAfter` may not), an
  unsolicited response (empty pending request id) is refused,
  duplicate attribute names are refused, and the RelayState
  returned with the response is compared against the pending
  record. The integrated replay entry points record the
  response/assertion IDs until `NotOnOrAfter` plus clock skew
  and refuse a second presentation.

## Limits, stated plainly

- **No transport.** Fetching the discovery document and JWKS, posting
  to the token endpoint, and calling userinfo are the caller's job,
  over HTTPS with certificate verification, short timeouts, and no
  redirect following on token requests. Cache discovery per issuer; for JWKS use the
  `JwksCache` state machine (TTL from Cache-Control, one refresh
  per cooldown window for unknown kids, bounded stale use).
- **No storage.** Pending state, nonce, and verifier, refresh tokens,
  and session revocation lists live in the caller's store. Pending
  requests must be single-use and bound to the browser session that
  started them; refresh tokens should be rotated and reuse treated
  as compromise.
- **Session payloads are signed, not encrypted.** The client can read
  the subject, session id, and `data`. Keep secrets server-side.
- **Public-key verification is pure Blood and unaudited.** The
  Montgomery bignum, RSA, ECDSA, SHA-384/512, and exclusive-c14n
  code in this package is tested against OpenSSL-generated vectors
  and FIPS hash vectors, but it has had no independent audit and is
  not constant-time. That is acceptable for verifying public keys,
  signatures, and messages, which is all it does; there is no
  signing or private-key operation. RSA keys are accepted from 2048
  to 4096 bits with an odd exponent of at most 32 bits; PS256-family
  (RSA-PSS) and Ed448 tokens are refused.
- **WebAuthn attestation formats are `none`, `packed`
  (self and x5c chain), and `fido-u2f`; the rest fail closed.**
  tpm, android-key, android-safetynet, apple, and packed ECDAA
  are refused. Chain attestation needs caller-pinned trust
  anchors and does no revocation (CRL/OCSP) or FIDO metadata
  (MDS) lookup - the package does no network I/O, so anchor
  selection, anchor removal, and revocation policy are the
  caller's. X.509 validation refuses name-constraints and
  restricted-EKU policies it does not apply, unknown critical
  extensions, and non-printable name string types, so a chain
  relying on those fails closed rather than being half-checked.
  Authenticator and client extension outputs are
  parsed into a typed shape (`credProps`/`appid`/`largeBlob`
  checked, unknown names recorded for caller policy); acting on
  them is the caller's decision. There is no public-suffix list: the caller
  must choose an rpId that is a registrable domain. This package has
  not been tested against a real browser or hardware authenticator;
  its fixtures are generated vectors pinned in the test suite.
- **SAML signature shape is deliberately narrow.** Enveloped
  signatures with exclusive canonicalization only (including
  `InclusiveNamespaces` PrefixList): inclusive c14n, XPath/XSLT
  transforms, multiple References, detached signatures, and SHA-1
  are refused. The IdP key must be pinned by the caller from
  trusted metadata; a pinned certificate is only a key-extraction
  anchor, SAML itself does no X.509 chain/expiry/name validation
  on that pin (callers wanting it can run
  `verify_x509_certificate_chain` over the metadata chain first),
  and KeyInfo in the message is ignored. Encrypted assertions,
  IdP-initiated (unsolicited) responses, and the HTTP-Redirect
  binding (raw DEFLATE) are not supported; AuthnRequests use
  HTTP-POST. Unknown wrapper elements (Extensions, Advice) and
  conditions other than AudienceRestriction are refused.
  `verify_saml_response` without a pinned key still fails closed
  by design. Not yet tested against a live IdP; fixtures are
  generated signed documents, including pretty-printed and
  InclusiveNamespaces ones, cross-checked against an independent
  canonicalization implementation.
- **Unaudited.** This package and the standard library crypto it
  builds on have not had an independent security audit. Review the
  code, pin exact versions, and test against your provider before
  relying on it for production sign-in.

## Canonical session and CSRF format (v1)

Session and CSRF values use one wire format, shared byte for byte
across the stack. Golden vectors in the test suite pin it: a value
minted by any conforming implementation verifies in every other,
and the deterministic minting functions (`create_session`,
`csrf_token`) produce identical strings from identical inputs.

- **Session value:** `v1.<base64url payload>.<base64url MAC>`. The
  payload is six newline-separated fields: `1`, issued-at,
  expires-at, session id, base64url(subject), base64url(data).
  `MAC = HMAC-SHA256(key, "bloodstack/session/v1\n" + cookie-name
  + "\n" + payload-base64url)`, so a value minted for one cookie
  cannot be replayed as another. The payload is readable by the
  client; keep secrets out of `data`.
- **CSRF token:** `v1.<expires-at>.<base64url random>.<base64url
  MAC>`, with `MAC = HMAC-SHA256(key, "bloodstack/csrf/v1\n" +
  session-id + "\n" + expires-at + "\n" + random-base64url)`.
  Rotating the session id on sign-in invalidates earlier tokens.
  Send the token in a form field or a custom header, never a URL.
- **Bounds:** keys 32–512 bytes; entropy 32–64 bytes of operating-
  system randomness; session TTL 60–2,592,000 seconds; CSRF TTL
  60–86,400 seconds; subject 1–255 bytes, data at most 2,048
  bytes, neither containing control characters.
- **Verification:** strict base64url (no padding, canonical
  trailing bits), MAC compared in constant time before any payload
  field is trusted, canonical integer fields, issue-time and
  expiry checks, and plain-`bool` CSRF results so callers cannot
  build an error oracle. Every parse failure fails closed.
- **API:** `create_session` / `create_session_random`,
  `verify_session`, `verify_session_keys` (every key tried, so
  timing does not reveal which matched), `rotate_session`
  (verify, then re-issue under the newest key with a fresh session
  id), `csrf_token` / `csrf_token_random`, `verify_csrf`,
  `verify_double_submit`, and strict cookie helpers
  (`cookie_header`, `session_cookie_header`,
  `clear_session_cookie_header`, `cookie_value`) with `__Host-`
  prefix rules and duplicate-cookie refusal. Session cookies are
  always `Secure; HttpOnly; SameSite=Lax; Path=/` by default.

## Development

```sh
blood test    # 96 tests declared in source (91 in tests.blood +
              # 5 in fuzz_tests.blood): PKCE vector, flow, JWT incl.
              # RS256/ES256,
              # JWKS, RSA/ECDSA/SHA-512 vectors, session, CSRF,
              # CBOR/COSE vectors, deterministic CBOR/JWT/XML parser
              # fuzz, fail-closed WebAuthn/OIDC/SAML negatives
              # (fuzz_tests.blood), WebAuthn ceremonies (EdDSA,
              # ES256, ES384, RS256), signed SAML responses
blood check
cd examples && blood run     # the example in main.blood
python3 examples/interop_check.py   # Python stdlib cross-checks
```

### Interop checks

`examples/interop_check.py` (Python standard library only) recomputes
every interop fixture asserted in `tests.blood`, so the two suites
agreeing means both implementations produce and accept the same
bytes:

| Area | Fixture | Direction |
| --- | --- | --- |
| JWS HS256 | RFC 7515 Appendix A.1 | both recompute the signature |
| PKCE S256 | RFC 7636 Appendix B, plus a second pair | both derive the challenge |
| ID token HS256 | Python `hmac`/`hashlib` token, header keys reordered | Python signs, Blood verifies; Blood signing matches Python byte for byte |
| ID token EdDSA | RFC 8037 JWK, pure-Python Ed25519 in the harness | Python signs, Blood verifies |
| OIDC discovery | JSON document with extra provider fields | Python writes, Blood parses and pins |
| WebAuthn | COSE_Key for the RFC 8037 key and a `none` attestation object, CBOR-encoded in Python | Python encodes, Blood decodes and verifies registration |

Limits: these are local fixtures. No live identity provider,
browser, or authenticator is contacted, and RS256/ES256 have no
Python cross-check because the standard library has no asymmetric
crypto; those algorithms stay covered by the Blood-side vectors in
`tests.blood`. Test against your provider and authenticators before
relying on this in production.

## License

MIT (`SPDX-License-Identifier: MIT`; see [LICENSE](LICENSE) and
[NOTICE](NOTICE)).
