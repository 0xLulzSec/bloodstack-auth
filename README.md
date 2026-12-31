# bloodstack-auth

OAuth 2.0 authorization-code flow with PKCE, OpenID Connect discovery
parsing and ID-token verification, signed session cookies, and CSRF
tokens for Blood applications. Pure Blood, no dependencies beyond the
standard library, and no network I/O of its own: the package builds and
validates every message, and the caller moves bytes over HTTPS.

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
- **ID-token verification.** HS256 and EdDSA, including JWKS key
  selection by `kid` for `oct` and OKP Ed25519 keys. Issuer, audience,
  `azp`, nonce, `exp`, `iat`, `nbf`, `auth_time`, and a 24-hour
  lifetime cap are all checked, and signatures are verified before any
  claim is trusted.
- **Signed session cookies.** Versioned `v1.` values carrying an
  HMAC-SHA256 over a domain label, the cookie name, and the payload;
  expiry and issue-time checks; key rotation across up to eight keys;
  `__Host-` prefix rules; Secure, HttpOnly, SameSite=Lax by default.
- **CSRF defense.** Synchronizer tokens bound to the session id with
  their own expiry, a double-submit comparison, exact Origin checking,
  and Fetch Metadata (`Sec-Fetch-Site`) checking.

## Install

```bash
blood pkg add github:0xLulzSec/bloodstack-auth@v0.1.0 --name bloodstack_auth
```

Grant the `Random` capability on the dependency edge; the package uses it for state, nonce, verifier, session, and CSRF entropy.

Or vendor the package and add it as a path dependency in `package.blood`.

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
    discovery, client_id, redirect_uri, client_secret, ["openid", "profile"])
let pending = bloodstack_auth.begin_auth_random(client, now, 600)?

// On the callback, exactly once, then discard the pending request:
let callback = bloodstack_auth.parse_callback(query, pending, now)?
let exchange = bloodstack_auth.token_request(client, callback.code, pending.code_verifier)?
// Send exchange.method/url/body over HTTPS, without following
// redirects, then parse the response body:
let tokens = bloodstack_auth.parse_token_response(response_body, now)?
let claims = bloodstack_auth.verify_id_token_hs256(
    tokens.id_token, secret, issuer, client_id, pending.nonce, now, 60)?
```

`now` is Unix seconds from the caller's clock. Functions that draw
randomness declare `needs { std.sys.Random }` and can fail with
`std.os.Errno`; everything else returns `Result<_, str>` and performs
no I/O, which keeps the whole flow deterministic under test.

A complete runnable walkthrough lives in `main.blood` (`blood run`)
and is explained in `examples/README.md`.

## Security properties

- PKCE `plain` is refused; only S256 challenges are produced or
  accepted, and discovery documents that fail to advertise S256 are
  rejected.
- Endpoints, redirect URIs, and issuers must be HTTPS. Plain HTTP is
  accepted only on loopback hosts (`localhost`, `127.0.0.1`, `[::1]`)
  for local development. Fragments, userinfo, spaces, and control
  characters in URLs are refused, as are header-injection attempts in
  tokens.
- JWT `alg` is an allowlist, never a hint taken from the token:
  HS256 verifiers reject every other alg, including `none` and RS256
  tokens carrying a valid HMAC, and the JWKS verifier additionally
  requires the key type to match the alg and the key `use` to be
  signing. A `crit` header is refused.
- JSON is parsed strictly: duplicate keys, wrong field types, and
  trailing content are errors, for discovery documents, token
  responses, JWKS, JWT headers and payloads, and session payloads.
- Base64url decoding is canonical: padding, foreign characters, and
  non-zero trailing bits are rejected, so encodings cannot be
  smuggled past signature checks in a second form.
- Every secret comparison (state, nonce, MACs, signatures, CSRF
  tokens, origins) goes through the constant-time comparison in
  `std.crypto`. CSRF verification returns a plain `bool` so callers
  cannot build an error oracle.
- Keys and shared secrets must be at least 32 bytes. Session and CSRF
  MACs are domain-separated and bound to the cookie name and session
  id respectively, so values cannot be replayed across purposes, and
  rotating the session id at sign-in invalidates earlier CSRF tokens.
- Size caps apply to URLs, queries, JSON documents, tokens, cookies,
  and claim values throughout.

## Limits, stated plainly

- **RS256 and ES256 ID tokens cannot be verified.** The Blood
  standard library's crypto module provides SHA-256, HMAC, and
  Ed25519, but no RSA or ECDSA verification, so this package verifies
  HS256 and EdDSA only and fails closed with an explicit
  unsupported-alg error for anything else. Many hosted providers sign
  ID tokens with RS256 by default; against such a provider the
  authorization flow, discovery parsing, and token exchange here work,
  but ID-token verification will refuse the token until the provider
  is configured for HS256 with a strong shared secret or for EdDSA.
  Do not work around this by trusting an unverified token.
- **No transport.** Fetching the discovery document and JWKS, posting
  to the token endpoint, and calling userinfo are the caller's job,
  over HTTPS with certificate verification, short timeouts, and no
  redirect following on token requests. Cache discovery and JWKS per
  issuer; refetch when a token names an unknown `kid`.
- **No storage.** Pending state, nonce, and verifier, refresh tokens,
  and session revocation lists live in the caller's store. Pending
  requests must be single-use and bound to the browser session that
  started them; refresh tokens should be rotated and reuse treated
  as compromise.
- **Session payloads are signed, not encrypted.** The client can read
  the subject, session id, and `data`. Keep secrets server-side.
- **Unaudited.** This package and the standard library crypto it
  builds on have not had an independent security audit. Review the
  code, pin exact versions, and test against your provider before
  relying on it for production sign-in.

## Development

```sh
blood test    # 26 tests: PKCE vector, flow, JWT, JWKS, session, CSRF
blood check
blood run     # the example in main.blood
```

## License

MIT. See `LICENSE`.
