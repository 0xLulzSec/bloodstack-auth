# Example

`main.blood` in the package root walks the whole sign-in flow against
a placeholder provider at `issuer.example.com`. Run it from the
package root:

```sh
cd examples && blood run
```

It prints the authorization redirect URL (with fresh 256-bit state
and nonce and an S256 code challenge), the token-exchange request to
send, the verified ID-token subject, the session `Set-Cookie` header,
and a CSRF verification result.

Two steps are simulated so the example runs offline: the discovery
document is an inline string instead of an HTTPS fetch, and the ID
token is signed locally with a throwaway secret instead of arriving
from the provider. In a real application the caller fetches
`discovery_url(issuer)` and the JWKS over HTTPS, posts the token
request without following redirects, and verifies the provider-signed
ID token with `verify_id_token_hs256`, `verify_id_token_eddsa`,
`verify_id_token_rs256`, `verify_id_token_es256`, or
`verify_id_token_jwks` (which also covers RS384/RS512 and
ES384/ES512). The pending request from `begin_auth_random`
must be stored server-side, bound to the browser session, used once,
and discarded after the callback.
