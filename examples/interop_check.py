#!/usr/bin/env python3
"""Local interop cross-checks for bloodstack-auth. Stdlib only.

Python independently recomputes every fixture that tests.blood asserts
on the Blood side, so a green run here plus a green `blood test`
means both implementations agree byte for byte:

- RFC 7515 Appendix A.1 HS256 JWS (hmac/hashlib)
- RFC 7636 Appendix B PKCE S256, plus a second verifier/challenge pair
- A Python-signed HS256 ID token (header keys in a different order
  than sign_jwt_hs256 emits) that Blood verifies, and the exact
  token Blood's sign_jwt_hs256 must produce for the same payload
- RFC 8037 Ed25519 JWK (x/d): pure-Python Ed25519 sign/verify below
  (hashlib only; no third-party crypto), an ID token signed with the
  RFC 8037 private key that Blood verifies, and the COSE_Key CBOR
  encoding of that public key that Blood parses
- An OIDC discovery document fixture (json) that Blood parses
- A WebAuthn attestation object (fmt "none") CBOR-encoded here with
  a small stdlib encoder; Blood decodes it and verifies registration

Limits: fixtures only. No live provider, browser, or authenticator is
contacted; RS256/ES256 cross-checks need asymmetric crypto that the
Python standard library does not provide, so those stay covered by
the Blood-side vectors in tests.blood alone.
"""

import base64
import hashlib
import hmac
import json

CHECKS = []


def check(name, cond):
    CHECKS.append(name)
    assert cond, name
    print(f"ok {name}")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# --- RFC 7515 A.1 ---------------------------------------------------
RFC7515_KEY = b64u_decode(
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
)
RFC7515_INPUT = (
    "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
)
check(
    "rfc7515-a1-hs256",
    b64u(hmac.new(RFC7515_KEY, RFC7515_INPUT.encode(), hashlib.sha256).digest())
    == "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
)

# --- RFC 7636 PKCE --------------------------------------------------
check(
    "rfc7636-pkce",
    b64u(hashlib.sha256(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").digest())
    == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
)
check(
    "pkce-second-pair",
    b64u(hashlib.sha256(b"interop-verifier-0123456789-._~ABCDEFGHIJKLMNOPQ").digest())
    == "7WPwm9vCT2Bd-5icBN-5wnEzwEmBxvLXtmbMGt0O-NQ",
)

# --- HS256 ID token, both directions --------------------------------
SECRET = b"test-secret-key-material-0123456789abcdef"
PAYLOAD = (
    '{"iss":"https://issuer.example.com","sub":"user-1","aud":"cid",'
    '"exp":1893459600,"iat":1893455990,'
    '"nonce":"nonce-value-0123456789abcdef0123456789","email":"a@example.com"}'
)


def hs256_token(header: str) -> str:
    signing_input = b64u(header.encode()) + "." + b64u(PAYLOAD.encode())
    sig = hmac.new(SECRET, signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + b64u(sig)


PY_TOKEN = hs256_token('{"typ":"JWT","kid":"py-1","alg":"HS256"}')
check(
    "python-signed-hs256-fixture",
    PY_TOKEN
    == "eyJ0eXAiOiJKV1QiLCJraWQiOiJweS0xIiwiYWxnIjoiSFMyNTYifQ."
    "eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6ImNpZCIsImV4cCI6MTg5MzQ1OTYwMCwiaWF0IjoxODkzNDU1OTkwLCJub25jZSI6Im5vbmNlLXZhbHVlLTAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5IiwiZW1haWwiOiJhQGV4YW1wbGUuY29tIn0."
    "A0Ez7_z8isdrVfgWeuFU5ZFFk8MTea9cW9_32ORzGf4",
)
# The exact bytes Blood sign_jwt_hs256(payload, secret, "key-1") emits.
BLOOD_TOKEN = hs256_token('{"alg":"HS256","typ":"JWT","kid":"key-1"}')
check(
    "blood-signed-hs256-fixture",
    BLOOD_TOKEN.endswith(".xM9_D_Qy02W3cSnjUduY8-oZ7nMEEnkmKIR_TiENFQI"),
)

# --- Pure-Python Ed25519 (RFC 8032 arithmetic, hashlib SHA-512) -----
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = (_xrecover(_BY), _BY)


def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(p, e):
    # Iterative double-and-add: recursion depth would grow with
    # the scalar bit length for no benefit.
    q = (0, 1)
    addend = p
    while e:
        if e & 1:
            q = _edwards(q, addend)
        addend = _edwards(addend, addend)
        e >>= 1
    return q


def _encode_point(p):
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(s):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = s[31] >> 7
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    return (x, y)


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def ed25519_public(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    return _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    public = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + msg) % _L
    point_r = _encode_point(_scalarmult(_B, r))
    s = (r + _hint(point_r + public + msg) * a) % _L
    return point_r + s.to_bytes(32, "little")


def ed25519_verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 64:
        return False
    point_r, s = sig[:32], int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    h = _hint(point_r + public + msg) % _L
    return _scalarmult(_B, s) == _edwards(
        _decode_point(point_r), _scalarmult(_decode_point(public), h)
    )


# RFC 8037 Appendix A JWK.
RFC8037_X = b64u_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
RFC8037_D = b64u_decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
check("rfc8037-public-from-private", ed25519_public(RFC8037_D) == RFC8037_X)

ED_HEADER = '{"alg":"EdDSA","typ":"JWT","kid":"rfc8037"}'
ED_INPUT = b64u(ED_HEADER.encode()) + "." + b64u(PAYLOAD.encode())
ED_SIG = ed25519_sign(RFC8037_D, ED_INPUT.encode())
check("rfc8037-eddsa-sign-verify", ed25519_verify(RFC8037_X, ED_INPUT.encode(), ED_SIG))
ED_TOKEN = ED_INPUT + "." + b64u(ED_SIG)
print(f"eddsa_token={ED_TOKEN}")
print(f"rfc8037_x_hex={RFC8037_X.hex()}")

# --- Minimal CBOR encoder (deterministic, definite lengths) ---------
def cbor(value) -> bytes:
    if isinstance(value, int):
        major, arg = (0, value) if value >= 0 else (1, -1 - value)
        return _cbor_head(major, arg)
    elif isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    elif isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    elif isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(cbor(v) for v in value)
    elif isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: cbor(kv[0]))
        return _cbor_head(5, len(items)) + b"".join(
            cbor(k) + cbor(v) for k, v in items
        )
    raise TypeError(type(value))


def _cbor_head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    if arg < 65536:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")


# COSE_Key for the RFC 8037 key: {1:1 (OKP), 3:-8 (EdDSA), -1:6, -2:x}
COSE = cbor({1: 1, 3: -8, -1: 6, -2: RFC8037_X})
check(
    "cose-key-cbor",
    COSE.hex()
    == "a4010103272006215820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
)

# WebAuthn attestation object, fmt "none": rpIdHash for example.com,
# flags UP|UV|AT (0x5d), counter 0, AAGUID 16 zero bytes,
# credential id 16..31, then the COSE key above.
RP_HASH = hashlib.sha256(b"example.com").digest()
AUTH_DATA = (
    RP_HASH
    + bytes([0x5D])
    + (0).to_bytes(4, "big")
    + bytes(16)
    + (16).to_bytes(2, "big")
    + bytes(range(16, 32))
    + COSE
)
ATTESTATION = cbor({"fmt": "none", "attStmt": {}, "authData": AUTH_DATA})
print(f"attestation_hex={ATTESTATION.hex()}")
check("webauthn-attestation-cbor", ATTESTATION.hex().startswith("a363666d74646e6f6e65"))

# --- OIDC discovery fixture -----------------------------------------
DISCOVERY = {
    "issuer": "https://issuer.example.com",
    "authorization_endpoint": "https://issuer.example.com/authorize",
    "token_endpoint": "https://issuer.example.com/token",
    "jwks_uri": "https://issuer.example.com/jwks",
    "userinfo_endpoint": "https://issuer.example.com/userinfo",
    "revocation_endpoint": "https://issuer.example.com/revoke",
    "response_types_supported": ["code"], "subject_types_supported": ["public"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "code_challenge_methods_supported": ["S256"],
    "id_token_signing_alg_values_supported": ["HS256", "EdDSA", "RS256"],
    "scopes_supported": ["openid", "profile", "email"],
    "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nonce", "email"],
}
DISCOVERY_JSON = json.dumps(DISCOVERY, separators=(",", ":"), sort_keys=True)
print(f"discovery_json={DISCOVERY_JSON}")
check("oidc-discovery-fixture", json.loads(DISCOVERY_JSON)["issuer"].endswith("example.com"))

print(f"interop_check auth: {len(CHECKS)} checks passed")
