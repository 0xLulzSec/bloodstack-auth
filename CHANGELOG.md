# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## [Unreleased]

## [0.1.0] - 2026-12-31

### Added

- Authorization-code flow with PKCE (S256), state and nonce handling, and callback validation.
- OpenID Connect discovery parsing with issuer pinning and ID-token verification.
- Signed session cookies with expiry and key rotation.
- CSRF synchronizer tokens, Origin checking, and Fetch Metadata checking.

Tested with Blood toolchain 0.0.28.
