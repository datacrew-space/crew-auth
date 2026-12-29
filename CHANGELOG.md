# Changelog

## [0.7.0](https://github.com/datacrew-space/crew-auth/compare/v0.6.0...v0.7.0) (2026-12-29)


### Features

* delegated-token client for mdrag exchange, refresh and whoami ([#22](https://github.com/datacrew-space/crew-auth/issues/22)) ([9352ac1](https://github.com/datacrew-space/crew-auth/commit/9352ac168cf60a26f8f2244a6f56c7ec9c3a2dca))
* initial import of crew-auth 0.4.0 ([8e549f5](https://github.com/datacrew-space/crew-auth/commit/8e549f560157a9dc0686ee6fd91a4fd645d3c7c6))
* read-only pluggable credential store with an Infisical plugin ([#31](https://github.com/datacrew-space/crew-auth/issues/31)) ([dede84b](https://github.com/datacrew-space/crew-auth/commit/dede84b591b68851a4ac81313baaad1ab22151c9))


### Bug Fixes

* refuse non-string sub/email claims and normalise email-shaped subs (NFKC) ([#9](https://github.com/datacrew-space/crew-auth/issues/9)) ([a1d1cfb](https://github.com/datacrew-space/crew-auth/commit/a1d1cfb1090b0d7d5c0b1106d2041aca866a99f4))


### Documentation

* **license:** name DataCrew LLC as the copyright holder ([#33](https://github.com/datacrew-space/crew-auth/issues/33)) ([f3fbb64](https://github.com/datacrew-space/crew-auth/commit/f3fbb64942dcd6828d681bc58c6732700364c741))
* point AGENTS.md at the parent repo ([#20](https://github.com/datacrew-space/crew-auth/issues/20)) ([07ff945](https://github.com/datacrew-space/crew-auth/commit/07ff9450adab9396ae43ecf7bb6d39c1c6a227a5))
* prepare for public visibility (outsider install, no private org names) ([#26](https://github.com/datacrew-space/crew-auth/issues/26)) ([6ded245](https://github.com/datacrew-space/crew-auth/commit/6ded245ad6bb915e2687b63798fff9c0a3a60816))

## [0.6.0](https://github.com/datacrew-space/crew-auth/compare/v0.5.0...v0.6.0) (2026-12-28)


### Features

* delegated-token client for mdrag exchange, refresh and whoami ([#22](https://github.com/datacrew-space/crew-auth/issues/22)) ([9352ac1](https://github.com/datacrew-space/crew-auth/commit/9352ac168cf60a26f8f2244a6f56c7ec9c3a2dca))
* initial import of crew-auth 0.4.0 ([8e549f5](https://github.com/datacrew-space/crew-auth/commit/8e549f560157a9dc0686ee6fd91a4fd645d3c7c6))
* read-only pluggable credential store with an Infisical plugin ([#31](https://github.com/datacrew-space/crew-auth/issues/31)) ([dede84b](https://github.com/datacrew-space/crew-auth/commit/dede84b591b68851a4ac81313baaad1ab22151c9))


### Bug Fixes

* refuse non-string sub/email claims and normalise email-shaped subs (NFKC) ([#9](https://github.com/datacrew-space/crew-auth/issues/9)) ([a1d1cfb](https://github.com/datacrew-space/crew-auth/commit/a1d1cfb1090b0d7d5c0b1106d2041aca866a99f4))


### Documentation

* **license:** name DataCrew LLC as the copyright holder ([#33](https://github.com/datacrew-space/crew-auth/issues/33)) ([f3fbb64](https://github.com/datacrew-space/crew-auth/commit/f3fbb64942dcd6828d681bc58c6732700364c741))
* point AGENTS.md at the parent repo ([#20](https://github.com/datacrew-space/crew-auth/issues/20)) ([07ff945](https://github.com/datacrew-space/crew-auth/commit/07ff9450adab9396ae43ecf7bb6d39c1c6a227a5))
* prepare for public visibility (outsider install, no private org names) ([#26](https://github.com/datacrew-space/crew-auth/issues/26)) ([6ded245](https://github.com/datacrew-space/crew-auth/commit/6ded245ad6bb915e2687b63798fff9c0a3a60816))

## [0.5.0](https://github.com/datacrew-space/crew-auth/compare/v0.4.0...v0.5.0) (2026-12-28)


### Features

* delegated-token client for mdrag exchange, refresh and whoami ([#22](https://github.com/datacrew-space/crew-auth/issues/22)) ([9352ac1](https://github.com/datacrew-space/crew-auth/commit/9352ac168cf60a26f8f2244a6f56c7ec9c3a2dca))
* initial import of crew-auth 0.4.0 ([8e549f5](https://github.com/datacrew-space/crew-auth/commit/8e549f560157a9dc0686ee6fd91a4fd645d3c7c6))
* read-only pluggable credential store with an Infisical plugin ([#31](https://github.com/datacrew-space/crew-auth/issues/31)) ([dede84b](https://github.com/datacrew-space/crew-auth/commit/dede84b591b68851a4ac81313baaad1ab22151c9))


### Bug Fixes

* refuse non-string sub/email claims and normalise email-shaped subs (NFKC) ([#9](https://github.com/datacrew-space/crew-auth/issues/9)) ([a1d1cfb](https://github.com/datacrew-space/crew-auth/commit/a1d1cfb1090b0d7d5c0b1106d2041aca866a99f4))


### Documentation

* **license:** name DataCrew LLC as the copyright holder ([#33](https://github.com/datacrew-space/crew-auth/issues/33)) ([f3fbb64](https://github.com/datacrew-space/crew-auth/commit/f3fbb64942dcd6828d681bc58c6732700364c741))
* point AGENTS.md at the parent repo ([#20](https://github.com/datacrew-space/crew-auth/issues/20)) ([07ff945](https://github.com/datacrew-space/crew-auth/commit/07ff9450adab9396ae43ecf7bb6d39c1c6a227a5))
* prepare for public visibility (outsider install, no private org names) ([#26](https://github.com/datacrew-space/crew-auth/issues/26)) ([6ded245](https://github.com/datacrew-space/crew-auth/commit/6ded245ad6bb915e2687b63798fff9c0a3a60816))

## 0.4.0

First release under the name `crew-auth` (import `crew_auth`), cut from the 0.4.0 source of the
package's earlier name. The public API and every wire-level name (issuer, `dc_` prefix, `at+jwt`,
key-set and active-`jti` URLs, claim names) are unchanged.

- `VerifiedClaims.user_id` uses the issuer's `user_id` claim for entries with `user_id_claim`
  (the built-in datacrew.space entry); `claims.sub` stays the raw subject. New refusal reason
  `invalid_user_id`. New field `user_id_immutable`.
- Multi-issuer `Verifier`, `IssuerConfig` and `datacrew_issuer()`.
- Supported module-level names in `crew_auth.jwks` and `crew_auth.active_jti` kept compatible with 0.2.0.
- A non-string or blank `sub` or `email` claim is refused with `TokenInvalidError` (reason `invalid_claim`) instead of raising a bare error.
- An email-shaped `sub` is recognised after NFKC normalisation, so a fullwidth `@` (U+FF20) counts as an email.
- Requires Python 3.13 or newer (the earlier name supported 3.11).
