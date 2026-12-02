# Changelog

## Unreleased

- A non-string or blank `sub` or `email` claim is refused with `TokenInvalidError` (reason `invalid_claim`) instead of raising a bare error.
- An email-shaped `sub` is recognised after NFKC normalisation, so a fullwidth `@` (U+FF20) counts as an email.

## 0.4.0

First release under the name `crew-auth` (import `crew_auth`), cut from the 0.4.0 source of the
package's earlier name. The public API and every wire-level name (issuer, `dc_` prefix, `at+jwt`,
key-set and active-`jti` URLs, claim names) are unchanged.

- `VerifiedClaims.user_id` uses the issuer's `user_id` claim for entries with `user_id_claim`
  (the built-in datacrew.space entry); `claims.sub` stays the raw subject. New refusal reason
  `invalid_user_id`. New field `user_id_immutable`.
- Multi-issuer `Verifier`, `IssuerConfig` and `datacrew_issuer()`.
- Supported module-level names in `crew_auth.jwks` and `crew_auth.active_jti` kept compatible with 0.2.0.
- Requires Python 3.13 or newer (the earlier name supported 3.11).
