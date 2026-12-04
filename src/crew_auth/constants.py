"""Named constants for the datacrew token-verification contract.

These mirror the issuer's mint side, which is implemented outside this
package. crew_auth implements only the Python verify side of that same
contract — it does not (and cannot) guarantee the two stay in sync.

Deliberately NOT solved here: cross-language constant drift between this
file and the mint side. Keeping every issuer/URL/algorithm value as a named
constant in exactly one place — here — is what makes a contract check
tractable: there is one obvious place to look, not values scattered through
the code.
"""

from __future__ import annotations

# --- JWT shape ---------------------------------------------------------
JWT_ISSUER = "https://datacrew.space"
JWT_ALGORITHM = "RS256"
JWT_LEEWAY_SECONDS = 60
TOKEN_PREFIX = "dc_"

# --- OAuth 2 access tokens (RFC 9068) ------------------------------------
# The `typ` JOSE header that marks a bare JWT as an OAuth 2 access token.
#
# Load-bearing, not decorative. datacrew.space signs four token shapes with
# ONE key: a `dc_` credential, an SSO handoff token, an entitlement
# assertion, and an access token. Three of them carry `sub`, so a verifier
# that checks the signature and skips `typ` accepts all of them wherever it
# accepts one. The `dc_` prefix separates the credential; `typ` is what
# separates the other three.
#
# RFC 9068 §2.1 permits the media type with or without its `application/`
# prefix, so both spellings are accepted.
ACCESS_TOKEN_TYP = "at+jwt"
ACCESS_TOKEN_TYP_FULL = "application/at+jwt"

# --- JWKS (signing keys) ------------------------------------------------
JWKS_URL = "https://datacrew.space/.well-known/jwks.json"
# 1h — matches the JWKS endpoint's own `Cache-Control: public, max-age=3600`.
JWKS_CACHE_TTL_SECONDS = 3600.0

# --- Active-jti manifest -----------------------------------------
ACTIVE_JTI_URL = "https://datacrew.space/.well-known/dc-active-jti.json"
# 5min — matches `Cache-Control: public, max-age=300`; shorter than JWKS's
# 1h because token revocation needs to propagate fast.
ACTIVE_JTI_CACHE_TTL_SECONDS = 300.0

# --- HTTP ----------------------------------------------------------------
HTTP_TIMEOUT_SECONDS = 5.0

# --- mdrag delegated-token protocol (RFC 8693) ---------------------------
# Mirrors mdrag's `capabilities.access.app_models` and the apps/users routers.
APP_CREDENTIAL_HEADER = "X-DC-App-Credential"
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
SUBJECT_DC_TOKEN = "urn:datacrew:token-type:dc_token"
SUBJECT_WIKI_ASSERTION = "urn:datacrew:token-type:wiki_assertion"
SUBJECT_DELEGATED_TOKEN = "urn:datacrew:token-type:delegated_token"
DELEGATED_TOKEN_PREFIX = "dcd_"
APP_TOKEN_PATH = "/api/v1/apps/token"
WHOAMI_PATH = "/api/v1/users/me"
