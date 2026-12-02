"""crew_auth — unified datacrew ``dc_`` JWT verification.

Single public entry point: ``verify_datacrew_token()``. Implements the
JWKS-based signature/``iss``/``aud``/scope verification and the active-jti
revocation check. See the package README for the
two-cache design (JWKS 1h TTL / active-jti 5min TTL, both
stale-while-revalidate, both hard fail-closed if never cached).
"""

from __future__ import annotations

from crew_auth.claims import VerifiedClaims as VerifiedClaims
from crew_auth.constants import ACCESS_TOKEN_TYP as ACCESS_TOKEN_TYP
from crew_auth.constants import ACTIVE_JTI_URL as ACTIVE_JTI_URL
from crew_auth.constants import JWKS_URL as JWKS_URL
from crew_auth.constants import JWT_ISSUER as JWT_ISSUER
from crew_auth.exceptions import DatacrewAuthError as DatacrewAuthError
from crew_auth.exceptions import IssuerConfigurationError as IssuerConfigurationError
from crew_auth.exceptions import TokenInvalidError as TokenInvalidError
from crew_auth.exceptions import TrustStoreUnavailableError as TrustStoreUnavailableError
from crew_auth.issuers import DATACREW_ISSUER as DATACREW_ISSUER
from crew_auth.issuers import IssuerConfig as IssuerConfig
from crew_auth.issuers import datacrew_issuer as datacrew_issuer
from crew_auth.verify import Verifier as Verifier
from crew_auth.verify import verify_datacrew_token as verify_datacrew_token

__all__ = [
    "ACCESS_TOKEN_TYP",
    "ACTIVE_JTI_URL",
    "DATACREW_ISSUER",
    "JWKS_URL",
    "JWT_ISSUER",
    "DatacrewAuthError",
    "IssuerConfig",
    "IssuerConfigurationError",
    "TokenInvalidError",
    "TrustStoreUnavailableError",
    "VerifiedClaims",
    "Verifier",
    "datacrew_issuer",
    "verify_datacrew_token",
]
