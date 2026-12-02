"""Exception hierarchy for crew_auth token verification.

Design decision: the hierarchy is a ``reason``-tagged base exception (cheap to
match against in a web-framework adapter, easy to log and count by
``reason``), split into two subclasses so a caller can distinguish "this specific token is bad"
(ordinary auth failure, 401-shaped) from "the trust store itself could not
be loaded and was never populated" (a service-side fault, 503-shaped —
a fail-closed posture for a cold JWKS cache, extended to the active-jti
manifest). The split exists because there are two independently-cacheable
trust stores that can each fail.
"""

from __future__ import annotations


class DatacrewAuthError(Exception):
    """Base class for all crew_auth verification failures.

    ``reason`` is a short, stable, machine-readable tag (e.g. ``"expired"``,
    ``"unknown_kid"``, ``"revoked_jti"``) suitable for logging or metrics
    without leaking token contents.
    """

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class TokenInvalidError(DatacrewAuthError):
    """The token itself failed verification.

    Covers: wrong/missing ``dc_`` prefix, legacy opaque (no-dots) shape,
    malformed JWT, missing/unknown ``kid``, bad signature, wrong ``iss``/
    ``aud``, expired ``exp`` (user tokens only), missing required scope,
    missing/empty ``jti``, and a ``jti`` absent from the active-jti manifest
    (revoked or unknown). All of these mean "reject this token" — callers
    should treat them uniformly (e.g. as a 401).
    """


class TrustStoreUnavailableError(DatacrewAuthError):
    """The JWKS or active-jti manifest could not be fetched, and no cached
    copy of it has ever been obtained.

    This is a service-side fault, not evidence that any particular token is
    bad — hard fail-closed (never default to
    "no data to check against, so accept"). Callers may want to surface this
    distinctly from ``TokenInvalidError`` (e.g. 503 instead of 401).
    """


class IssuerConfigurationError(DatacrewAuthError):
    """The set of trusted issuers handed to ``Verifier`` is unusable.

    Raised at construction (empty set, duplicate issuer URL, an entry with no
    audience), never while verifying a token, so a bad deployment fails at
    startup rather than on the first request.
    """
