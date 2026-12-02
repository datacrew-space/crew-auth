"""Trusted-issuer configuration for the multi-issuer verifier."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

from crew_auth.constants import ACTIVE_JTI_URL, JWKS_URL, JWT_ISSUER
from crew_auth.exceptions import IssuerConfigurationError


@dataclass(frozen=True)
class IssuerConfig:
    """One issuer a deployment trusts.

    Attributes:
        issuer: The exact ``iss`` value the issuer's tokens carry. Matched by
            string equality (no normalisation, so ``https://x`` and
            ``https://x/`` are different issuers).
        jwks_url: Where the issuer publishes its RS256 signing keys. A JWKS URL
            is configured directly; OIDC discovery is not performed.
        audience: The audience(s) this deployment accepts from this issuer.
            ``None`` (the caller supplies it per call) exists only for the
            built-in ``DATACREW_ISSUER`` used by ``verify_datacrew_token``;
            ``Verifier`` refuses it. An empty string, an empty sequence, or a sequence with an
            empty member is refused here.
        active_jti_url: Optional active-``jti`` manifest. With it, ``dc_``
            credentials from this issuer are accepted and checked against the
            manifest (fail closed on a cold cache). Without it, ``dc_``
            credentials from this issuer are refused and nothing is fetched.
        allow_email_subject: Legacy compatibility. datacrew.space access tokens
            carry the user's email in ``sub``, which is mutable and so not an
            immutable user id. Entries leave this ``False`` (the safe default):
            a ``sub`` that is the ``email`` claim, or contains ``@``, is
            refused as a user id.
        user_id_claim: Honour the ``user_id`` claim as ``VerifiedClaims.user_id``
            (crew-auth 0.4.0). Off by default; on for ``DATACREW_ISSUER`` (so
            ``datacrew_issuer()`` inherits it) because datacrew.space mints that
            claim. It is independent of ``allow_email_subject``: a custom entry
            with only ``allow_email_subject=True`` ignores the claim. When on,
            a valid claim is the ``user_id``, ``VerifiedClaims.user_id_immutable``
            is ``True``, and a non-email ``sub`` that differs from it is refused
            (``reason="invalid_user_id"``).
    """

    issuer: str
    jwks_url: str
    audience: str | tuple[str, ...] | None = None
    active_jti_url: str | None = None
    allow_email_subject: bool = False
    user_id_claim: bool = False

    def __post_init__(self) -> None:
        if self.audience is not None and (not self.audiences() or not all(self.audiences())):
            raise IssuerConfigurationError(f"issuer {self.issuer!r} has an empty audience", reason="no_audience")

    def audiences(self) -> list[str]:
        if self.audience is None:
            return []
        return [self.audience] if isinstance(self.audience, str) else list(self.audience)


def audience_list(audience: str | Iterable[str]) -> list[str]:
    return [audience] if isinstance(audience, str) else list(audience)


# Today's hard-coded values, as one configured entry. The audience is left to
# the caller because ``verify_datacrew_token(token, audience=...)`` takes it
# per call.
DATACREW_ISSUER = IssuerConfig(
    issuer=JWT_ISSUER,
    jwks_url=JWKS_URL,
    audience=None,
    active_jti_url=ACTIVE_JTI_URL,
    allow_email_subject=True,
    user_id_claim=True,
)


def datacrew_issuer(*, audience: str | Iterable[str]) -> IssuerConfig:
    """The datacrew.space entry for ``Verifier``, accepting ``audience``.

    Built from the same constants and settings as ``DATACREW_ISSUER`` (issuer,
    JWKS URL, active-jti manifest, ``allow_email_subject``), so an app that
    trusts datacrew.space next to another issuer never copies those URLs.

    Raises:
        IssuerConfigurationError: ``audience`` is empty or has an empty member
            (``reason="no_audience"``).
    """
    aud = audience if isinstance(audience, str) else tuple(audience)
    return replace(DATACREW_ISSUER, audience=aud)
