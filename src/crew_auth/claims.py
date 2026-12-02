"""``VerifiedClaims`` — the return value of a successful ``verify_datacrew_token()`` call."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class VerifiedClaims:
    """Validated claims extracted from a successfully-verified dc_ token.

    ``exp``/``iat`` are the raw Unix-timestamp claims (``exp`` is ``None``
    for no-expiry service tokens). ``raw`` carries the full decoded claim
    set for callers that need a field this dataclass doesn't surface.
    """

    sub: str
    email: str
    # Non-optional: verify_datacrew_token() hard-rejects any token without a
    # non-empty jti before ever constructing this object, so `None` is not a
    # real possibility here -- typing it as required (rather than
    # `str | None = None`) reflects that contract and stops callers from
    # needing to defensively handle an impossible case (review finding).
    jti: str
    scope: list[str] = field(default_factory=list)
    iat: int | None = None
    exp: int | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    # Which of the two accepted shapes this token was.
    #
    # Defaulted so nothing that constructs a VerifiedClaims today has to
    # change, but worth surfacing rather than hiding: during the dual-accept
    # migration the only way to know whether it is safe
    # to delete the legacy path is to count what is still arriving on it. A
    # verifier that cannot tell you that leaves the last migration step
    # permanently unfinished.
    token_type: str = "credential"
    # The trusted issuer entry that vouched for this token (its exact ``iss``).
    issuer: str = ""
    # The issuer's identifier for the user. For an access token it is ``sub``
    # and was checked to be non-blank and not an email address (unless the
    # issuer entry opts in with ``allow_email_subject``). For a ``dc_``
    # credential it is ``sub``, falling back to the ``email`` claim when ``sub``
    # is absent (as ``sub`` itself does), and ``sub`` is an email for datacrew.space.
    #
    # For an entry with ``user_id_claim`` (datacrew.space) a valid ``user_id``
    # claim is used instead (crew-auth 0.4.0); ``sub`` stays the raw subject.
    # Without the claim it is ``sub`` as before.
    user_id: str = ""
    # True only when the token carried ``email_verified: true`` (a literal
    # boolean). Always False for ``dc_`` credentials.
    email_verified: bool = False
    # True only when ``user_id`` is known to be immutable (it came from a valid
    # ``user_id`` claim, or from a ``sub`` the issuer is known to make the
    # immutable id). False means "not known": do not key stored data on it,
    # resolve the owner's id by lookup instead. Appended last so positional
    # construction is unchanged.
    user_id_immutable: bool = False

    def has_scope(self, required: str) -> bool:
        """Return True if ``required`` is present in this token's scope list."""
        return required in self.scope
