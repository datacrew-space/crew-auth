"""``verify_datacrew_token`` — the single public entry point of crew_auth.

Unifies JWKS-based signature/``iss``/``aud``/scope verification with the
active-jti revocation check. Framework-agnostic by design: no web-framework
dependency lives here — consumers wrap this call in their own dependency.

## Two accepted shapes

This verifier accepts **two** credentials, and the difference between them is
the whole point of the migration:

- a **``dc_`` credential** — long-lived, usually no ``exp``, bounded only by
  the active-``jti`` manifest this package polls;
- an **RFC 9068 access token** — bare (no prefix), ``typ: "at+jwt"``,
  always-expiring, and verified with signature + ``iss`` + ``aud`` + ``exp``
  and **nothing else**.

The manifest is what the migration exists to delete. It is one cache with two
opposite failure modes: a freshly minted ``jti`` is *absent* during a stale
window (false denial during a key or credential rotation), and a
revoked ``jti`` is still *present* (false allow). An allowlist has to be both
complete and fresh; you cannot tune one failure mode without worsening the
other. An access token has neither problem because there is nothing to be
stale: revocation moved to the token endpoint, where killing the credential
stops the next exchange immediately.

So the two paths are deliberately asymmetric, and in exactly one place: a
``dc_`` credential without ``exp`` is *accepted* (absence means "skip"), and
an access token without ``exp`` is *rejected*. That inversion is the
migration. Anything that reaches a resource server after it completes carries
a bound on its own life.

Dispatch is on the wire prefix, which is unambiguous: access tokens carry no
``dc_``, deliberately, so the credential and the thing it buys can never be
mistaken for one another in an ``Authorization`` header.

## Many issuers

``Verifier`` takes a configured set of ``IssuerConfig`` entries. The token's
``iss`` is read *unverified* for one purpose only: to choose which entry's
keys, audience and manifest apply. Everything is then verified against that
entry -- signature (that entry's JWKS, never another's), ``iss``, ``aud``,
``exp`` -- so a key from issuer A can never vouch for a token claiming B, and
a ``kid`` is only ever looked up in the key set of the issuer the token names.
Nothing here knows about datacrew.space: ``verify_datacrew_token`` is the same
machinery over one default entry.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable, Sequence
from typing import Any

import jwt
from jwt import InvalidTokenError

from crew_auth import active_jti as active_jti_module
from crew_auth import jwks as jwks_module
from crew_auth.active_jti import ActiveJtiCache
from crew_auth.claims import VerifiedClaims
from crew_auth.constants import (
    ACCESS_TOKEN_TYP,
    ACCESS_TOKEN_TYP_FULL,
    ACTIVE_JTI_CACHE_TTL_SECONDS,
    JWKS_CACHE_TTL_SECONDS,
    JWT_ALGORITHM,
    JWT_LEEWAY_SECONDS,
    TOKEN_PREFIX,
)
from crew_auth.exceptions import IssuerConfigurationError, TokenInvalidError
from crew_auth.issuers import DATACREW_ISSUER, IssuerConfig, audience_list
from crew_auth.jwks import JwksCache, key_for_kid

__all__ = ["Verifier", "verify_datacrew_token"]


def _normalize_scopes(required_scope: str | Iterable[str] | None) -> list[str]:
    if required_scope is None:
        return []
    if isinstance(required_scope, str):
        return [required_scope]
    return list(required_scope)


def _parse_scope(claims: dict[str, Any]) -> list[str]:
    """Read the ``scope`` claim in either of the two shapes we mint.

    ``dc_`` credentials carry a JSON array; RFC 9068 §2.2.3 defines a
    space-delimited string. Both are read here rather than at the two call
    sites, so a scope check never has to know which shape it is looking at.
    """
    scope = claims.get("scope") or []
    if isinstance(scope, str):
        scope = scope.split()
    return list(scope)


def _require_scopes(scope: list[str], required_scope: str | Iterable[str] | None) -> None:
    missing = [s for s in _normalize_scopes(required_scope) if s not in scope]
    if missing:
        raise TokenInvalidError(
            f"token missing required scope(s): {missing}",
            reason="missing_scope",
        )


class _IssuerRuntime:
    """An issuer entry plus its own caches. Nothing here is shared between issuers."""

    def __init__(
        self,
        config: IssuerConfig,
        *,
        jwks_ttl_seconds: float,
        active_jti_ttl_seconds: float,
        module_caches: bool = False,
    ) -> None:
        self.config = config
        if module_caches:
            # The built-in entry behind verify_datacrew_token: its caches are the
            # supported module-level names, resolved at call time.
            self.jwks: JwksCache = jwks_module.module_cache()
            self.active_jti: ActiveJtiCache | None = active_jti_module.module_cache() if config.active_jti_url else None
            return
        self.jwks = JwksCache(config.jwks_url, ttl_seconds=jwks_ttl_seconds)
        self.active_jti = (
            ActiveJtiCache(config.active_jti_url, ttl_seconds=active_jti_ttl_seconds) if config.active_jti_url else None
        )

    def key_for(self, header: dict[str, Any]) -> Any:
        """Resolve this issuer's key for a token header's ``kid``, refreshing once on a miss."""
        kid = header.get("kid")
        if not kid:
            raise TokenInvalidError("JWT missing key ID", reason="missing_kid")
        key = key_for_kid(self.jwks.get(), kid)
        if key is None:
            # kid miss -> one forced refresh of THIS issuer's keys before giving up.
            key = key_for_kid(self.jwks.get(force=True), kid)
        if key is None:
            raise TokenInvalidError("No JWKS key matches token kid", reason="unknown_kid")
        return key


class Verifier:
    """Verifies tokens from a configured set of trusted issuers.

    Args:
        issuers: The issuers this deployment trusts. Anything else is refused
            before any network call.
        jwks_ttl_seconds / active_jti_ttl_seconds: cache lifetimes, applied to
            every issuer's caches.

    Raises:
        IssuerConfigurationError: no issuers, a duplicate issuer URL, or an
            entry with no audience.
    """

    def __init__(
        self,
        issuers: Sequence[IssuerConfig],
        *,
        jwks_ttl_seconds: float = JWKS_CACHE_TTL_SECONDS,
        active_jti_ttl_seconds: float = ACTIVE_JTI_CACHE_TTL_SECONDS,
    ) -> None:
        self._build(issuers, jwks_ttl_seconds, active_jti_ttl_seconds, per_call_audience=False)

    @classmethod
    def _per_call_audience(cls, issuers: Sequence[IssuerConfig]) -> Verifier:
        """Private mode for ``verify_datacrew_token``: entries may omit the audience.

        Only ``_verify(..., audience=...)`` can serve such a verifier; the public
        ``verify()`` is never reachable on it, so it cannot raise at request time.
        """
        verifier = cls.__new__(cls)
        verifier._build(issuers, JWKS_CACHE_TTL_SECONDS, ACTIVE_JTI_CACHE_TTL_SECONDS, per_call_audience=True)
        return verifier

    def _build(
        self,
        issuers: Sequence[IssuerConfig],
        jwks_ttl_seconds: float,
        active_jti_ttl_seconds: float,
        *,
        per_call_audience: bool,
    ) -> None:
        if not issuers:
            raise IssuerConfigurationError("at least one trusted issuer is required", reason="no_issuers")
        self._issuers: dict[str, _IssuerRuntime] = {}
        for config in issuers:
            if config.issuer in self._issuers:
                raise IssuerConfigurationError(
                    f"issuer {config.issuer!r} is configured twice", reason="duplicate_issuer"
                )
            if config.audience is None and not per_call_audience:
                raise IssuerConfigurationError(f"issuer {config.issuer!r} has no audience", reason="no_audience")
            self._issuers[config.issuer] = _IssuerRuntime(
                config,
                jwks_ttl_seconds=jwks_ttl_seconds,
                active_jti_ttl_seconds=active_jti_ttl_seconds,
                module_caches=config is DATACREW_ISSUER,
            )

    def verify(self, token: str, *, required_scope: str | Iterable[str] | None = None) -> VerifiedClaims:
        """Verify ``token`` against the trusted issuer it names; see the module docstring.

        Raises:
            TokenInvalidError: the token itself failed verification.
            TrustStoreUnavailableError: the named issuer's JWKS or manifest
                could not be fetched and was never cached. Only that issuer is
                affected.
        """
        return self._verify(token, audience=None, required_scope=required_scope)

    def _runtime(self, issuer: str) -> _IssuerRuntime:
        """The runtime for an issuer string (used by tests to seed or inspect caches)."""
        return self._issuers[issuer]

    def _verify(
        self,
        token: str,
        *,
        audience: str | Iterable[str] | None,
        required_scope: str | Iterable[str] | None,
    ) -> VerifiedClaims:
        if not isinstance(token, str) or not token:
            raise TokenInvalidError("Not a token", reason="missing_prefix")
        if token.startswith(TOKEN_PREFIX):
            return self._verify_credential(token, audience=audience, required_scope=required_scope)
        return self._verify_access_token(token, audience=audience, required_scope=required_scope)

    def _select_issuer(self, raw: str) -> _IssuerRuntime:
        """Pick the trusted entry named by the (still unverified) ``iss`` claim.

        The unverified ``iss`` only chooses which entry's rules apply; the
        signature, ``iss`` and ``aud`` are verified against that entry after.
        An unknown or absent ``iss`` is refused here, before any network call.
        """
        try:
            unverified = jwt.decode(raw, options={"verify_signature": False})
        except InvalidTokenError as exc:
            raise TokenInvalidError("Malformed JWT payload", reason="bad_payload") from exc
        iss = unverified.get("iss")
        runtime = self._issuers.get(iss) if isinstance(iss, str) else None
        if runtime is None:
            raise TokenInvalidError("Token issuer is not trusted", reason="untrusted_issuer")
        return runtime

    @staticmethod
    def _audiences(runtime: _IssuerRuntime, override: str | Iterable[str] | None) -> list[str]:
        configured = runtime.config.audiences()
        if configured:
            return configured
        if override is None:
            raise IssuerConfigurationError(f"issuer {runtime.config.issuer!r} has no audience", reason="no_audience")
        return audience_list(override)

    def _verify_credential(
        self,
        token: str,
        *,
        audience: str | Iterable[str] | None,
        required_scope: str | Iterable[str] | None,
    ) -> VerifiedClaims:
        """Verify a legacy ``dc_<jwt>`` credential.

        In order: wire-format checks (legacy opaque ``dc_<64hex>`` rejected
        without any network call); issuer selection; the issuer must publish an
        active-jti manifest; RS256 signature against that issuer's JWKS;
        ``iss``/``aud``; ``exp`` if present; scope; ``jti`` present AND in that
        issuer's manifest (fail closed).
        """
        raw = token[len(TOKEN_PREFIX) :]
        if not raw or raw.count(".") < 2:
            raise TokenInvalidError("Legacy opaque dc_ token rejected", reason="not_a_jwt")

        runtime = self._select_issuer(raw)
        if runtime.active_jti is None:
            # Revocation for agents and API keys must not be configurable
            # away: a dc_ credential is only as good as its manifest.
            raise TokenInvalidError(
                "dc_ credentials are not accepted from this issuer (no active-jti manifest)",
                reason="credential_not_accepted",
            )

        try:
            header = jwt.get_unverified_header(raw)
        except InvalidTokenError as exc:
            raise TokenInvalidError("Malformed JWT header", reason="bad_header") from exc
        key = runtime.key_for(header)

        # Service tokens omit `exp` entirely -- peek at the unverified payload
        # to choose decode options accordingly.
        has_exp = "exp" in jwt.decode(raw, options={"verify_signature": False})

        decode_options: dict[str, Any] = {"require": ["iss", "aud"] + (["exp"] if has_exp else [])}
        if not has_exp:
            decode_options["verify_exp"] = False

        try:
            claims = jwt.decode(
                raw,
                key=key,
                algorithms=[JWT_ALGORITHM],
                # Defence in depth: the entry was chosen by this very claim, so
                # this check cannot fail by construction.
                issuer=runtime.config.issuer,
                audience=self._audiences(runtime, audience),
                leeway=JWT_LEEWAY_SECONDS,
                options=decode_options,
            )
        except InvalidTokenError as exc:
            raise TokenInvalidError("dc_ JWT verification failed", reason="verify_failed") from exc

        scope = _parse_scope(claims)
        _require_scopes(scope, required_scope)

        jti = claims.get("jti")
        if not jti:
            raise TokenInvalidError("dc_ token missing jti claim", reason="missing_jti")

        if jti not in runtime.active_jti.get():
            raise TokenInvalidError(
                "dc_ token jti is not in the active set (revoked or unknown)",
                reason="revoked_jti",
            )

        email_claim = _optional_text_claim(claims, "email")
        sub_claim = _optional_text_claim(claims, "sub")
        email = email_claim or sub_claim
        sub = sub_claim or email_claim
        if not email:
            raise TokenInvalidError("dc_ token missing email/sub claim", reason="missing_email")

        user_id, immutable = _resolve_user_id(runtime.config, claims, sub, email, credential=True)
        return VerifiedClaims(
            sub=sub,
            email=email,
            scope=scope,
            jti=jti,
            iat=claims.get("iat"),
            exp=claims.get("exp"),
            raw=claims,
            token_type="credential",
            issuer=runtime.config.issuer,
            user_id=user_id,
            user_id_immutable=immutable,
            # A credential vouches for an agent or API key, not for a mailbox.
            email_verified=False,
        )

    def _verify_access_token(
        self,
        token: str,
        *,
        audience: str | Iterable[str] | None,
        required_scope: str | Iterable[str] | None,
    ) -> VerifiedClaims:
        """Verify an RFC 9068 access token.

        Signature + ``iss`` + ``aud`` + ``exp``, and nothing else. In particular:

        - **``exp`` is required**: it is the only bound this token has.
        - **No manifest lookup**, for any issuer: nothing propagates outward,
          so nothing can be stale. Revocation happens at the token endpoint.
        - **``typ`` is checked.** Several token shapes can share one signing
          key and carry ``sub``; without this check an SSO handoff token or an
          entitlement assertion would verify here as an API credential.
        - **A user id is required.** A blank ``sub``, or (unless the entry
          opts in with ``allow_email_subject``) one that is the ``email`` claim
          or looks like an email address, is refused. ``user_id`` is ``sub``,
          or the ``user_id`` claim on entries with ``user_id_claim`` (see
          ``_resolve_user_id`` for when ``user_id_immutable`` is True).
        """
        if token.count(".") < 2:
            raise TokenInvalidError("Not a JWT", reason="not_a_jwt")

        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise TokenInvalidError("Malformed JWT header", reason="bad_header") from exc

        typ = str(header.get("typ") or "").lower()
        if typ not in (ACCESS_TOKEN_TYP, ACCESS_TOKEN_TYP_FULL):
            raise TokenInvalidError(
                "Bare JWT is not an RFC 9068 access token (typ)",
                reason="not_an_access_token",
            )

        runtime = self._select_issuer(token)
        key = runtime.key_for(header)

        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=[JWT_ALGORITHM],
                # Defence in depth: the entry was chosen by this very claim, so
                # this check cannot fail by construction.
                issuer=runtime.config.issuer,
                audience=self._audiences(runtime, audience),
                leeway=JWT_LEEWAY_SECONDS,
                # `exp` in `require` is the inversion that defines this path.
                options={"require": ["iss", "aud", "exp", "sub", "jti"]},
            )
        except InvalidTokenError as exc:
            raise TokenInvalidError("access token verification failed", reason="verify_failed") from exc

        scope = _parse_scope(claims)
        _require_scopes(scope, required_scope)

        sub = claims.get("sub")
        email_claim = _optional_text_claim(claims, "email")
        _immutable_user_id(sub, email_claim, allow_email_subject=runtime.config.allow_email_subject)
        user_id, immutable = _resolve_user_id(runtime.config, claims, sub, email_claim, credential=False)
        if runtime.config.allow_email_subject:
            email = email_claim or sub
        else:
            email = email_claim
        if not email:
            raise TokenInvalidError("access token missing email claim", reason="missing_email")

        return VerifiedClaims(
            sub=sub,
            email=email,
            scope=scope,
            jti=claims["jti"],
            iat=claims.get("iat"),
            exp=claims.get("exp"),
            raw=claims,
            token_type="access_token",
            issuer=runtime.config.issuer,
            user_id=user_id,
            user_id_immutable=immutable,
            email_verified=claims.get("email_verified") is True,
        )


def _optional_text_claim(claims: dict[str, Any], name: str) -> str | None:
    """Return a string claim, ``None`` when absent/null/empty; refuse any other type or blank text."""
    value = claims.get(name)
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not value.strip():
        raise TokenInvalidError(f"{name} claim must be a non-blank string", reason="invalid_claim")
    return value


def _looks_like_email(value: str, email: Any) -> bool:
    """True when ``value`` is an email address, or equals ``email``, after NFKC (so U+FF20 counts as ``@``)."""
    value = unicodedata.normalize("NFKC", value)
    if "@" in value:
        return True
    return isinstance(email, str) and value.casefold() == unicodedata.normalize("NFKC", email).casefold()


def _resolve_user_id(
    config: IssuerConfig, claims: dict[str, Any], sub: str, email: Any, *, credential: bool
) -> tuple[str, bool]:
    """Return ``(user_id, immutable)`` for a verified token. The one place that decides.

    ``immutable`` is True only when the id is known to be immutable, never merely
    because a value lacks an ``@``:

    - the id came from a valid ``user_id`` claim (entries with ``user_id_claim``);
    - an entry with ``user_id_claim``, no claim, an access token whose ``sub``
      is not an email: datacrew.space mints that only for OIDC code-flow tokens,
      where ``sub`` is the ``user_id``;
    - an access token from an entry without ``allow_email_subject``, whose
      ``sub`` was already required to be an immutable id.

    Everything else (``dc_`` credentials without the claim, entries with only
    ``allow_email_subject``, an email ``sub``) is False.
    """
    if config.user_id_claim:
        claim = claims.get("user_id")
        if claim is not None:  # null counts as absent
            if (
                not isinstance(claim, str)
                or not claim.strip()
                or claim != claim.strip()
                or _looks_like_email(claim, email)
            ):
                raise TokenInvalidError("user_id claim is not a valid immutable id", reason="invalid_user_id")
            if claim != sub and not _looks_like_email(sub, email):
                raise TokenInvalidError("sub and user_id claim disagree", reason="invalid_user_id")
            return claim, True
        return sub, (not credential) and not _looks_like_email(sub, email)
    if config.allow_email_subject:
        return sub, False
    return sub, not credential and not _looks_like_email(sub, email)


def _immutable_user_id(sub: Any, email: Any, *, allow_email_subject: bool) -> str:
    if not isinstance(sub, str) or not sub.strip():
        raise TokenInvalidError("access token has no user id", reason="missing_user_id")
    if not allow_email_subject and _looks_like_email(sub, email):
        raise TokenInvalidError(
            "access token sub is an email address, not an immutable user id", reason="missing_user_id"
        )
    return sub


_default_verifier: Verifier | None = None


def _get_default_verifier() -> Verifier:
    global _default_verifier
    if _default_verifier is None:
        _default_verifier = Verifier._per_call_audience([DATACREW_ISSUER])
    return _default_verifier


def _reset_default_verifier_for_tests() -> None:
    """Drop the process-wide default verifier (and so its caches). Tests only."""
    global _default_verifier
    _default_verifier = None
    jwks_module._reset_cache_for_tests()
    active_jti_module._reset_cache_for_tests()


def verify_datacrew_token(
    token: str,
    *,
    audience: str | Iterable[str],
    required_scope: str | Iterable[str] | None = None,
) -> VerifiedClaims:
    """Verify a datacrew.space credential end to end and return its claims.

    Unchanged for existing consumers: a ``Verifier`` over the single default
    datacrew.space entry, with the caller's ``audience``. Accepts either wire
    shape -- a ``dc_<jwt>`` credential or a bare RFC 9068 access token. New
    code that trusts other issuers builds its own ``Verifier``.

    Raises:
        TokenInvalidError: the token itself failed verification.
        TrustStoreUnavailableError: the JWKS or active-jti manifest could not
            be fetched AND no cached copy has ever been obtained (hard
            fail-closed).
    """
    return _get_default_verifier()._verify(token, audience=audience, required_scope=required_scope)
