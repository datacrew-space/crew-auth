"""Tests for ``crew_auth.verify_datacrew_token``.

Generates a throwaway RSA keypair per test, builds a JWKS dict from the
public key, monkeypatches the JWKS/active-jti fetch boundaries so no network
call ever escapes, signs tokens with the matching private key, and asserts
the acceptance-criteria matrix. Pattern: a local keypair plus monkeypatched
HTTP fetch; no respx/httpx-mock dependency is needed since only the two
thin ``_fetch_*`` functions ever touch the network.
"""

from __future__ import annotations

import json
import logging
import time
import uuid

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from crew_auth import active_jti as active_jti_module
from crew_auth import jwks as jwks_module
from crew_auth.constants import ACTIVE_JTI_CACHE_TTL_SECONDS, JWKS_CACHE_TTL_SECONDS, JWT_ISSUER
from crew_auth.exceptions import TokenInvalidError, TrustStoreUnavailableError
from crew_auth.verify import _get_default_verifier, _reset_default_verifier_for_tests, verify_datacrew_token

TEST_AUDIENCE = "https://app.example.com"
TEST_SCOPE = "mcp"

# ---------------------------------------------------------------------------
# Keypair + JWKS + active-jti fixtures
# ---------------------------------------------------------------------------


def _gen_keypair() -> tuple[str, str]:
    """Return (private_pem_str, public_pem_str). 2048-bit RSA."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return priv_pem, pub_pem


def _jwk_from_public_pem(pub_pem: str, kid: str) -> dict:
    """Convert SPKI PEM -> JWK dict suitable for a JWKS document."""
    jwk_str = RSAAlgorithm.to_jwk(serialization.load_pem_public_key(pub_pem.encode()))
    jwk = json.loads(jwk_str) if isinstance(jwk_str, str) else dict(jwk_str)
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return jwk


class _SigningCtx:
    def __init__(self, priv_pem: str, kid: str) -> None:
        self.priv_pem = priv_pem
        self.kid = kid
        self.default_jti = f"jti-{uuid.uuid4()}"

    def make_token(
        self,
        *,
        email: str = "alice@example.com",
        iss: str = JWT_ISSUER,
        aud: str = TEST_AUDIENCE,
        exp_offset: int | None = 600,
        kid: str | None = None,
        scope: list[str] | None = None,
        jti: str | None = None,
        extra_claims: dict | None = None,
        sign_pem: str | None = None,
        include_exp: bool = True,
    ) -> str:
        now = int(time.time())
        payload: dict = {
            "sub": email,
            "email": email,
            "iss": iss,
            "aud": aud,
            "iat": now,
            "scope": [TEST_SCOPE] if scope is None else scope,
            "jti": self.default_jti if jti is None else jti,
        }
        if include_exp:
            payload["exp"] = now + (exp_offset if exp_offset is not None else 600)
        if extra_claims:
            payload.update(extra_claims)
        headers = {"kid": kid if kid is not None else self.kid}
        signing_pem = sign_pem if sign_pem is not None else self.priv_pem
        raw = jwt.encode(payload, signing_pem, algorithm="RS256", headers=headers)
        return f"dc_{raw}"

    def make_access_token(
        self,
        *,
        email: str = "alice@example.com",
        iss: str = JWT_ISSUER,
        aud: str = TEST_AUDIENCE,
        exp_offset: int | None = 900,
        kid: str | None = None,
        scope: str | list[str] | None = None,
        jti: str | None = None,
        typ: str | None = "at+jwt",
        include_exp: bool = True,
        include_jti: bool = True,
        sign_pem: str | None = None,
    ) -> str:
        """Mint what ``POST /api/oauth/token`` mints — RFC 9068, no ``dc_``.

        Two shape differences from ``make_token`` are the migration itself:
        ``typ: "at+jwt"`` in the header, and ``scope`` as a space-delimited
        string rather than a JSON array. Neither is cosmetic; see the module
        docstring in ``crew_auth/verify.py``.

        Note the deliberately *unseeded* default ``jti``: an access token is
        never expected to appear in the active-jti manifest, so a test that
        passes with an unknown ``jti`` is proving the manifest is not
        consulted.
        """
        now = int(time.time())
        payload: dict = {
            "sub": email,
            "email": email,
            "client_id": "test-client-id",
            "iss": iss,
            "aud": aud,
            "iat": now,
            "scope": TEST_SCOPE if scope is None else scope,
        }
        if include_jti:
            payload["jti"] = f"at-{uuid.uuid4()}" if jti is None else jti
        if include_exp:
            payload["exp"] = now + (exp_offset if exp_offset is not None else 900)
        headers: dict = {"kid": kid if kid is not None else self.kid}
        if typ is not None:
            headers["typ"] = typ
        signing_pem = sign_pem if sign_pem is not None else self.priv_pem
        return jwt.encode(payload, signing_pem, algorithm="RS256", headers=headers)


@pytest.fixture()
def signing():
    """Wire a fresh keypair into a warm JWKS cache + a warm active-jti cache.

    The active-jti set is seeded with the signing context's default ``jti``
    so ``make_token()``'s output verifies end to end unless a test
    overrides ``jti=`` to exercise the revocation path.
    """
    priv_pem, pub_pem = _gen_keypair()
    kid = "test-kid-1"
    jwks = {"keys": [_jwk_from_public_pem(pub_pem, kid)]}

    ctx = _SigningCtx(priv_pem=priv_pem, kid=kid)

    _reset_default_verifier_for_tests()
    _jwks_cache().doc = jwks
    _jwks_cache().fetched_at = time.monotonic()

    _jti_cache().active = frozenset({ctx.default_jti})
    _jti_cache().fetched_at = time.monotonic()

    yield ctx

    _reset_default_verifier_for_tests()


def _jwks_cache() -> jwks_module.JwksCache:
    """The default (datacrew.space) entry's JWKS cache."""
    return _get_default_verifier()._runtime(JWT_ISSUER).jwks


def _jti_cache() -> active_jti_module.ActiveJtiCache:
    """The default (datacrew.space) entry's active-jti cache."""
    cache = _get_default_verifier()._runtime(JWT_ISSUER).active_jti
    assert cache is not None
    return cache


def _verify(token: str, **kwargs):
    kwargs.setdefault("audience", TEST_AUDIENCE)
    kwargs.setdefault("required_scope", TEST_SCOPE)
    return verify_datacrew_token(token, **kwargs)


# ---------------------------------------------------------------------------
# 1. valid token accepted
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_valid_token_accepted(signing):
    token = signing.make_token(email="alice@example.org")
    claims = _verify(token)
    assert claims.email == "alice@example.org"
    assert claims.sub == "alice@example.org"
    assert claims.scope == [TEST_SCOPE]
    assert claims.jti == signing.default_jti
    assert claims.has_scope(TEST_SCOPE)


# ---------------------------------------------------------------------------
# 2. unknown kid rejected
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_unknown_kid_rejected(signing, monkeypatch):
    """A kid absent from the JWKS forces one refresh, which (still) doesn't
    have it -> rejected. Forced refresh returns the same doc (no new key)."""
    monkeypatch.setattr(_jwks_cache(), "fetch", lambda: _jwks_cache().doc)
    token = signing.make_token(kid="totally-unknown-kid")
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "unknown_kid"


@pytest.mark.unit
def test_rotated_kid_accepted_after_forced_refresh(signing, monkeypatch):
    """The positive counterpart to `test_unknown_kid_rejected`: a kid absent
    from the *cached* JWKS but present in a freshly-rotated JWKS document
    forces exactly one refresh, which *does* find it -> accepted.

    Guards the actual signing-key-rotation path (a new key appearing in
    JWKS between two of a consumer's 1h cache
    refreshes) -- `test_unknown_kid_rejected` only proves the refresh
    happens, not that it can succeed (consumer migration review).
    """
    rotated_priv_pem, rotated_pub_pem = _gen_keypair()
    rotated_kid = "rotated-kid"
    rotated_jwk = _jwk_from_public_pem(rotated_pub_pem, rotated_kid)
    # Simulate the issuer publishing a JWKS that now carries both the old
    # (cached) key and the newly-rotated one, as a real rotation would.
    rotated_doc = {"keys": [*_jwks_cache().doc["keys"], rotated_jwk]}
    monkeypatch.setattr(_jwks_cache(), "fetch", lambda: rotated_doc)

    token = signing.make_token(kid=rotated_kid, sign_pem=rotated_priv_pem)
    claims = _verify(token)
    assert claims.email == "alice@example.com"
    # The forced refresh must have actually replaced the cached doc.
    assert _jwks_cache().doc == rotated_doc


@pytest.mark.unit
def test_missing_kid_header_rejected(signing):
    """A JWT with no `kid` in its protected header is rejected outright --
    selecting "the first/only key" would be a degree of freedom an attacker
    could exploit, so this path must never fall through to key selection.

    This code path exists in `verify.py` (`if not kid: raise
    TokenInvalidError(..., reason="missing_kid")`) but had zero test
    coverage anywhere before this (consumer migration review).
    """
    now = int(time.time())
    raw = jwt.encode(
        {
            "sub": "x",
            "email": "x@example.com",
            "iss": JWT_ISSUER,
            "aud": TEST_AUDIENCE,
            "iat": now,
            "exp": now + 600,
            "scope": [TEST_SCOPE],
            "jti": signing.default_jti,
        },
        signing.priv_pem,
        algorithm="RS256",
        # No headers= -> no kid in the protected header.
    )
    token = f"dc_{raw}"
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "missing_kid"


@pytest.mark.unit
def test_malformed_jwk_entry_rejected_not_crashed(signing, monkeypatch):
    """A JWKS entry whose `kid` matches the token but whose key material is
    malformed (non-RSA `kty`) is skipped and the token rejected as an
    unusable/unknown key -- it must NOT raise `jwt.exceptions.InvalidKeyError`
    uncaught out of `verify_datacrew_token`.

    Regression: PyJWT's `RSAAlgorithm.from_jwk` raises its own
    `InvalidKeyError` for almost every malformed-input shape (confirmed
    against the installed pyjwt source), not `ValueError`/`TypeError`/
    `KeyError` -- `key_for_kid`'s original except clause caught none of
    those, so a malformed key crashed verification with an undocumented
    exception type instead of the clean `TokenInvalidError` this library's
    docstring promises.
    """
    malformed_doc = {"keys": [{"kid": signing.kid, "kty": "EC"}]}
    _jwks_cache().doc = malformed_doc
    _jwks_cache().fetched_at = time.monotonic()
    monkeypatch.setattr(_jwks_cache(), "fetch", lambda: malformed_doc)

    token = signing.make_token()
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "unknown_kid"


# ---------------------------------------------------------------------------
# 3. wrong iss / aud rejected
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_wrong_issuer_rejected(signing):
    token = signing.make_token(iss="https://impostor.example.com")
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "untrusted_issuer"


@pytest.mark.unit
def test_wrong_audience_rejected(signing):
    token = signing.make_token(aud="https://something-else.example.com")
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_audience_accepts_iterable_of_acceptable_values(signing):
    """Caller may pass multiple acceptable audiences; token matching any of
    them is accepted (mirrors a legacy audience alias)."""
    token = signing.make_token(aud="https://legacy-app.example.com")
    claims = _verify(token, audience=[TEST_AUDIENCE, "https://legacy-app.example.com"])
    assert claims.email == "alice@example.com"


# ---------------------------------------------------------------------------
# 4. missing required scope rejected
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_missing_required_scope_rejected(signing):
    token = signing.make_token(scope=["other.scope"])
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "missing_scope"


@pytest.mark.unit
def test_no_scope_requirement_accepts_any_scope(signing):
    """required_scope=None means 'no scope requirement' — not 'reject'."""
    token = signing.make_token(scope=[])
    claims = _verify(token, required_scope=None)
    assert claims.scope == []


# ---------------------------------------------------------------------------
# 5. expired user token rejected
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_expired_user_token_rejected(signing):
    # -120s puts exp 2 minutes in the past; well past the 60s leeway.
    token = signing.make_token(exp_offset=-120)
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "verify_failed"


# ---------------------------------------------------------------------------
# 6. no-expiry service token accepted
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_no_expiry_service_token_accepted(signing):
    token = signing.make_token(email="agent@example.org", include_exp=False)
    claims = _verify(token)
    assert claims.email == "agent@example.org"
    assert claims.exp is None


# ---------------------------------------------------------------------------
# 7. revoked (absent-from-active-set) jti rejected
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_revoked_jti_rejected(signing):
    token = signing.make_token(jti="never-issued-jti")
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "revoked_jti"


@pytest.mark.unit
def test_missing_jti_claim_rejected(signing):
    token = signing.make_token(jti="")
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "missing_jti"


# ---------------------------------------------------------------------------
# 8. stale cache served on fetch failure
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_stale_jwks_served_when_refresh_fails(signing, monkeypatch, caplog):
    """Past-TTL JWKS cache + failing refresh -> serve the stale doc; token
    still verifies (kid is present in the stale-but-still-cached doc).

    Also asserts the fallback logs a warning -- this path was previously
    silent (consumer migration review): a degrading
    JWKS endpoint that keeps failing refresh but still has a stale copy to
    serve produced zero signal until the cache itself went fully cold.
    """
    _jwks_cache().fetched_at = time.monotonic() - JWKS_CACHE_TTL_SECONDS - 3600

    def boom():
        raise ConnectionError("simulated JWKS endpoint down")

    monkeypatch.setattr(_jwks_cache(), "fetch", boom)

    token = signing.make_token()
    with caplog.at_level(logging.WARNING, logger=jwks_module.__name__):
        claims = _verify(token)
    assert claims.email == "alice@example.com"
    assert any("serving stale copy" in record.getMessage() for record in caplog.records), (
        "expected a stale-while-revalidate warning to fire"
    )


@pytest.mark.unit
def test_stale_active_jti_served_when_refresh_fails(signing, monkeypatch, caplog):
    """Past-TTL active-jti cache + failing refresh -> serve the stale set;
    a token whose jti was in that stale set still verifies.

    Also asserts the fallback logs a warning (same rationale as the JWKS
    case above; consumer migration review).
    """
    _jti_cache().fetched_at = time.monotonic() - ACTIVE_JTI_CACHE_TTL_SECONDS - 3600

    def boom():
        raise ConnectionError("simulated active-jti endpoint down")

    monkeypatch.setattr(_jti_cache(), "fetch", boom)

    token = signing.make_token()
    with caplog.at_level(logging.WARNING, logger=active_jti_module.__name__):
        claims = _verify(token)
    assert claims.jti == signing.default_jti
    assert any("serving stale copy" in record.getMessage() for record in caplog.records), (
        "expected a stale-while-revalidate warning to fire"
    )


# ---------------------------------------------------------------------------
# 9. hard-fail when never cached
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_jwks_hard_fails_when_never_cached(monkeypatch):
    """Cold JWKS cache (never successfully fetched) + fetch failure must
    raise TrustStoreUnavailableError, never silently accept."""
    _reset_default_verifier_for_tests()

    def boom():
        raise ConnectionError("simulated JWKS endpoint down")

    monkeypatch.setattr(_jwks_cache(), "fetch", boom)

    priv_pem, _ = _gen_keypair()
    now = int(time.time())
    raw = jwt.encode(
        {
            "sub": "x",
            "email": "x@example.com",
            "iss": JWT_ISSUER,
            "aud": TEST_AUDIENCE,
            "iat": now,
            "exp": now + 600,
            "scope": [TEST_SCOPE],
            "jti": "irrelevant",
        },
        priv_pem,
        algorithm="RS256",
        headers={"kid": "any-kid"},
    )
    token = f"dc_{raw}"

    with pytest.raises(TrustStoreUnavailableError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "jwks_unavailable"
    _reset_default_verifier_for_tests()


@pytest.mark.unit
def test_active_jti_hard_fails_when_never_cached(signing, monkeypatch):
    """Cold active-jti cache (never successfully fetched) + fetch failure
    must raise TrustStoreUnavailableError, never silently treat 'no data'
    as 'nothing is revoked'. JWKS is warm (via `signing`) so the token gets
    all the way to the jti check before this triggers."""
    _jti_cache().reset()

    def boom():
        raise ConnectionError("simulated active-jti endpoint down")

    monkeypatch.setattr(_jti_cache(), "fetch", boom)

    token = signing.make_token()
    with pytest.raises(TrustStoreUnavailableError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "active_jti_unavailable"
    _jti_cache().reset()


# ---------------------------------------------------------------------------
# Wire-format / structural rejections (equivalence with the three existing
# verifiers, not separately enumerated in the acceptance criteria but part
# of "signature/iss/aud/scope verification equivalent to the three existing
# implementations").
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_stripping_the_dc_prefix_does_not_make_a_credential_acceptable(signing):
    """A bare JWT is still refused — but for a sharper reason than before.

    This test used to assert ``missing_prefix``, because anything unprefixed
    was refused unread. Dual-accept means a bare JWT is
    now *examined*: it might be an RFC 9068 access token. The defence that
    matters survives intact — a credential with its prefix filed off has
    ``typ: "JWT"``, not ``at+jwt``, so it is refused. Only the tag changes,
    and it changes to something more useful in a log.
    """
    token = signing.make_token()
    raw_jwt = token[len("dc_") :]
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(raw_jwt)
    assert exc_info.value.reason == "not_an_access_token"


@pytest.mark.unit
def test_legacy_opaque_token_rejected_without_jwks_fetch(monkeypatch):
    _reset_default_verifier_for_tests()
    fetch_calls = {"n": 0}

    def counting_fetch():
        fetch_calls["n"] += 1
        raise AssertionError("legacy opaque tokens must not trigger a JWKS fetch")

    monkeypatch.setattr(_jwks_cache(), "fetch", counting_fetch)

    with pytest.raises(TokenInvalidError) as exc_info:
        _verify("dc_" + "a" * 64)
    assert exc_info.value.reason == "not_a_jwt"
    assert fetch_calls["n"] == 0


@pytest.mark.unit
def test_wrong_signature_rejected(signing):
    attacker_priv_pem, _ = _gen_keypair()
    token = signing.make_token(sign_pem=attacker_priv_pem)
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_missing_email_claim_rejected(signing):
    """Neither `email` nor `sub` present -> rejected. (`sub` alone is a
    valid fallback per the token contract — `sub` IS the email claim — so
    clearing only `email` while leaving `sub` intact must NOT reject.)"""
    token = signing.make_token(extra_claims={"email": "", "sub": ""})
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(token)
    assert exc_info.value.reason == "missing_email"


@pytest.mark.unit
def test_email_falls_back_to_sub_claim(signing):
    """`email` absent but `sub` present -> accepted, using `sub` as email
    (`sub` IS the email claim per the token contract)."""
    token = signing.make_token(email="sub-fallback@example.com", extra_claims={"email": ""})
    claims = _verify(token)
    assert claims.email == "sub-fallback@example.com"


# ---------------------------------------------------------------------------
# Malformed trust-store response shape (review finding): a fetch
# that succeeds at the HTTP layer but returns a payload that isn't the
# expected document shape must raise, not silently cache bad data.
# ---------------------------------------------------------------------------


class _FakeHttpResponse:
    """Minimal stand-in for an `httpx.Response` -- just enough for
    `JwksCache.fetch`/`ActiveJtiCache.fetch`, which only call `.raise_for_status()`
    and `.json()`."""

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self) -> None:
        pass

    def json(self):
        return self._payload


@pytest.mark.unit
def test_fetch_jwks_rejects_non_dict_response(monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeHttpResponse(["not", "a", "dict"]))
    with pytest.raises(ValueError):
        jwks_module.JwksCache("https://x.test/jwks").fetch()


@pytest.mark.unit
def test_fetch_jwks_rejects_dict_missing_keys_list(monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeHttpResponse({"not_keys": []}))
    with pytest.raises(ValueError):
        jwks_module.JwksCache("https://x.test/jwks").fetch()


@pytest.mark.unit
def test_fetch_jwks_accepts_well_shaped_document(monkeypatch):
    doc = {"keys": [{"kid": "x", "kty": "RSA"}]}
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeHttpResponse(doc))
    assert jwks_module.JwksCache("https://x.test/jwks").fetch() == doc


@pytest.mark.unit
def test_fetch_active_jti_rejects_non_dict_response(monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeHttpResponse(["not", "a", "dict"]))
    with pytest.raises(ValueError):
        active_jti_module.ActiveJtiCache("https://x.test/m").fetch()


@pytest.mark.unit
def test_fetch_active_jti_rejects_missing_field(monkeypatch):
    """A response missing `active_jti` entirely is a malformed/unexpected
    shape -- must raise, not be silently treated the same as a genuinely
    empty manifest (which would reject every token until the next refresh
    with no signal anything is wrong)."""
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeHttpResponse({}))
    with pytest.raises(ValueError):
        active_jti_module.ActiveJtiCache("https://x.test/m").fetch()


@pytest.mark.unit
def test_fetch_active_jti_accepts_genuinely_empty_list(monkeypatch):
    """`{"active_jti": []}` is a valid (if severe -- everything revoked)
    state, distinct from a malformed/missing field, and must NOT raise."""
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeHttpResponse({"active_jti": []}))
    assert active_jti_module.ActiveJtiCache("https://x.test/m").fetch() == frozenset()


# ---------------------------------------------------------------------------
# RFC 9068 access tokens — the second accepted shape.
#
# These tests are about the *asymmetry* between the two paths, not about JWT
# verification in general. The shared machinery (kid resolution, signature,
# iss, aud) is already covered above and is literally the same code.
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_access_token_accepted_without_the_manifest(signing, monkeypatch):
    """The point of the whole migration, stated as one assertion.

    ``make_access_token`` mints an unseeded ``jti`` — one that is *not* in the
    active-jti set — and the manifest fetcher is booby-trapped. A pass here
    means verification never consulted it.
    """

    def boom():
        raise AssertionError("an access token must not trigger an active-jti fetch")

    monkeypatch.setattr(_jti_cache(), "fetch", boom)

    claims = _verify(signing.make_access_token(email="svc@example.org"))

    assert claims.email == "svc@example.org"
    assert claims.token_type == "access_token"


@pytest.mark.unit
def test_access_token_without_exp_is_rejected(signing):
    """The inversion that defines the migration.

    A ``dc_`` credential without ``exp`` is accepted — absence means "skip"
    (see ``test_no_expiry_service_token_accepted``). An access token without
    ``exp`` would be a no-expiry bearer with revocation deleted, which is
    strictly worse than what is being migrated away from.
    """
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(include_exp=False))
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_expired_access_token_rejected(signing):
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(exp_offset=-120))
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_space_delimited_scope_is_read(signing):
    """RFC 9068 §2.2.3 spells ``scope`` as a string; ``dc_`` tokens use an array."""
    claims = _verify(signing.make_access_token(scope=f"{TEST_SCOPE} extra.scope"))
    assert claims.scope == [TEST_SCOPE, "extra.scope"]
    assert claims.has_scope(TEST_SCOPE)


@pytest.mark.unit
def test_missing_required_scope_rejected_on_access_token(signing):
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(scope="something.else"))
    assert exc_info.value.reason == "missing_scope"


@pytest.mark.unit
def test_sso_handoff_shaped_jwt_is_not_an_access_token(signing):
    """Four token shapes, one signing key — ``typ`` is what separates them.

    An SSO handoff token and an entitlement assertion both verify against this
    JWKS and both carry ``sub``. Without the ``typ`` check either would be
    accepted here as an API credential.
    """
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(typ="JWT"))
    assert exc_info.value.reason == "not_an_access_token"


@pytest.mark.unit
def test_jwt_with_no_typ_header_is_not_an_access_token(signing):
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(typ=None))
    assert exc_info.value.reason == "not_an_access_token"


@pytest.mark.unit
def test_full_media_type_spelling_accepted(signing):
    """RFC 9068 §2.1 permits the media type with or without ``application/``."""
    claims = _verify(signing.make_access_token(typ="application/at+jwt"))
    assert claims.token_type == "access_token"


@pytest.mark.unit
def test_access_token_without_jti_rejected(signing):
    """RFC 9068 §2.2 requires it, and a token nobody can name is untraceable."""
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(include_jti=False))
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_access_token_signature_still_verified(signing):
    """Skipping the manifest is not skipping the signature."""
    attacker_priv_pem, _ = _gen_keypair()
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(sign_pem=attacker_priv_pem))
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_access_token_wrong_audience_rejected(signing):
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(aud="https://something-else.example.com"))
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_access_token_wrong_issuer_rejected(signing):
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify(signing.make_access_token(iss="https://impostor.example.com"))
    assert exc_info.value.reason == "untrusted_issuer"


@pytest.mark.unit
def test_legacy_credential_still_reports_its_own_shape(signing):
    """The counter that tells you when dual-accept can end.

    Deleting the legacy path is safe only once nothing arrives on it, and the
    only way to know that is for the verifier to say which shape it saw.
    """
    assert _verify(signing.make_token()).token_type == "credential"


@pytest.mark.unit
def test_garbage_is_not_a_jwt(signing):
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify("not-a-token-at-all")
    assert exc_info.value.reason == "not_a_jwt"


@pytest.mark.unit
def test_empty_token_rejected(signing):
    with pytest.raises(TokenInvalidError) as exc_info:
        _verify("")
    assert exc_info.value.reason == "missing_prefix"
