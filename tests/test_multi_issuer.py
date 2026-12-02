"""Tests for the multi-issuer verifier.

Two (or three) throwaway issuers, each with its own RSA keypair, JWKS URL and
optionally an active-jti manifest URL. The only thing replaced is the HTTP
transport (``httpx.get``), by a fake web that serves per-URL documents and
records every URL requested -- so the real JWKS/manifest caches, issuer
selection and claim checks all run. No real network.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import time
import uuid
from collections.abc import Iterable
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from crew_auth import (
    DATACREW_ISSUER,
    IssuerConfig,
    IssuerConfigurationError,
    TokenInvalidError,
    TrustStoreUnavailableError,
    Verifier,
)
from crew_auth.active_jti import ActiveJtiCache
from crew_auth.constants import ACTIVE_JTI_URL, JWKS_URL, JWT_ISSUER
from crew_auth.jwks import JwksCache
from crew_auth.verify import _reset_default_verifier_for_tests, verify_datacrew_token

AUD = "https://blog.example.com"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class _FakeWeb:
    """Stand-in for ``httpx.get`` serving ``{url: payload | Exception}``."""

    def __init__(self) -> None:
        self.routes: dict[str, Any] = {}
        self.requested: list[str] = []

    def get(self, url: str, **_kwargs: Any) -> Any:
        self.requested.append(url)
        if url not in self.routes:
            raise httpx.ConnectError(f"no route for {url}")
        payload = self.routes[url]
        if isinstance(payload, Exception):
            raise payload
        return _Response(payload)


class _Response:
    def __init__(self, payload: Any) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        pass

    def json(self) -> Any:
        return self._payload


@pytest.fixture(autouse=True)
def _fresh_default_verifier():
    _reset_default_verifier_for_tests()
    yield
    _reset_default_verifier_for_tests()


@pytest.fixture()
def web(monkeypatch: pytest.MonkeyPatch) -> _FakeWeb:
    fake = _FakeWeb()
    monkeypatch.setattr(httpx, "get", fake.get)
    return fake


class _Issuer:
    """One fake issuer: keypair, URLs, token minting, and its published docs."""

    def __init__(self, name: str, *, kid: str = "k1", manifest: bool = False) -> None:
        self.iss = f"https://{name}.example.com"
        self.jwks_url = f"{self.iss}/.well-known/jwks.json"
        self.manifest_url = f"{self.iss}/.well-known/active-jti.json" if manifest else None
        self.kid = kid
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.priv_pem = priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()
        jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
        jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
        self.jwk = jwk

    def config(self, **overrides: Any) -> IssuerConfig:
        kwargs: dict[str, Any] = {
            "issuer": self.iss,
            "jwks_url": self.jwks_url,
            "audience": AUD,
            "active_jti_url": self.manifest_url,
        }
        kwargs.update(overrides)
        return IssuerConfig(**kwargs)

    def publish(self, web: _FakeWeb, *, active: Iterable[str] = ()) -> None:
        web.routes[self.jwks_url] = {"keys": [self.jwk]}
        if self.manifest_url:
            web.routes[self.manifest_url] = {"active_jti": list(active)}

    def access_token(
        self,
        *,
        sub: str | None = None,
        email: str | None = "reader@example.com",
        iss: str | None = None,
        aud: str = AUD,
        exp_offset: int = 900,
        kid: str | None = None,
        sign_pem: str | None = None,
        email_verified: Any = True,
        extra: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        payload: dict[str, Any] = {
            "sub": f"user-{uuid.uuid4()}" if sub is None else sub,
            "iss": iss or self.iss,
            "aud": aud,
            "iat": now,
            "exp": now + exp_offset,
            "jti": f"at-{uuid.uuid4()}",
            "scope": "read",
        }
        if email is not None:
            payload["email"] = email
        if email_verified is not None:
            payload["email_verified"] = email_verified
        payload.update(extra or {})
        return jwt.encode(
            payload,
            sign_pem or self.priv_pem,
            algorithm="RS256",
            headers={"kid": kid or self.kid, "typ": "at+jwt"},
        )

    def credential(
        self, *, jti: str, iss: str | None = None, aud: str = AUD, extra: dict[str, Any] | None = None
    ) -> str:
        now = int(time.time())
        payload = {
            "sub": "agent@example.com",
            "email": "agent@example.com",
            "iss": iss or self.iss,
            "aud": aud,
            "iat": now,
            "exp": now + 600,
            "jti": jti,
            "scope": ["read"],
        }
        payload.update(extra or {})
        return "dc_" + jwt.encode(payload, self.priv_pem, algorithm="RS256", headers={"kid": self.kid})


@pytest.fixture()
def a() -> _Issuer:
    return _Issuer("a")


@pytest.fixture()
def b() -> _Issuer:
    return _Issuer("b")


# ---------------------------------------------------------------------------
# Multi-issuer acceptance criteria
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_token_from_issuer_a_does_not_verify_when_only_b_is_trusted(web, a, b):
    a.publish(web)
    b.publish(web)
    verifier = Verifier([b.config()])
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(a.access_token())
    assert exc_info.value.reason == "untrusted_issuer"


@pytest.mark.unit
def test_token_signed_by_a_key_claiming_iss_b_is_refused(web, a, b):
    """Same ``kid`` in both key sets, so only the signature can tell them apart."""
    a.publish(web)
    b.publish(web)
    verifier = Verifier([a.config(), b.config()])
    forged = a.access_token(iss=b.iss)  # signed with A's key, claims B
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(forged)
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_token_whose_aud_is_not_the_configured_audience_is_refused(web, a):
    a.publish(web)
    verifier = Verifier([a.config()])
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(a.access_token(aud="https://elsewhere.example.com"))
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_expired_token_is_refused(web, a):
    a.publish(web)
    verifier = Verifier([a.config()])
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(a.access_token(exp_offset=-120))
    assert exc_info.value.reason == "verify_failed"


@pytest.mark.unit
def test_valid_token_from_each_of_two_trusted_issuers_verifies_with_its_own_audience(web, a, b):
    a.publish(web)
    b.publish(web)
    verifier = Verifier([a.config(audience="aud-a"), b.config(audience="aud-b")])
    claims_a = verifier.verify(a.access_token(aud="aud-a"))
    claims_b = verifier.verify(b.access_token(aud="aud-b"))
    assert (claims_a.issuer, claims_b.issuer) == (a.iss, b.iss)
    with pytest.raises(TokenInvalidError):
        verifier.verify(b.access_token(aud="aud-a"))  # A's audience does not carry over to B


@pytest.mark.unit
def test_existing_datacrew_entry_is_one_configured_entry(web):
    """The default entry is plain configuration, usable like any other."""
    dc = _Issuer("dc")
    dc.iss = JWT_ISSUER
    dc.jwks_url = JWKS_URL
    dc.manifest_url = ACTIVE_JTI_URL
    dc.publish(web, active=["jti-1"])
    verifier = Verifier([dc.config(allow_email_subject=True)])
    assert verifier.verify(dc.credential(jti="jti-1")).issuer == JWT_ISSUER


# ---------------------------------------------------------------------------
# Issuer selection
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_kid_that_exists_only_in_another_trusted_issuers_keys_is_refused(web, a, b):
    """Cross-issuer ``kid`` confusion: B's key and kid, token claims A."""
    b_only = _Issuer("b", kid="only-in-b")
    b_only.iss, b_only.jwks_url = b.iss, b.jwks_url
    a.publish(web)
    b_only.publish(web)
    verifier = Verifier([a.config(), b_only.config()])
    token = b_only.access_token(iss=a.iss)  # B's key + kid, claiming A
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(token)
    assert exc_info.value.reason == "unknown_kid"
    assert b.jwks_url not in web.requested, "B's key set must never be consulted for an A token"


@pytest.mark.unit
def test_unknown_issuer_is_refused_without_any_network_call(web, a):
    stranger = _Issuer("stranger")
    verifier = Verifier([a.config()])
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(stranger.access_token())
    assert exc_info.value.reason == "untrusted_issuer"
    assert web.requested == []


@pytest.mark.unit
def test_unprefixed_unknown_issuer_credential_is_refused_without_network(web, a):
    stranger = _Issuer("stranger")
    verifier = Verifier([a.config(active_jti_url="https://a.example.com/m")])
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(stranger.credential(jti="x"))
    assert exc_info.value.reason == "untrusted_issuer"
    assert web.requested == []


@pytest.mark.unit
def test_token_without_an_iss_claim_is_refused(web, a):
    a.publish(web)
    verifier = Verifier([a.config()])
    now = int(time.time())
    token = jwt.encode(
        {"sub": "u", "aud": AUD, "exp": now + 60, "jti": "j"},
        a.priv_pem,
        algorithm="RS256",
        headers={"kid": a.kid, "typ": "at+jwt"},
    )
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(token)
    assert exc_info.value.reason == "untrusted_issuer"
    assert web.requested == []


@pytest.mark.unit
def test_hs256_token_using_the_public_key_as_secret_is_refused(web, a):
    """Algorithm confusion: RS256 only, nothing is taken from the token header."""
    a.publish(web)
    verifier = Verifier([a.config()])
    public_pem = (
        serialization.load_pem_private_key(a.priv_pem.encode(), password=None)
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    now = int(time.time())
    # PyJWT refuses to encode this on purpose, so assemble the JWT by hand.
    header = {"alg": "HS256", "typ": "at+jwt", "kid": a.kid}
    payload = {"sub": "u", "iss": a.iss, "aud": AUD, "exp": now + 60, "jti": "j"}
    signing_input = ".".join(_b64(json.dumps(part).encode()) for part in (header, payload))
    mac = hmac.new(public_pem, signing_input.encode(), hashlib.sha256).digest()
    forged = f"{signing_input}.{_b64(mac)}"
    with pytest.raises(TokenInvalidError):
        verifier.verify(forged)


@pytest.mark.unit
def test_bare_jwt_with_wrong_typ_is_not_an_access_token_for_any_issuer(web, a):
    a.publish(web)
    verifier = Verifier([a.config()])
    now = int(time.time())
    handoff = jwt.encode(
        {"sub": "u", "iss": a.iss, "aud": AUD, "exp": now + 60, "jti": "j"},
        a.priv_pem,
        algorithm="RS256",
        headers={"kid": a.kid, "typ": "JWT"},
    )
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(handoff)
    assert exc_info.value.reason == "not_an_access_token"


@pytest.mark.unit
def test_legacy_opaque_dc_token_is_rejected_without_network(web, a):
    verifier = Verifier([a.config(active_jti_url="https://a.example.com/m")])
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify("dc_" + "a" * 64)
    assert exc_info.value.reason == "not_a_jwt"
    assert web.requested == []


# ---------------------------------------------------------------------------
# Claims: issuer, user_id, email_verified
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_access_token_claims_carry_issuer_user_id_and_email_verified(web, a):
    a.publish(web)
    claims = Verifier([a.config()]).verify(a.access_token(sub="u-123", email="r@example.com", email_verified=True))
    assert claims.issuer == a.iss
    assert claims.user_id == "u-123"
    assert claims.email == "r@example.com"
    assert claims.email_verified is True


@pytest.mark.unit
@pytest.mark.parametrize("value", [None, False, "true", 1])
def test_email_verified_is_true_only_for_a_literal_true(web, a, value):
    a.publish(web)
    claims = Verifier([a.config()]).verify(a.access_token(email_verified=value))
    assert claims.email_verified is False


@pytest.mark.unit
@pytest.mark.parametrize("sub", ["", "   "])
def test_access_token_with_no_user_id_is_refused(web, a, sub):
    a.publish(web)
    with pytest.raises(TokenInvalidError) as exc_info:
        Verifier([a.config()]).verify(a.access_token(sub=sub))
    assert exc_info.value.reason == "missing_user_id"


@pytest.mark.unit
def test_access_token_whose_sub_is_the_email_is_refused_by_default(web, a):
    """An email address is not immutable, so it is not a user id."""
    a.publish(web)
    with pytest.raises(TokenInvalidError) as exc_info:
        Verifier([a.config()]).verify(a.access_token(sub="Reader@Example.com", email="reader@example.com"))
    assert exc_info.value.reason == "missing_user_id"


@pytest.mark.unit
def test_access_token_whose_sub_looks_like_an_email_is_refused_by_default(web, a):
    a.publish(web)
    with pytest.raises(TokenInvalidError) as exc_info:
        Verifier([a.config()]).verify(a.access_token(sub="someone@example.com", email="other@example.com"))
    assert exc_info.value.reason == "missing_user_id"


@pytest.mark.unit
def test_email_subject_is_accepted_only_where_the_entry_opts_in(web, a):
    a.publish(web)
    token = a.access_token(sub="reader@example.com", email="reader@example.com")
    claims = Verifier([a.config(allow_email_subject=True)]).verify(token)
    assert claims.user_id == "reader@example.com"


@pytest.mark.unit
def test_access_token_without_an_email_claim_is_refused_for_a_strict_issuer(web, a):
    """Without the opt-in, ``sub`` is an opaque id and cannot stand in for the email."""
    a.publish(web)
    with pytest.raises(TokenInvalidError) as exc_info:
        Verifier([a.config()]).verify(a.access_token(email=None))
    assert exc_info.value.reason == "missing_email"


# ---------------------------------------------------------------------------
# Per-issuer active-jti
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_entry_with_a_manifest_url_checks_credentials_against_it_as_today(web):
    m = _Issuer("m", manifest=True)
    m.publish(web, active=["live-jti"])
    verifier = Verifier([m.config()])
    assert verifier.verify(m.credential(jti="live-jti")).token_type == "credential"
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(m.credential(jti="revoked-jti"))
    assert exc_info.value.reason == "revoked_jti"


@pytest.mark.unit
def test_entry_with_a_manifest_url_fails_closed_on_a_cold_manifest(web):
    m = _Issuer("m", manifest=True)
    m.publish(web)
    web.routes[m.manifest_url] = httpx.ConnectError("down")
    with pytest.raises(TrustStoreUnavailableError) as exc_info:
        Verifier([m.config()]).verify(m.credential(jti="j"))
    assert exc_info.value.reason == "active_jti_unavailable"


@pytest.mark.unit
def test_entry_with_a_manifest_url_still_skips_the_manifest_for_access_tokens(web):
    """Exactly as today: the manifest guards ``dc_`` credentials, not access tokens."""
    m = _Issuer("m", manifest=True)
    m.publish(web)
    Verifier([m.config()]).verify(m.access_token())
    assert m.manifest_url not in web.requested


@pytest.mark.unit
def test_entry_without_a_manifest_url_verifies_access_tokens_with_no_manifest_fetch(web, a):
    a.publish(web)
    claims = Verifier([a.config()]).verify(a.access_token())
    assert claims.token_type == "access_token"
    assert web.requested == [a.jwks_url]
    assert not any("datacrew.space" in url for url in web.requested)


@pytest.mark.unit
def test_dc_credential_is_refused_from_an_entry_without_a_manifest_url(web, a):
    a.publish(web)
    verifier = Verifier([a.config()])
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(a.credential(jti="anything"))
    assert exc_info.value.reason == "credential_not_accepted"
    assert web.requested == []


@pytest.mark.unit
def test_one_issuers_unreachable_manifest_does_not_fail_another_issuer(web):
    x = _Issuer("x", manifest=True)
    y = _Issuer("y", manifest=True)
    x.publish(web, active=["jx"])
    y.publish(web, active=["jy"])
    web.routes[y.manifest_url] = httpx.ConnectError("y manifest down")
    verifier = Verifier([x.config(), y.config()])

    assert verifier.verify(x.credential(jti="jx")).issuer == x.iss
    with pytest.raises(TrustStoreUnavailableError):
        verifier.verify(y.credential(jti="jy"))
    assert verifier.verify(x.credential(jti="jx")).issuer == x.iss


@pytest.mark.unit
def test_active_jti_sets_are_per_issuer(web):
    x = _Issuer("x", manifest=True)
    y = _Issuer("y", manifest=True)
    x.publish(web, active=["shared-jti"])
    y.publish(web, active=[])
    verifier = Verifier([x.config(), y.config()])
    verifier.verify(x.credential(jti="shared-jti"))
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(y.credential(jti="shared-jti"))
    assert exc_info.value.reason == "revoked_jti"


# ---------------------------------------------------------------------------
# Per-issuer JWKS caches
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_jwks_cache_is_per_issuer_and_fails_closed_per_issuer(web, a, b):
    a.publish(web)
    web.routes[b.jwks_url] = httpx.ConnectError("b jwks down")
    verifier = Verifier([a.config(), b.config()])
    verifier.verify(a.access_token())
    with pytest.raises(TrustStoreUnavailableError) as exc_info:
        verifier.verify(b.access_token())
    assert exc_info.value.reason == "jwks_unavailable"
    verifier.verify(a.access_token())


@pytest.mark.unit
def test_stale_jwks_is_served_per_issuer_when_its_refresh_fails(web, a, b, caplog):
    a.publish(web)
    b.publish(web)
    verifier = Verifier([a.config(), b.config()], jwks_ttl_seconds=0.0)
    verifier.verify(a.access_token())
    verifier.verify(b.access_token())
    web.routes[a.jwks_url] = httpx.ConnectError("a jwks down")
    with caplog.at_level(logging.WARNING):
        assert verifier.verify(a.access_token()).issuer == a.iss
    assert any("serving stale copy" in r.getMessage() for r in caplog.records)
    assert verifier.verify(b.access_token()).issuer == b.iss


@pytest.mark.unit
def test_stale_manifest_is_served_per_issuer_when_its_refresh_fails(web):
    x = _Issuer("x", manifest=True)
    x.publish(web, active=["jx"])
    verifier = Verifier([x.config()], active_jti_ttl_seconds=0.0)
    verifier.verify(x.credential(jti="jx"))
    web.routes[x.manifest_url] = httpx.ConnectError("down")
    assert verifier.verify(x.credential(jti="jx")).issuer == x.iss


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_verifier_needs_at_least_one_issuer():
    with pytest.raises(IssuerConfigurationError) as exc_info:
        Verifier([])
    assert exc_info.value.reason == "no_issuers"


@pytest.mark.unit
def test_duplicate_issuer_urls_are_refused(a):
    with pytest.raises(IssuerConfigurationError) as exc_info:
        Verifier([a.config(), a.config()])
    assert exc_info.value.reason == "duplicate_issuer"


@pytest.mark.unit
def test_issuer_entry_without_an_audience_is_refused(a):
    with pytest.raises(IssuerConfigurationError) as exc_info:
        Verifier([a.config(audience=None)])
    assert exc_info.value.reason == "no_audience"


# ---------------------------------------------------------------------------
# Existing public function keeps working, against datacrew.space only
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_verify_datacrew_token_still_works_and_only_talks_to_datacrew_space(web):
    dc = _Issuer("dc")
    dc.iss, dc.jwks_url, dc.manifest_url = JWT_ISSUER, JWKS_URL, ACTIVE_JTI_URL
    dc.publish(web, active=["jti-1"])
    claims = verify_datacrew_token(dc.credential(jti="jti-1", aud="wiki"), audience="wiki", required_scope="read")
    assert claims.issuer == JWT_ISSUER
    assert claims.user_id == "agent@example.com"
    assert claims.email_verified is False
    assert set(web.requested) <= {JWKS_URL, ACTIVE_JTI_URL}


# ---------------------------------------------------------------------------
# Review fixes
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_public_verifier_refuses_the_built_in_entry_because_it_has_no_audience():
    """Finding 1: it used to build, then raise IssuerConfigurationError per request."""
    with pytest.raises(IssuerConfigurationError) as exc_info:
        Verifier([DATACREW_ISSUER])
    assert exc_info.value.reason == "no_audience"


@pytest.mark.unit
@pytest.mark.parametrize("audience", ["", (), []])
def test_empty_audience_is_refused_when_the_entry_is_built(audience):
    with pytest.raises(IssuerConfigurationError) as exc_info:
        IssuerConfig(issuer="https://x.example.com", jwks_url="https://x.example.com/jwks", audience=audience)
    assert exc_info.value.reason == "no_audience"


@pytest.mark.unit
def test_verify_never_raises_a_configuration_error_for_any_issuer_claim(web, a):
    a.publish(web)
    verifier = Verifier([a.config()])
    stranger = _Issuer("stranger")
    dc_forged = stranger.access_token(iss=JWT_ISSUER)
    for token in (dc_forged, stranger.credential(jti="j", iss=JWT_ISSUER), a.access_token(sign_pem=stranger.priv_pem)):
        with pytest.raises(TokenInvalidError):
            verifier.verify(token)


@pytest.mark.unit
@pytest.mark.parametrize("make_cache", [JwksCache, ActiveJtiCache])
def test_malformed_url_on_a_cold_cache_is_a_trust_store_error(make_cache):
    """Finding 2: httpx.InvalidURL is not an httpx.HTTPError."""
    with pytest.raises(TrustStoreUnavailableError):
        make_cache("http://[::1").get()


class _RecursiveJson:
    def raise_for_status(self) -> None:
        pass

    def json(self):
        raise RecursionError("deeply nested")


@pytest.mark.unit
@pytest.mark.parametrize(
    ("make_cache", "seed"),
    [
        (JwksCache, {"keys": []}),
        (ActiveJtiCache, frozenset({"j"})),
    ],
)
def test_recursion_error_serves_the_stale_copy_and_fails_closed_when_cold(monkeypatch, make_cache, seed):
    """Finding 3: deeply nested JSON must not escape raw."""
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _RecursiveJson())
    cold = make_cache("https://x.example.com/doc")
    with pytest.raises(TrustStoreUnavailableError):
        cold.get()
    warm = make_cache("https://x.example.com/doc", ttl_seconds=0.0)
    if make_cache is JwksCache:
        warm.doc = seed
    else:
        warm.active = seed
    assert warm.get() == seed


@pytest.mark.unit
def test_credential_user_id_falls_back_to_email_when_sub_is_missing(web):
    """Finding 4: documented, behaviour unchanged."""
    m = _Issuer("m", manifest=True)
    m.publish(web, active=["j"])
    now = int(time.time())
    payload = {"email": "agent@example.com", "iss": m.iss, "aud": AUD, "exp": now + 60, "jti": "j"}
    token = "dc_" + jwt.encode(payload, m.priv_pem, algorithm="RS256", headers={"kid": m.kid})
    claims = Verifier([m.config()]).verify(token)
    assert claims.user_id == "agent@example.com"
