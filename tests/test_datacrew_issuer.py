"""Tests for the ``datacrew_issuer(audience=...)`` helper and empty-audience-member refusal.

Only the HTTP transport (``httpx.get``) is replaced, by a fake web serving
per-URL documents; the real Verifier, caches and claim checks run. No network.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from importlib.metadata import version
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

import crew_auth
from crew_auth import DATACREW_ISSUER, IssuerConfig, IssuerConfigurationError, TokenInvalidError, Verifier
from crew_auth.constants import ACTIVE_JTI_URL, JWKS_URL, JWT_ISSUER
from crew_auth.verify import _reset_default_verifier_for_tests

AUD = "https://blog.example.com"
OTHER = "https://other.example.com"


class _Web:
    def __init__(self) -> None:
        self.routes: dict[str, Any] = {}

    def get(self, url: str, **_kwargs: Any) -> Any:
        if url not in self.routes:
            raise httpx.ConnectError(f"no route for {url}")
        payload = self.routes[url]

        class _Resp:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> Any:
                return payload

        return _Resp()


class _DatacrewSite:
    """datacrew.space's real URLs, with a throwaway keypair published on them."""

    kid = "k1"

    def __init__(self, web: _Web, active: list[str]) -> None:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pem = priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()
        jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
        jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
        web.routes[JWKS_URL] = {"keys": [jwk]}
        web.routes[ACTIVE_JTI_URL] = {"active_jti": active}

    def _claims(self, aud: str, **extra: Any) -> dict[str, Any]:
        now = int(time.time())
        return {
            "iss": JWT_ISSUER,
            "aud": aud,
            "iat": now,
            "exp": now + 600,
            "jti": f"j-{uuid.uuid4()}",
            "scope": "read",
            **extra,
        }

    def access_token(self, aud: str) -> str:
        # datacrew.space puts the user's email in ``sub``.
        claims = self._claims(aud, sub="reader@example.com", email="reader@example.com")
        return jwt.encode(claims, self.pem, algorithm="RS256", headers={"kid": self.kid, "typ": "at+jwt"})

    def credential(self, aud: str, jti: str) -> str:
        claims = self._claims(aud, sub="agent@example.com", email="agent@example.com", jti=jti, scope=["read"])
        return "dc_" + jwt.encode(claims, self.pem, algorithm="RS256", headers={"kid": self.kid})


@pytest.fixture(autouse=True)
def _fresh_default_verifier():
    _reset_default_verifier_for_tests()
    yield
    _reset_default_verifier_for_tests()


@pytest.fixture()
def web(monkeypatch: pytest.MonkeyPatch) -> _Web:
    fake = _Web()
    monkeypatch.setattr(httpx, "get", fake.get)
    return fake


def _other_issuer() -> IssuerConfig:
    return IssuerConfig(
        issuer="https://other-idp.example.com", jwks_url="https://other-idp.example.com/jwks", audience=OTHER
    )


@pytest.mark.unit
def test_verifier_with_helper_entry_and_another_issuer_verifies_the_audience_and_refuses_another(web):
    site = _DatacrewSite(web, active=[])
    verifier = Verifier([crew_auth.datacrew_issuer(audience=AUD), _other_issuer()])
    claims = verifier.verify(site.access_token(AUD), required_scope="read")
    assert claims.issuer == JWT_ISSUER
    with pytest.raises(TokenInvalidError):
        verifier.verify(site.access_token("https://not-this-app.example.com"), required_scope="read")


@pytest.mark.unit
def test_dc_credential_verifies_through_the_helper_entry_with_the_active_jti_check(web):
    site = _DatacrewSite(web, active=["live"])
    verifier = Verifier([crew_auth.datacrew_issuer(audience=AUD), _other_issuer()])
    assert verifier.verify(site.credential(AUD, "live")).token_type == "credential"
    with pytest.raises(TokenInvalidError) as exc_info:
        verifier.verify(site.credential(AUD, "revoked"))
    assert exc_info.value.reason == "revoked_jti"


@pytest.mark.unit
def test_helper_entry_is_built_from_the_default_entrys_constants():
    entry = crew_auth.datacrew_issuer(audience=AUD)
    assert entry.issuer == DATACREW_ISSUER.issuer == JWT_ISSUER
    assert entry.jwks_url == DATACREW_ISSUER.jwks_url == JWKS_URL
    assert entry.active_jti_url == DATACREW_ISSUER.active_jti_url == ACTIVE_JTI_URL
    assert entry.allow_email_subject is DATACREW_ISSUER.allow_email_subject is True
    assert entry.audience == AUD


@pytest.mark.unit
@pytest.mark.parametrize("audience", ["", (), [], ("x", ""), [""]])
def test_helper_refuses_an_empty_audience(audience):
    with pytest.raises(IssuerConfigurationError) as exc_info:
        crew_auth.datacrew_issuer(audience=audience)
    assert exc_info.value.reason == "no_audience"


@pytest.mark.unit
@pytest.mark.parametrize("audience", [("x", ""), ["x", ""], ("", "x")])
def test_issuer_config_refuses_an_audience_with_an_empty_member(audience):
    with pytest.raises(IssuerConfigurationError) as exc_info:
        IssuerConfig(issuer="https://x.example.com", jwks_url="https://x.example.com/jwks", audience=audience)
    assert exc_info.value.reason == "no_audience"


@pytest.mark.unit
def test_issuer_config_still_accepts_a_fully_populated_audience_tuple():
    cfg = IssuerConfig(issuer="https://x.example.com", jwks_url="https://x.example.com/jwks", audience=("a", "b"))
    assert cfg.audiences() == ["a", "b"]


@pytest.mark.unit
def test_helper_is_exported_and_readme_shows_it():
    assert "datacrew_issuer" in crew_auth.__all__
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "datacrew_issuer(" in readme


@pytest.mark.unit
def test_installed_version_matches_pyproject():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    declared = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    assert declared is not None
    assert version("crew-auth") == declared.group(1)
