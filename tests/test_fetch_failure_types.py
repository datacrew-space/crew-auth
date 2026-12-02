"""What a failed JWKS / active-jti fetch does, for every kind of exception.

The built-in datacrew.space caches call a module-level fetcher (``_fetch_jwks``,
``_fetch_active_jti``) that consumers may replace. Whatever that fetcher raises,
an unverifiable token is refused: a cold cache raises ``TrustStoreUnavailableError``
(never an empty keyset or an empty revocation set), a warm cache serves its stale
copy, and nothing else escapes as a new exception type. ``KeyboardInterrupt`` and
``SystemExit`` are not failures and still propagate.

These tests pin that behaviour so a change to the ``except`` clauses that
narrows it fails here.
"""

from __future__ import annotations

import json
import time

import httpx
import pytest
from test_multi_issuer import AUD, _Issuer

from crew_auth import TrustStoreUnavailableError
from crew_auth import active_jti as active_jti_module
from crew_auth import jwks as jwks_module
from crew_auth.constants import JWT_ISSUER
from crew_auth.jwks import JwksCache
from crew_auth.verify import _reset_default_verifier_for_tests, verify_datacrew_token

_REQUEST = httpx.Request("GET", "https://issuer.example.com/doc")

# Everything the real fetch path can raise, then exceptions it cannot raise today but
# a consumer-supplied fetcher can.
REAL_FETCH_ERRORS = [
    httpx.ConnectError("refused"),
    httpx.ReadTimeout("slow"),
    httpx.UnsupportedProtocol("bad scheme"),
    httpx.DecodingError("bad encoding"),
    httpx.HTTPStatusError("503", request=_REQUEST, response=httpx.Response(503, request=_REQUEST)),
    httpx.InvalidURL("bad url"),
    json.JSONDecodeError("not json", "x", 0),
    ValueError("not a keyset"),
    TypeError("wrong type"),
    OSError("socket"),
    ConnectionResetError("reset"),
    RecursionError("deeply nested"),
]
SUPPLIED_FETCHER_ERRORS = [
    RuntimeError("down"),
    KeyError("keys"),
    AttributeError("no attr"),
    ZeroDivisionError("oops"),
]
ALL_ERRORS = REAL_FETCH_ERRORS + SUPPLIED_FETCHER_ERRORS
IDS = [type(e).__name__ for e in ALL_ERRORS]


@pytest.fixture(autouse=True)
def _clean():
    _reset_default_verifier_for_tests()
    jwks_module._reset_cache_for_tests()
    active_jti_module._reset_cache_for_tests()
    yield
    _reset_default_verifier_for_tests()
    jwks_module._reset_cache_for_tests()
    active_jti_module._reset_cache_for_tests()


def _raiser(exc: BaseException):
    def fetch():
        raise exc

    return fetch


def _make_stale(doc_attr: str, value, ttl: float, module) -> None:
    setattr(module, doc_attr, value)
    module._fetched_at = time.monotonic() - 10 * ttl


@pytest.mark.unit
@pytest.mark.parametrize("exc", ALL_ERRORS, ids=IDS)
def test_cold_jwks_fails_closed_for_every_error_type(monkeypatch, exc):
    monkeypatch.setattr(jwks_module, "_fetch_jwks", _raiser(exc))
    with pytest.raises(TrustStoreUnavailableError) as raised:
        jwks_module.get_jwks()
    assert raised.value.reason == "jwks_unavailable"
    assert raised.value.__cause__ is not None


@pytest.mark.unit
@pytest.mark.parametrize("exc", ALL_ERRORS, ids=IDS)
def test_cold_active_jti_fails_closed_for_every_error_type(monkeypatch, exc):
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", _raiser(exc))
    with pytest.raises(TrustStoreUnavailableError) as raised:
        active_jti_module.get_active_jti()
    assert raised.value.reason == "active_jti_unavailable"
    assert raised.value.__cause__ is not None


@pytest.mark.unit
@pytest.mark.parametrize("exc", ALL_ERRORS, ids=IDS)
def test_warm_jwks_serves_the_stale_copy_for_every_error_type(monkeypatch, exc):
    doc = {"keys": []}
    _make_stale("_doc", doc, jwks_module.JWKS_CACHE_TTL_SECONDS, jwks_module)
    monkeypatch.setattr(jwks_module, "_fetch_jwks", _raiser(exc))
    assert jwks_module.get_jwks() is doc


@pytest.mark.unit
@pytest.mark.parametrize("exc", ALL_ERRORS, ids=IDS)
def test_warm_active_jti_serves_the_stale_copy_for_every_error_type(monkeypatch, exc):
    manifest = frozenset({"j1"})
    _make_stale("_active_jti", manifest, active_jti_module.ACTIVE_JTI_CACHE_TTL_SECONDS, active_jti_module)
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", _raiser(exc))
    assert active_jti_module.get_active_jti() == manifest


@pytest.mark.unit
@pytest.mark.parametrize("exc", [RuntimeError("down"), ZeroDivisionError("oops"), httpx.ConnectError("refused")])
def test_unverifiable_token_is_refused_with_the_trust_store_error(monkeypatch, exc):
    """End to end: with no cached trust data, verification raises one documented type."""
    issuer = _Issuer("dc")
    issuer.iss = JWT_ISSUER
    token = issuer.credential(jti="j1")
    monkeypatch.setattr(jwks_module, "_fetch_jwks", _raiser(exc))
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", _raiser(exc))
    with pytest.raises(TrustStoreUnavailableError):
        verify_datacrew_token(token, audience=AUD, required_scope="read")


@pytest.mark.unit
@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(1)], ids=["KeyboardInterrupt", "SystemExit"])
def test_interpreter_exits_are_not_swallowed_by_either_cache(monkeypatch, exc):
    monkeypatch.setattr(jwks_module, "_fetch_jwks", _raiser(exc))
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", _raiser(exc))
    with pytest.raises(type(exc)):
        jwks_module.get_jwks()
    with pytest.raises(type(exc)):
        active_jti_module.get_active_jti()


@pytest.mark.unit
@pytest.mark.parametrize("exc", REAL_FETCH_ERRORS, ids=[type(e).__name__ for e in REAL_FETCH_ERRORS])
def test_public_cache_cold_fails_closed_for_every_real_fetch_error(exc):
    cache = JwksCache("https://issuer.example.com/jwks.json")
    cache.fetch = _raiser(exc)  # type: ignore[method-assign]
    with pytest.raises(TrustStoreUnavailableError):
        cache.get()


@pytest.mark.unit
def test_public_cache_never_returns_a_document_when_an_unexpected_error_escapes():
    """A Verifier's own cache keeps the narrow list; an error outside it is raised, not swallowed."""
    cache = JwksCache("https://issuer.example.com/jwks.json")
    cache.fetch = _raiser(RuntimeError("bug"))  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        cache.get()
    assert cache.doc is None
