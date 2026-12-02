"""Module-level seams of ``crew_auth.jwks`` / ``crew_auth.active_jti``.

The 0.2.0 module-level names are the cache of the built-in datacrew.space entry
behind ``verify_datacrew_token``. The ported 0.2.0 suite lives in
``test_v020_module_seams.py``; this file holds what is new: one test per
restored name, the negative case for ``Verifier``, and a mimic of the release
contract script a consumer may run against the issuer.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest
from test_multi_issuer import AUD, _Issuer, web  # noqa: F401  (web is a fixture)

from crew_auth import TokenInvalidError, TrustStoreUnavailableError, Verifier
from crew_auth import active_jti as active_jti_module
from crew_auth import jwks as jwks_module
from crew_auth.constants import ACTIVE_JTI_URL, JWKS_URL, JWT_ISSUER
from crew_auth.verify import _reset_default_verifier_for_tests, verify_datacrew_token


@pytest.fixture(autouse=True)
def _clean():
    _reset_default_verifier_for_tests()
    jwks_module._reset_cache_for_tests()
    active_jti_module._reset_cache_for_tests()
    yield
    _reset_default_verifier_for_tests()
    jwks_module._reset_cache_for_tests()
    active_jti_module._reset_cache_for_tests()


def _datacrew(manifest: bool = True) -> _Issuer:
    dc = _Issuer("dc", manifest=manifest)
    dc.iss = JWT_ISSUER
    return dc


def _verify(token: str):
    return verify_datacrew_token(token, audience=AUD, required_scope="read")


# --- one test per restored name -------------------------------------------


@pytest.mark.unit
def test_seeded_doc_and_fetched_at_serve_verify_datacrew_token_without_a_fetch(monkeypatch):
    dc = _datacrew()
    jwks_module._doc = {"keys": [dc.jwk]}
    jwks_module._fetched_at = time.monotonic()
    active_jti_module._active_jti = frozenset({"j1"})
    active_jti_module._fetched_at = time.monotonic()

    def boom():
        raise AssertionError("must be served from the seeded module state")

    monkeypatch.setattr(jwks_module, "_fetch_jwks", boom)
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", boom)
    assert _verify(dc.credential(jti="j1")).issuer == JWT_ISSUER


@pytest.mark.unit
def test_monkeypatched_fetch_functions_are_what_verify_datacrew_token_calls(monkeypatch):
    dc = _datacrew()
    calls = []
    monkeypatch.setattr(jwks_module, "_fetch_jwks", lambda: calls.append("jwks") or {"keys": [dc.jwk]})
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", lambda: calls.append("jti") or frozenset({"j1"}))
    _verify(dc.credential(jti="j1"))
    assert calls == ["jwks", "jti"]


@pytest.mark.unit
def test_get_jwks_and_get_active_jti_read_the_module_state_and_honour_force(monkeypatch):
    docs = iter([{"keys": [1]}, {"keys": [2]}])
    monkeypatch.setattr(jwks_module, "_fetch_jwks", lambda: next(docs))
    assert jwks_module.get_jwks() == {"keys": [1]}
    assert jwks_module.get_jwks() == {"keys": [1]}  # cached
    assert jwks_module.get_jwks(force=True) == {"keys": [2]}
    assert jwks_module._doc == {"keys": [2]}

    sets = iter([frozenset({"a"}), frozenset({"b"})])
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", lambda: next(sets))
    assert active_jti_module.get_active_jti() == frozenset({"a"})
    assert active_jti_module.get_active_jti(force=True) == frozenset({"b"})
    assert active_jti_module._active_jti == frozenset({"b"})


@pytest.mark.unit
def test_reset_cache_for_tests_clears_the_module_state():
    jwks_module._doc = {"keys": []}
    jwks_module._fetched_at = 5.0
    active_jti_module._active_jti = frozenset({"x"})
    active_jti_module._fetched_at = 5.0
    jwks_module._reset_cache_for_tests()
    active_jti_module._reset_cache_for_tests()
    assert jwks_module._doc is None and jwks_module._fetched_at == 0.0
    assert active_jti_module._active_jti is None and active_jti_module._fetched_at == 0.0


@pytest.mark.unit
def test_cold_module_caches_fail_closed_through_the_module_functions(monkeypatch):
    def down():
        raise ConnectionError("down")

    monkeypatch.setattr(jwks_module, "_fetch_jwks", down)
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", down)
    with pytest.raises(TrustStoreUnavailableError) as jwks_exc:
        jwks_module.get_jwks()
    with pytest.raises(TrustStoreUnavailableError) as jti_exc:
        active_jti_module.get_active_jti()
    assert (jwks_exc.value.reason, jti_exc.value.reason) == ("jwks_unavailable", "active_jti_unavailable")


@pytest.mark.unit
def test_url_attributes_are_read_at_fetch_time(web):  # noqa: F811
    dc = _datacrew()
    web.routes["http://one.test/jwks"] = {"keys": [dc.jwk]}
    web.routes["http://one.test/jti"] = {"active_jti": ["j1"]}
    jwks_module.JWKS_URL = "http://one.test/jwks"
    active_jti_module.ACTIVE_JTI_URL = "http://one.test/jti"
    try:
        _verify(dc.credential(jti="j1"))
    finally:
        jwks_module.JWKS_URL = _ORIG_JWKS_URL
        active_jti_module.ACTIVE_JTI_URL = _ORIG_JTI_URL
    assert web.requested == ["http://one.test/jwks", "http://one.test/jti"]


_ORIG_JWKS_URL = JWKS_URL
_ORIG_JTI_URL = ACTIVE_JTI_URL


# --- negative: a public Verifier ignores every module-level name -----------


@pytest.mark.unit
def test_verifier_with_its_own_issuers_ignores_the_module_level_names(web, monkeypatch):  # noqa: F811
    x = _Issuer("x", manifest=True)
    attacker = _Issuer("attacker")
    attacker.kid = x.kid  # same kid, different key
    x.publish(web, active=["real-jti"])

    # Poison every module-level name.
    jwks_module._doc = {"keys": [attacker.jwk]}
    jwks_module._fetched_at = time.monotonic()
    active_jti_module._active_jti = frozenset({"forged-jti"})
    active_jti_module._fetched_at = time.monotonic()

    def boom():
        raise AssertionError("a Verifier must not call the module-level fetchers")

    monkeypatch.setattr(jwks_module, "_fetch_jwks", boom)
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", boom)
    jwks_module.JWKS_URL = "http://poison.test/jwks"
    active_jti_module.ACTIVE_JTI_URL = "http://poison.test/jti"
    try:
        verifier = Verifier([x.config()])
        assert verifier.verify(x.credential(jti="real-jti")).issuer == x.iss
        with pytest.raises(TokenInvalidError) as revoked:
            verifier.verify(x.credential(jti="forged-jti"))
        assert revoked.value.reason == "revoked_jti"
        forged = attacker.access_token(iss=x.iss)  # attacker's key, X's kid and iss
        with pytest.raises(TokenInvalidError) as bad_sig:
            verifier.verify(forged)
        assert bad_sig.value.reason == "verify_failed"
    finally:
        jwks_module.JWKS_URL = _ORIG_JWKS_URL
        active_jti_module.ACTIVE_JTI_URL = _ORIG_JTI_URL
    assert not any("poison.test" in u for u in web.requested)


@pytest.mark.unit
def test_seeding_the_module_names_does_not_touch_a_verifier_cache(web):  # noqa: F811
    x = _Issuer("x")
    x.publish(web)
    verifier = Verifier([x.config()])
    jwks_module._doc = {"keys": []}
    jwks_module._fetched_at = time.monotonic()
    verifier.verify(x.access_token())
    assert x.jwks_url in web.requested


# --- mimic of a consumer's release contract script ---


class _Handler(BaseHTTPRequestHandler):
    docs: ClassVar[dict[str, object]] = {}

    def do_GET(self):
        body = json.dumps(self.docs[self.path]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.mark.unit
def test_contract_script_flow_reassign_urls_reset_verify_then_repoint_and_see_revoked(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    dc = _datacrew()
    handler = type("H", (_Handler,), {"docs": {}})
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    handler.docs.update(
        {
            "/jwks.json": {"keys": [dc.jwk]},
            "/before.json": {"active_jti": ["live-jti"]},
            "/after.json": {"active_jti": []},
        }
    )
    try:
        monkeypatch.setattr(jwks_module, "JWKS_URL", f"{base}/jwks.json")
        monkeypatch.setattr(active_jti_module, "ACTIVE_JTI_URL", f"{base}/before.json")
        jwks_module._reset_cache_for_tests()
        active_jti_module._reset_cache_for_tests()
        assert _verify(dc.credential(jti="live-jti")).token_type == "credential"

        monkeypatch.setattr(active_jti_module, "ACTIVE_JTI_URL", f"{base}/after.json")
        active_jti_module._reset_cache_for_tests()
        with pytest.raises(TokenInvalidError) as exc_info:
            _verify(dc.credential(jti="live-jti"))
        assert exc_info.value.reason == "revoked_jti"
    finally:
        server.shutdown()
        server.server_close()


# --- 0.2.0 caught any Exception from the patched fetchers (review finding) ---


def _boom():
    raise RuntimeError("down")


@pytest.mark.unit
def test_cold_module_caches_fail_closed_on_any_exception_from_the_fetchers(monkeypatch):
    monkeypatch.setattr(jwks_module, "_fetch_jwks", _boom)
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", _boom)
    with pytest.raises(TrustStoreUnavailableError) as jwks_exc:
        jwks_module.get_jwks()
    with pytest.raises(TrustStoreUnavailableError) as jti_exc:
        active_jti_module.get_active_jti()
    assert (jwks_exc.value.reason, jti_exc.value.reason) == ("jwks_unavailable", "active_jti_unavailable")


@pytest.mark.unit
def test_warm_stale_module_caches_serve_stale_on_any_exception_from_the_fetchers(monkeypatch):
    dc = _datacrew()
    jwks_module._doc = {"keys": [dc.jwk]}
    jwks_module._fetched_at = time.monotonic() - 10 * jwks_module.JWKS_CACHE_TTL_SECONDS
    active_jti_module._active_jti = frozenset({"j1"})
    active_jti_module._fetched_at = time.monotonic() - 10 * active_jti_module.ACTIVE_JTI_CACHE_TTL_SECONDS
    monkeypatch.setattr(jwks_module, "_fetch_jwks", _boom)
    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", _boom)
    assert _verify(dc.credential(jti="j1")).jti == "j1"


@pytest.mark.unit
def test_keyboard_interrupt_from_a_fetcher_is_not_swallowed(monkeypatch):
    def interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr(jwks_module, "_fetch_jwks", interrupted)
    with pytest.raises(KeyboardInterrupt):
        jwks_module.get_jwks()


@pytest.mark.unit
def test_per_call_audience_verifier_shares_module_caches_only_for_the_datacrew_issuer(web):  # noqa: F811
    other = _Issuer("other")
    other_cfg = other.config()
    verifier = Verifier._per_call_audience([other_cfg])
    assert verifier._runtime(other_cfg.issuer).jwks is not jwks_module.module_cache()


@pytest.mark.unit
def test_keyboard_interrupt_from_a_manifest_fetcher_is_not_swallowed(monkeypatch):
    def interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr(active_jti_module, "_fetch_active_jti", interrupted)
    with pytest.raises(KeyboardInterrupt):
        active_jti_module.get_active_jti()
