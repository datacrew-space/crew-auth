"""Live scenario against a real Infisical. Read-only; skipped unless CREW_AUTH_LIVE_INFISICAL=1.

Settings come from environment variables only (CREW_AUTH_LIVE_*) plus the machine identity
(INFISICAL_CLIENT_ID, INFISICAL_CLIENT_SECRET). It asserts lengths and exceptions, never values.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from crew_auth.credentials import (
    CredentialAccessDeniedError,
    CredentialNotFoundError,
    CredentialPathNotAllowedError,
    CredentialRef,
    CredentialStores,
    InfisicalCredentialStore,
)

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("CREW_AUTH_LIVE_INFISICAL") != "1", reason="set CREW_AUTH_LIVE_INFISICAL=1"),
]


def _project() -> dict[str, str]:
    if os.environ.get("CREW_AUTH_LIVE_PROJECT_ID"):
        return {"project_id": os.environ["CREW_AUTH_LIVE_PROJECT_ID"]}
    return {"project_slug": os.environ["CREW_AUTH_LIVE_PROJECT_SLUG"]}


def _stores(project: dict[str, str]) -> CredentialStores:
    path = os.environ["CREW_AUTH_LIVE_PATH"]
    settings = {
        "api_url": os.environ["CREW_AUTH_LIVE_API_URL"],
        "environment": os.environ["CREW_AUTH_LIVE_ENVIRONMENT"],
        **project,
    }
    entry = {"plugin": "infisical", "settings": settings, "allowed_prefixes": [path]}
    return CredentialStores.from_config({"stores": {"default": entry}})


def _ref(key: str | None = None, path: str | None = None) -> CredentialRef:
    return CredentialRef("default", path or os.environ["CREW_AUTH_LIVE_PATH"], key or os.environ["CREW_AUTH_LIVE_KEY"])


def test_get_existing_key_returns_a_value():
    value = asyncio.run(_stores(_project()).get(_ref()))
    assert len(value.reveal()) > 0
    assert str(value) == "[REDACTED]"


def test_exists_true_for_the_key_and_false_for_a_made_up_key():
    stores = _stores(_project())
    assert asyncio.run(stores.exists(_ref())) is True
    assert asyncio.run(stores.exists(_ref("CREW_AUTH_NO_SUCH_KEY_7f3a"))) is False


def test_made_up_key_is_not_found():
    with pytest.raises(CredentialNotFoundError):
        asyncio.run(_stores(_project()).get(_ref("CREW_AUTH_NO_SUCH_KEY_7f3a")))


def test_path_outside_the_allow_list_makes_no_http_call(monkeypatch):
    stores = _stores(_project())
    calls = []
    original = InfisicalCredentialStore._client
    monkeypatch.setattr(InfisicalCredentialStore, "_client", lambda self: calls.append(1) or original(self))
    with pytest.raises(CredentialPathNotAllowedError):
        asyncio.run(stores.get(_ref(path="/crew-auth-outside-allow-list")))
    assert calls == []


@pytest.mark.skipif(not os.environ.get("CREW_AUTH_LIVE_DENIED_PROJECT_ID"), reason="no denied project configured")
def test_a_project_the_identity_cannot_see_is_access_denied():
    stores = _stores({"project_id": os.environ["CREW_AUTH_LIVE_DENIED_PROJECT_ID"]})
    with pytest.raises(CredentialAccessDeniedError):
        asyncio.run(stores.get(_ref()))
