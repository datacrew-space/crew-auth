"""Infisical plugin behaviour beyond the contract: statuses, token handling and settings."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from conftest import CLIENT_SECRET, ENVIRONMENT, PROJECT_ID, FakeInfisical

from crew_auth.credentials import (
    CredentialAccessDeniedError,
    CredentialNotFoundError,
    CredentialRef,
    CredentialStoreConfigError,
    CredentialStoreUnavailableError,
    InfisicalCredentialStore,
)

REF = CredentialRef("default", "/apps/demo", "TOKEN")
VALUE = "s3cret-value"


def make(fake: FakeInfisical, **overrides) -> InfisicalCredentialStore:
    kwargs = {
        "api_url": "https://secrets.example.com/",
        "environment": ENVIRONMENT,
        "project_id": PROJECT_ID,
        "transport": httpx.MockTransport(fake),
    }
    return InfisicalCredentialStore(**(kwargs | overrides))


def fake_for(**extra) -> FakeInfisical:
    return FakeInfisical({"/apps/demo": {"TOKEN": VALUE}}, workspace={"workspaceId": PROJECT_ID}, **extra)


def test_get_sends_bearer_and_query_and_returns_the_value():
    fake = fake_for()
    assert asyncio.run(make(fake).get(REF)).reveal() == VALUE
    assert fake.logins == 1
    assert fake.requests[-1].url.host == "secrets.example.com"


def test_project_slug_is_sent_as_workspace_slug():
    fake = FakeInfisical({"/apps/demo": {"TOKEN": VALUE}}, workspace={"workspaceSlug": "demo-project"})
    store = make(fake, project_id=None, project_slug="demo-project")
    assert asyncio.run(store.get(REF)).reveal() == VALUE


def test_token_is_reused_between_calls_and_values_are_not_cached():
    fake = fake_for()
    store = make(fake)
    asyncio.run(store.get(REF))
    fake.secrets["/apps/demo"]["TOKEN"] = "rotated"
    assert asyncio.run(store.get(REF)).reveal() == "rotated"
    assert fake.logins == 1


def test_token_is_renewed_inside_the_refresh_margin():
    fake = fake_for()
    fake.expires_in = 30
    store = make(fake)
    asyncio.run(store.get(REF))
    asyncio.run(store.get(REF))
    assert fake.logins == 2


def test_a_401_triggers_exactly_one_relogin_and_retry():
    fake = fake_for()
    store = make(fake)
    asyncio.run(store.get(REF))
    fake.invalidate_token()
    assert asyncio.run(store.get(REF)).reveal() == VALUE
    assert fake.logins == 2


def test_a_second_401_is_access_denied():
    fake = fake_for()
    fake.script = []
    store = make(fake)
    asyncio.run(store.get(REF))
    original = fake.__call__

    def always_401(request):
        if request.url.path.startswith("/api/v3/"):
            fake.requests.append(request)
            return httpx.Response(401, json={"message": "no"})
        return original(request)

    store._transport = httpx.MockTransport(always_401)
    with pytest.raises(CredentialAccessDeniedError):
        asyncio.run(store.get(REF))
    with pytest.raises(CredentialAccessDeniedError):
        asyncio.run(store.exists(REF))


@pytest.mark.parametrize("method", ["get", "exists"])
def test_403_is_access_denied(method):
    fake = fake_for()
    fake.script = [httpx.Response(403, json={"message": f"leak {VALUE}"})]
    with pytest.raises(CredentialAccessDeniedError) as info:
        asyncio.run(getattr(make(fake), method)(REF))
    assert VALUE not in str(info.value)


@pytest.mark.parametrize("method", ["get", "exists"])
@pytest.mark.parametrize(
    "outcome",
    [
        httpx.Response(500, text=VALUE),
        httpx.Response(503, text=VALUE),
        httpx.Response(418, text=VALUE),
        httpx.ReadTimeout("slow"),
        httpx.ConnectError("down"),
    ],
)
def test_unavailable_statuses_and_network_failures(method, outcome):
    fake = fake_for()
    fake.script = [outcome]
    with pytest.raises(CredentialStoreUnavailableError) as info:
        asyncio.run(getattr(make(fake), method)(REF))
    assert VALUE not in str(info.value)


def test_unexpected_status_names_the_number():
    fake = fake_for()
    fake.script = [httpx.Response(418)]
    with pytest.raises(CredentialStoreUnavailableError, match="418"):
        asyncio.run(make(fake).get(REF))


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"secret": {}}', b'{"secret": {"secretValue": 5}}'])
def test_malformed_success_body_is_unavailable_and_exists_ignores_the_body(body):
    fake = fake_for()
    fake.script = [httpx.Response(200, content=body), httpx.Response(200, content=body)]
    store = make(fake)
    with pytest.raises(CredentialStoreUnavailableError):
        asyncio.run(store.get(REF))
    assert asyncio.run(store.exists(REF)) is True


def test_not_found_message_has_no_value():
    fake = fake_for()
    with pytest.raises(CredentialNotFoundError) as info:
        asyncio.run(make(fake).get(CredentialRef("default", "/apps/demo", "NOPE")))
    assert "NOPE" in str(info.value)


def test_login_refusal_is_access_denied_and_login_failure_unavailable():
    transport = httpx.MockTransport(lambda request: httpx.Response(401, text=CLIENT_SECRET))
    with pytest.raises(CredentialAccessDeniedError) as info:
        asyncio.run(make(fake_for(), transport=transport).get(REF))
    assert CLIENT_SECRET not in str(info.value)
    transport = httpx.MockTransport(lambda request: httpx.Response(502))
    with pytest.raises(CredentialStoreUnavailableError):
        asyncio.run(make(fake_for(), transport=transport).get(REF))


def test_every_request_carries_the_timeout():
    fake = fake_for()
    store = make(fake, timeout_seconds=3)
    assert store._client().timeout == httpx.Timeout(3.0)


@pytest.mark.parametrize(
    "overrides",
    [
        {"project_id": None},
        {"project_slug": "also-set"},
        {"timeout_seconds": 0},
        {"timeout_seconds": "10"},
        {"api_url": "ftp://example.com"},
    ],
)
def test_bad_constructor_settings(overrides):
    with pytest.raises(CredentialStoreConfigError):
        make(fake_for(), **overrides)


@pytest.mark.parametrize("missing", ["INFISICAL_CLIENT_ID", "INFISICAL_CLIENT_SECRET"])
def test_missing_identity_names_the_variable_only(monkeypatch, missing):
    monkeypatch.delenv(missing)
    with pytest.raises(CredentialStoreConfigError, match=missing) as info:
        make(fake_for())
    assert CLIENT_SECRET not in str(info.value)


def test_from_settings_validates():
    good = {"api_url": "https://secrets.example.com", "environment": "dev", "project_slug": "demo"}
    assert InfisicalCredentialStore.from_settings(good)
    for bad in (
        {**good, "project_id": PROJECT_ID},
        {k: v for k, v in good.items() if k != "project_slug"},
        {k: v for k, v in good.items() if k != "api_url"},
        {k: v for k, v in good.items() if k != "environment"},
        {**good, "surprise": 1},
    ):
        with pytest.raises(CredentialStoreConfigError):
            InfisicalCredentialStore.from_settings(bad)
