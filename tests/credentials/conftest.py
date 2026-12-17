"""Backends for the contract suite: each one is a `CredentialStores` plus a way to seed it and count plugin calls."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx
import pytest

from crew_auth.credentials import CredentialStores, InfisicalCredentialStore, InMemoryCredentialStore, stores

ALLOWED = ["/apps/demo"]
SEEDED = {"/apps/demo": {"TOKEN": "s3cret-value"}}
CLIENT_ID = "test-client-id"
CLIENT_SECRET = "test-client-secret"  # pragma: allowlist secret
PROJECT_ID = "11111111-2222-3333-4444-555555555555"
ENVIRONMENT = "dev"


@pytest.fixture(autouse=True)
def _isolated_plugin_registry(monkeypatch):
    monkeypatch.setattr(stores, "_PLUGINS", dict(stores._PLUGINS))


@pytest.fixture(autouse=True)
def _identity_env(request, monkeypatch):
    if request.node.get_closest_marker("live"):
        return  # the live scenario uses the real machine identity from the environment
    monkeypatch.setenv("INFISICAL_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("INFISICAL_CLIENT_SECRET", CLIENT_SECRET)


class FakeInfisical:
    """An `httpx.MockTransport` handler for the login route and the single-key read route.

    It asserts the query parameters and the Bearer header, so a wrong request fails the test.
    """

    def __init__(self, secrets: dict[str, dict[str, str]], *, workspace: dict[str, str]):
        self.secrets = secrets
        self.workspace = workspace
        self.requests: list[httpx.Request] = []
        self.logins = 0
        self.token: str | None = None
        self.expires_in = 7200
        self.script: list[httpx.Response | Exception] = []

    def invalidate_token(self) -> None:
        self.token = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/api/v1/auth/universal-auth/login":
            assert request.method == "POST"
            assert json.loads(request.content) == {"clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET}
            self.logins += 1
            self.token = f"token-{self.logins}"
            return httpx.Response(200, json={"accessToken": self.token, "expiresIn": self.expires_in})
        assert request.method == "GET"
        assert request.url.path.startswith("/api/v3/secrets/raw/")
        key = request.url.path.removeprefix("/api/v3/secrets/raw/")
        if request.headers.get("authorization") != f"Bearer {self.token}" or self.token is None:
            return httpx.Response(401, json={"message": "bad token"})
        params = dict(request.url.params)
        assert params.pop("environment") == ENVIRONMENT
        path = params.pop("secretPath")
        assert params == self.workspace
        if self.script:
            outcome = self.script.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        if key in self.secrets.get(path, {}):
            return httpx.Response(200, json={"secret": {"secretKey": key, "secretValue": self.secrets[path][key]}})
        return httpx.Response(404, json={"message": "not found"})


@dataclass
class Backend:
    name: str
    stores: CredentialStores
    calls: Callable[[], int]
    fake: FakeInfisical | None = None
    extra: dict = field(default_factory=dict)


def _memory_backend() -> Backend:
    calls = []

    class Spy(InMemoryCredentialStore):
        async def get(self, ref):
            calls.append(ref)
            return await super().get(ref)

        async def exists(self, ref):
            calls.append(ref)
            return await super().exists(ref)

    stores.register_plugin("spy-memory", lambda settings: Spy(settings["values"]))
    config = {
        "stores": {"default": {"plugin": "spy-memory", "settings": {"values": SEEDED}, "allowed_prefixes": ALLOWED}}
    }
    return Backend("memory", CredentialStores.from_config(config), lambda: len(calls))


def _infisical_backend() -> Backend:
    fake = FakeInfisical({k: dict(v) for k, v in SEEDED.items()}, workspace={"workspaceId": PROJECT_ID})

    def factory(settings):
        return InfisicalCredentialStore(
            api_url=settings["api_url"],
            environment=settings["environment"],
            project_id=settings["project_id"],
            transport=httpx.MockTransport(fake),
        )

    stores.register_plugin("fake-infisical", factory)
    settings = {"api_url": "https://secrets.example.com", "environment": ENVIRONMENT, "project_id": PROJECT_ID}
    config = {"stores": {"default": {"plugin": "fake-infisical", "settings": settings, "allowed_prefixes": ALLOWED}}}
    return Backend("infisical", CredentialStores.from_config(config), lambda: len(fake.requests), fake)


@pytest.fixture(params=["memory", "infisical"])
def backend(request) -> Backend:
    return _memory_backend() if request.param == "memory" else _infisical_backend()
