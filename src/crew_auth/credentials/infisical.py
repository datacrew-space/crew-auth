"""The `infisical` plugin: read-only, universal-auth machine identity, over httpx.

Routes (Infisical REST API; documented, verified live in the PR that added them):

- `POST {api_url}/api/v1/auth/universal-auth/login` with `{"clientId", "clientSecret"}`
  returns `{"accessToken", "expiresIn", ...}`.
- `GET {api_url}/api/v3/secrets/raw/{key}` with `environment`, `secretPath` and `workspaceId` or
  `workspaceSlug` returns `{"secret": {"secretKey", "secretValue", ...}}`.

The access token is held in memory until 60 seconds before it expires. Secret values are never cached,
and no response body or value goes into an exception message.
"""

from __future__ import annotations

import os
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

import httpx

from crew_auth.credentials.errors import (
    CredentialAccessDeniedError,
    CredentialNotFoundError,
    CredentialStoreConfigError,
    CredentialStoreUnavailableError,
)
from crew_auth.credentials.models import CredentialRef, SecretValue

CLIENT_ID_ENV = "INFISICAL_CLIENT_ID"
CLIENT_SECRET_ENV = "INFISICAL_CLIENT_SECRET"  # pragma: allowlist secret
DEFAULT_TIMEOUT_SECONDS = 10.0
TOKEN_REFRESH_MARGIN_SECONDS = 60.0
_SETTINGS = {"api_url", "environment", "project_id", "project_slug", "timeout_seconds"}


def _required_str(settings: Mapping[str, Any], name: str) -> str:
    value = settings.get(name)
    if not isinstance(value, str) or not value:
        raise CredentialStoreConfigError(f"infisical plugin: setting {name!r} is required and must be a string")
    return value


class InfisicalCredentialStore:
    """A read-only `CredentialStore` over one Infisical project and environment."""

    def __init__(
        self,
        *,
        api_url: str,
        environment: str,
        project_id: str | None = None,
        project_slug: str | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        environ: Mapping[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if bool(project_id) == bool(project_slug):
            raise CredentialStoreConfigError("infisical plugin: set exactly one of 'project_id' or 'project_slug'")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int | float) or timeout_seconds <= 0:
            raise CredentialStoreConfigError("infisical plugin: 'timeout_seconds' must be a positive number")
        if not api_url.startswith(("http://", "https://")):
            raise CredentialStoreConfigError("infisical plugin: 'api_url' must start with http:// or https://")
        env = os.environ if environ is None else environ
        client_id = env.get(CLIENT_ID_ENV)
        client_secret = env.get(CLIENT_SECRET_ENV)
        if not client_id:
            raise CredentialStoreConfigError(f"infisical plugin: environment variable {CLIENT_ID_ENV} is not set")
        if not client_secret:
            raise CredentialStoreConfigError(f"infisical plugin: environment variable {CLIENT_SECRET_ENV} is not set")
        self._api_url = api_url.rstrip("/")
        self._environment = environment
        self._workspace = {"workspaceId": project_id} if project_id else {"workspaceSlug": project_slug}
        self._timeout = float(timeout_seconds)
        self._client_id = client_id
        self._client_secret = client_secret
        self._transport = transport
        self._token: str | None = None
        self._token_expires_at = 0.0

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> InfisicalCredentialStore:
        unknown = set(settings) - _SETTINGS
        if unknown:
            raise CredentialStoreConfigError(f"infisical plugin: unknown settings {sorted(unknown)}")
        optional: dict[str, Any] = {}
        for name in ("project_id", "project_slug"):
            if name in settings:
                optional[name] = _required_str(settings, name)
        if "timeout_seconds" in settings:
            optional["timeout_seconds"] = settings["timeout_seconds"]
        return cls(
            api_url=_required_str(settings, "api_url"),
            environment=_required_str(settings, "environment"),
            **optional,
        )

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self._timeout, transport=self._transport)

    async def _login(self, client: httpx.AsyncClient) -> str:
        response = await self._send(
            client.post(
                f"{self._api_url}/api/v1/auth/universal-auth/login",
                json={"clientId": self._client_id, "clientSecret": self._client_secret},
            )
        )
        if response.status_code in (401, 403):
            raise CredentialAccessDeniedError(f"infisical login was refused (HTTP {response.status_code})")
        self._raise_for_unexpected(response.status_code, "login", ok=(200,))
        try:
            body = response.json()
        except ValueError as error:
            raise CredentialStoreUnavailableError("infisical login returned a body that is not JSON") from error
        token = body.get("accessToken") if isinstance(body, dict) else None
        expires_in = body.get("expiresIn") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token or isinstance(expires_in, bool):
            raise CredentialStoreUnavailableError("infisical login response has no usable accessToken")
        if not isinstance(expires_in, int | float) or expires_in <= 0:
            raise CredentialStoreUnavailableError("infisical login response has no usable expiresIn")
        self._token = token
        self._token_expires_at = time.monotonic() + float(expires_in)
        return token

    async def _bearer(self, client: httpx.AsyncClient) -> str:
        if self._token is None or time.monotonic() >= self._token_expires_at - TOKEN_REFRESH_MARGIN_SECONDS:
            return await self._login(client)
        return self._token

    @staticmethod
    async def _send(request: Any) -> httpx.Response:
        try:
            return await request
        except (httpx.TimeoutException, httpx.TransportError) as error:
            raise CredentialStoreUnavailableError(f"infisical request failed ({type(error).__name__})") from error

    @staticmethod
    def _raise_for_unexpected(status: int, what: str, *, ok: tuple[int, ...]) -> None:
        if status in ok:
            return
        raise CredentialStoreUnavailableError(f"infisical {what} answered HTTP {status}")

    async def _read(self, ref: CredentialRef) -> httpx.Response:
        """One single-key read, with one re-login and retry on a 401."""
        url = f"{self._api_url}/api/v3/secrets/raw/{quote(ref.key, safe='')}"
        params = {"environment": self._environment, "secretPath": ref.path, **self._workspace}
        async with self._client() as client:
            token = await self._bearer(client)
            response = await self._send(client.get(url, params=params, headers={"Authorization": f"Bearer {token}"}))
            if response.status_code == 401:
                token = await self._login(client)
                response = await self._send(
                    client.get(url, params=params, headers={"Authorization": f"Bearer {token}"})
                )
        if response.status_code in (401, 403):
            raise CredentialAccessDeniedError(
                f"infisical refused access to {ref.path!r} key {ref.key!r} (HTTP {response.status_code})"
            )
        return response

    async def get(self, ref: CredentialRef) -> SecretValue:
        response = await self._read(ref)
        if response.status_code == 404:
            raise CredentialNotFoundError(f"no credential at {ref.path!r} key {ref.key!r}")
        self._raise_for_unexpected(response.status_code, "secret read", ok=(200,))
        try:
            body = response.json()
        except ValueError as error:
            raise CredentialStoreUnavailableError("infisical secret read returned a body that is not JSON") from error
        secret = body.get("secret") if isinstance(body, dict) else None
        value = secret.get("secretValue") if isinstance(secret, dict) else None
        if not isinstance(value, str):
            raise CredentialStoreUnavailableError("infisical secret read response has no secretValue")
        return SecretValue(value)

    async def exists(self, ref: CredentialRef) -> bool:
        response = await self._read(ref)
        if response.status_code == 404:
            return False
        self._raise_for_unexpected(response.status_code, "secret read", ok=(200,))
        return True
