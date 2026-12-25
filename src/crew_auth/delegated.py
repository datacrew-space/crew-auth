"""Client for mdrag's delegated-token protocol: exchange, refresh and whoami.

An app holds an app credential. With it, and a driver's credential (a ``dc_``
token, a wiki assertion, or a stored ``dcd_`` for an agent-started run), it
asks mdrag for a delegated ``dcd_`` token that acts for the user. This module
is that client, framework-free and sync like the rest of crew_auth (async
callers offload with ``asyncio.to_thread``).

The wire shapes are mdrag's: ``POST /api/v1/apps/token`` (``TokenExchangeRequest``
in, ``TokenExchangeResponse`` out) and ``GET /api/v1/users/me``
(``UserResponse``). The refresh window (``refresh_until``) is inside the token
and not in the response, so the client cannot know it: it learns that the
window has closed when mdrag answers ``delegated_token_refresh_expired``.

The token value never leaves :class:`DelegatedToken` except through
``reveal()``. This module logs nothing, and exception text is built from the
HTTP status and mdrag's ``error_code`` only.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from crew_auth.constants import (
    APP_CREDENTIAL_HEADER,
    APP_TOKEN_PATH,
    DELEGATED_TOKEN_PREFIX,
    HTTP_TIMEOUT_SECONDS,
    SUBJECT_DC_TOKEN,
    SUBJECT_DELEGATED_TOKEN,
    TOKEN_EXCHANGE_GRANT,
    WHOAMI_PATH,
)
from crew_auth.exceptions import (
    AnonymousCallerError,
    AppCredentialError,
    AppDisabledError,
    DelegatedTokenError,
    DelegatedTokenExpiredError,
    DelegatedTokenInvalidError,
    DelegatedTokenRefreshExpiredError,
    DelegatedTokenUserRevokedError,
    MdragResponseError,
    MdragUnavailableError,
    SubjectTokenInvalidError,
    TokenExchangeRefusedError,
)

__all__ = ["DelegatedIdentity", "DelegatedToken", "DelegatedTokenClient"]

# mdrag's `error_code` -> the named refusal. Anything else is MdragResponseError.
_REFUSALS: dict[str, type[DelegatedTokenError]] = {
    "app_credential_invalid": AppCredentialError,
    "app_credential_required": AppCredentialError,
    "app_credential_not_allowed_for_slug": AppCredentialError,
    "app_credential_without_user_credential": AppCredentialError,
    "subject_token_invalid": SubjectTokenInvalidError,
    "token_exchange_refused": TokenExchangeRefusedError,
    "delegated_token_invalid": DelegatedTokenInvalidError,
    "delegated_token_expired": DelegatedTokenExpiredError,
    "delegated_token_refresh_expired": DelegatedTokenRefreshExpiredError,
    "delegated_token_user_revoked": DelegatedTokenUserRevokedError,
    "app_disabled": AppDisabledError,
}


class DelegatedToken:
    """A ``dcd_`` token and the run it was minted for.

    ``repr`` and ``str`` are redacted; read the value with :meth:`reveal`.
    ``expires_at`` is on the client's clock (``time.monotonic`` by default), so
    it is meaningful only to the client that minted the token.
    """

    __slots__ = ("_value", "actor", "agent_run_id", "expires_at")

    def __init__(self, value: str, *, actor: str, agent_run_id: str, expires_at: float) -> None:
        self._value = value
        self.actor = actor
        self.agent_run_id = agent_run_id
        self.expires_at = expires_at

    def reveal(self) -> str:
        """The raw token, for an ``Authorization: Bearer`` header. Never log it."""
        return self._value

    def seconds_left(self, now: float) -> float:
        """Seconds until expiry on the same clock as ``now`` (0 once past)."""
        return max(0.0, self.expires_at - now)

    def __repr__(self) -> str:
        return f"DelegatedToken(<redacted>, actor={self.actor!r}, agent_run_id={self.agent_run_id!r})"

    __str__ = __repr__


@dataclass(frozen=True)
class DelegatedIdentity:
    """Who a ``dcd_`` token acts as: a real user (``user_id`` is never empty) and its run."""

    user_id: str
    email: str
    app_slug: str | None
    actor: str | None
    agent_run_id: str | None


class DelegatedTokenClient:
    """Exchange, refresh and whoami against one mdrag.

    ``timeout`` (seconds) is the deadline of every call. ``transport`` and
    ``clock`` exist for tests.
    """

    def __init__(
        self,
        base_url: str,
        app_credential: str,
        *,
        timeout: float = HTTP_TIMEOUT_SECONDS,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._app_credential = app_credential
        self._clock = clock
        self._http = httpx.Client(timeout=timeout, transport=transport)

    def __repr__(self) -> str:
        return f"DelegatedTokenClient(base_url={self._base_url!r}, app_credential=<redacted>)"

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> DelegatedTokenClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def exchange(
        self,
        subject_token: str,
        *,
        actor: str,
        agent_run_id: str,
        subject_token_type: str = SUBJECT_DC_TOKEN,
    ) -> DelegatedToken:
        """Trade the driver's credential for a delegated token.

        Args:
            subject_token: a ``dc_`` token, wiki assertion, or stored ``dcd_``.
            actor: the agent acting for the user (becomes ``act.sub``).
            agent_run_id: the run the token is for.
            subject_token_type: the URN of ``subject_token``'s type.

        Raises:
            DelegatedTokenError: a named subclass for each refusal.
        """
        return self._mint(
            subject_token,
            subject_token_type=subject_token_type,
            actor=actor,
            agent_run_id=agent_run_id,
        )

    def refresh(self, token: DelegatedToken) -> DelegatedToken:
        """Renew ``token`` inside its refresh window, keeping its actor and run.

        Raises:
            DelegatedTokenExpiredError: the token's expiry has already passed (no call is made).
            DelegatedTokenRefreshExpiredError: mdrag says the refresh window has closed.
            DelegatedTokenError: a named subclass for any other refusal.
        """
        if token.seconds_left(self._clock()) <= 0:
            raise DelegatedTokenExpiredError(
                "delegated token has expired; exchange the user's credential again",
                reason="delegated_token_expired",
            )
        return self._mint(
            token.reveal(),
            subject_token_type=SUBJECT_DELEGATED_TOKEN,
            actor=token.actor,
            agent_run_id=token.agent_run_id,
        )

    def whoami(self, token: DelegatedToken) -> DelegatedIdentity:
        """The user and run ``token`` acts as.

        Raises:
            AnonymousCallerError: mdrag answered with the anonymous record.
            DelegatedTokenError: a named subclass for any refusal.
        """
        body = self._request("GET", WHOAMI_PATH, headers={"Authorization": f"Bearer {token.reveal()}"})
        try:
            user_id = body["user_id"]
            email = body["email"]
        except KeyError as exc:
            raise MdragResponseError(
                f"whoami response is missing {exc.args[0]!r}", reason="bad_response", status=200
            ) from None
        if not isinstance(user_id, str) or not isinstance(email, str):
            raise MdragResponseError("whoami response has the wrong shape", reason="bad_response", status=200)
        if not user_id:
            raise AnonymousCallerError(
                "whoami returned the anonymous record (empty user_id)",
                reason="anonymous_caller",
                status=200,
            )
        return DelegatedIdentity(
            user_id=user_id,
            email=email,
            app_slug=body.get("app_slug"),
            actor=body.get("actor"),
            agent_run_id=body.get("agent_run_id"),
        )

    def _mint(self, subject_token: str, *, subject_token_type: str, actor: str, agent_run_id: str) -> DelegatedToken:
        body = self._request(
            "POST",
            APP_TOKEN_PATH,
            headers={APP_CREDENTIAL_HEADER: self._app_credential},
            json={
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": subject_token,
                "subject_token_type": subject_token_type,
                "actor": actor,
                "agent_run_id": agent_run_id,
            },
        )
        try:
            value = body["access_token"]
            expires_in = body["expires_in"]
        except KeyError as exc:
            raise MdragResponseError(
                f"exchange response is missing {exc.args[0]!r}",
                reason="bad_response",
                status=200,
            ) from None
        if (
            not isinstance(value, str)
            or not value.startswith(DELEGATED_TOKEN_PREFIX)
            or isinstance(expires_in, bool)
            or not isinstance(expires_in, int)
            or expires_in <= 0
        ):
            raise MdragResponseError("exchange response is not a delegated token", reason="bad_response", status=200)
        return DelegatedToken(
            value,
            actor=actor,
            agent_run_id=agent_run_id,
            expires_at=self._clock() + expires_in,
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> Mapping[str, Any]:
        """One call with a deadline. Returns the JSON object of a 2xx, raises on anything else."""
        try:
            response = self._http.request(method, self._base_url + path, **kwargs)
        except httpx.HTTPError as exc:
            # Only the exception type is kept: its text may echo a URL or header.
            raise MdragUnavailableError(
                f"mdrag unreachable or too slow ({type(exc).__name__})",
                reason="unavailable",
            ) from None
        status = int(response.status_code)
        if not 200 <= status < 300:
            raise self._refusal(response, status)
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise MdragResponseError(
                "mdrag answered 2xx with a body that is not a JSON object",
                reason="bad_response",
                status=status,
            )
        return body

    @staticmethod
    def _refusal(response: httpx.Response, status: int) -> DelegatedTokenError:
        try:
            payload = response.json()
        except ValueError:
            payload = None
        code = payload.get("error_code") if isinstance(payload, dict) else None
        error = _REFUSALS.get(code) if isinstance(code, str) else None
        if error is None:
            return MdragResponseError(
                f"mdrag answered HTTP {status}",
                reason=code if isinstance(code, str) else "http_error",
                status=status,
            )
        return error(f"mdrag refused: {code} (HTTP {status})", reason=code, status=status)
