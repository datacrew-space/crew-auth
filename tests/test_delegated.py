"""The delegated-token client against a fake mdrag (httpx.MockTransport)."""

from __future__ import annotations

import json
import logging

import httpx
import pytest

import crew_auth
from crew_auth import (
    AnonymousCallerError,
    AppCredentialError,
    DatacrewAuthError,
    DelegatedIdentity,
    DelegatedToken,
    DelegatedTokenClient,
    DelegatedTokenExpiredError,
    DelegatedTokenInvalidError,
    DelegatedTokenRefreshExpiredError,
    MdragResponseError,
    MdragUnavailableError,
    SubjectTokenInvalidError,
    TokenExchangeRefusedError,
)

BASE = "https://mdrag.example.com"
APP_CRED = "app-credential-secret-value"
SUBJECT = "dc_subject.secret.value"
MINTED = "dcd_minted-secret-token"
REFRESHED = "dcd_refreshed-secret-token"
SECRETS = (APP_CRED, SUBJECT, MINTED, REFRESHED)
GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
DC_TYPE = "urn:datacrew:token-type:dc_token"
DELEGATED_TYPE = "urn:datacrew:token-type:delegated_token"
WIKI_TYPE = "urn:datacrew:token-type:wiki_assertion"


def _ok(token: str, expires_in: int = 600) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "access_token": token,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "expires_in": expires_in,
        },
    )


def _refusal(status: int, code: str) -> httpx.Response:
    return httpx.Response(status, json={"detail": f"refused {SUBJECT} {MINTED}", "error_code": code, "trace_id": "t"})


class Fake:
    """Records requests and answers with a queued response."""

    def __init__(self, *responses: httpx.Response | Exception) -> None:
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _client(fake: Fake, clock=lambda: 1000.0) -> DelegatedTokenClient:
    return DelegatedTokenClient(BASE, APP_CRED, transport=httpx.MockTransport(fake), clock=clock)


def _token(value: str = MINTED, expires_in: float = 600.0, clock_now: float = 1000.0):
    return DelegatedToken(value, actor="agent-1", agent_run_id="run-1", expires_at=clock_now + expires_in)


@pytest.mark.unit
def test_exchange_request_shape_and_result():
    fake = Fake(_ok(MINTED))
    token = _client(fake).exchange(SUBJECT, actor="agent-1", agent_run_id="run-1")
    (req,) = fake.requests
    assert req.method == "POST"
    assert str(req.url) == f"{BASE}/api/v1/apps/token"
    assert req.headers["X-DC-App-Credential"] == APP_CRED
    assert "authorization" not in req.headers
    assert json.loads(req.content) == {
        "grant_type": GRANT,
        "subject_token": SUBJECT,
        "subject_token_type": DC_TYPE,
        "actor": "agent-1",
        "agent_run_id": "run-1",
    }
    assert token.reveal() == MINTED
    assert token.actor == "agent-1"
    assert token.agent_run_id == "run-1"
    assert token.expires_at == 1600.0


@pytest.mark.unit
def test_exchange_accepts_other_subject_types():
    fake = Fake(_ok(MINTED))
    _client(fake).exchange(SUBJECT, actor="a", agent_run_id="r", subject_token_type=WIKI_TYPE)
    assert json.loads(fake.requests[0].content)["subject_token_type"] == WIKI_TYPE


@pytest.mark.unit
def test_refresh_request_shape_keeps_actor_and_run():
    fake = Fake(_ok(REFRESHED, expires_in=300))
    new = _client(fake).refresh(_token())
    (req,) = fake.requests
    assert str(req.url) == f"{BASE}/api/v1/apps/token"
    assert req.headers["X-DC-App-Credential"] == APP_CRED
    assert json.loads(req.content) == {
        "grant_type": GRANT,
        "subject_token": MINTED,
        "subject_token_type": DELEGATED_TYPE,
        "actor": "agent-1",
        "agent_run_id": "run-1",
    }
    assert new.reveal() == REFRESHED
    assert (new.actor, new.agent_run_id) == ("agent-1", "run-1")
    assert new.expires_at == 1300.0


@pytest.mark.unit
def test_whoami_request_shape_and_result():
    fake = Fake(
        httpx.Response(
            200,
            json={
                "user_id": "u-1",
                "email": "a@example.com",
                "name": "",
                "created_at": "",
                "is_admin": False,
                "app_slug": "wiki",
                "actor": "agent-1",
                "agent_run_id": "run-1",
            },
        )
    )
    who = _client(fake).whoami(_token())
    (req,) = fake.requests
    assert req.method == "GET"
    assert str(req.url) == f"{BASE}/api/v1/users/me"
    assert req.headers["Authorization"] == f"Bearer {MINTED}"
    assert "X-DC-App-Credential" not in req.headers
    assert who == DelegatedIdentity(
        user_id="u-1",
        email="a@example.com",
        app_slug="wiki",
        actor="agent-1",
        agent_run_id="run-1",
    )


@pytest.mark.unit
def test_whoami_anonymous_record_raises_never_returns_a_user():
    fake = Fake(
        httpx.Response(
            200,
            json={"user_id": "", "email": "", "name": "", "created_at": "", "is_admin": False},
        )
    )
    with pytest.raises(AnonymousCallerError):
        _client(fake).whoami(_token())


@pytest.mark.unit
def test_whoami_wrong_shape_raises():
    fake = Fake(httpx.Response(200, json={"email": "a@example.com"}))
    with pytest.raises(MdragResponseError):
        _client(fake).whoami(_token())


@pytest.mark.unit
@pytest.mark.parametrize(
    ("status", "code", "error"),
    [
        (401, "app_credential_invalid", AppCredentialError),
        (401, "app_credential_required", AppCredentialError),
        (401, "subject_token_invalid", SubjectTokenInvalidError),
        (400, "token_exchange_refused", TokenExchangeRefusedError),
        (401, "delegated_token_invalid", DelegatedTokenInvalidError),
        (401, "delegated_token_expired", DelegatedTokenExpiredError),
        (401, "delegated_token_refresh_expired", DelegatedTokenRefreshExpiredError),
    ],
)
def test_each_refusal_has_its_own_named_error(status, code, error):
    fake = Fake(_refusal(status, code))
    with pytest.raises(error) as info:
        _client(fake).exchange(SUBJECT, actor="a", agent_run_id="r")
    assert type(info.value) is error
    assert isinstance(info.value, DatacrewAuthError)
    assert info.value.reason == code
    assert info.value.status == status


@pytest.mark.unit
def test_refresh_after_refresh_window_raises_named_error():
    fake = Fake(_refusal(401, "delegated_token_refresh_expired"))
    with pytest.raises(DelegatedTokenRefreshExpiredError):
        _client(fake).refresh(_token())


@pytest.mark.unit
def test_refresh_of_locally_expired_token_raises_without_a_call():
    fake = Fake()
    with pytest.raises(DelegatedTokenExpiredError):
        _client(fake, clock=lambda: 2000.0).refresh(_token())
    assert fake.requests == []


@pytest.mark.unit
def test_whoami_with_server_expired_token_raises_named_error():
    fake = Fake(_refusal(401, "delegated_token_expired"))
    with pytest.raises(DelegatedTokenExpiredError):
        _client(fake).whoami(_token())


@pytest.mark.unit
@pytest.mark.parametrize("status", [301, 400, 401, 403, 404, 422, 500, 503])
def test_any_non_2xx_raises_with_int_status(status):
    fake = Fake(httpx.Response(status, text="boom"))
    with pytest.raises(MdragResponseError) as info:
        _client(fake).exchange(SUBJECT, actor="a", agent_run_id="r")
    assert info.value.status == status
    assert isinstance(info.value.status, int)


@pytest.mark.unit
def test_non_json_error_body_still_raises():
    fake = Fake(httpx.Response(502, text="<html>bad gateway</html>"))
    with pytest.raises(MdragResponseError):
        _client(fake).whoami(_token())


@pytest.mark.unit
@pytest.mark.parametrize(
    "body",
    [
        {},
        {"access_token": MINTED},
        {"access_token": MINTED, "expires_in": 0},
        {"access_token": "not-a-dcd", "expires_in": 600},
        {"access_token": 5, "expires_in": 600},
    ],
)
def test_malformed_exchange_success_body_raises(body):
    fake = Fake(httpx.Response(200, json=body))
    with pytest.raises(MdragResponseError):
        _client(fake).exchange(SUBJECT, actor="a", agent_run_id="r")


@pytest.mark.unit
def test_transport_failure_and_timeout_raise_unavailable():
    for failure in (httpx.ConnectError("down"), httpx.ReadTimeout("slow")):
        with pytest.raises(MdragUnavailableError):
            _client(Fake(failure)).exchange(SUBJECT, actor="a", agent_run_id="r")


@pytest.mark.unit
def test_every_call_carries_a_deadline():
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions["timeout"])
        return _ok(MINTED)

    client = DelegatedTokenClient(BASE, APP_CRED, transport=httpx.MockTransport(handler), timeout=2.5)
    token = client.exchange(SUBJECT, actor="a", agent_run_id="r")
    client.refresh(token)
    assert len(seen) == 2
    assert all(t == {"connect": 2.5, "read": 2.5, "write": 2.5, "pool": 2.5} for t in seen)


@pytest.mark.unit
def test_default_deadline_is_finite():
    client = DelegatedTokenClient(BASE, APP_CRED)
    assert client._http.timeout.read is not None
    client.close()


@pytest.mark.unit
def test_token_never_appears_in_repr_str_exception_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    token = _token()
    client = _client(Fake(_refusal(401, "delegated_token_invalid")))
    outputs = [repr(token), str(token), f"{token}", f"{token!r}", repr(client), str(client)]
    outputs.append(repr(DelegatedIdentity("u", "e", None, None, None)))
    with pytest.raises(DelegatedTokenInvalidError) as info:
        client.whoami(token)
    outputs += [str(info.value), repr(info.value), repr(info.value.args)]
    for failing in (
        Fake(httpx.Response(500, text=f"echo {MINTED} {SUBJECT} {APP_CRED}")),
        Fake(httpx.ConnectError(f"cannot reach {MINTED}")),
        Fake(httpx.Response(200, json={"access_token": "x", "expires_in": 1})),
    ):
        with pytest.raises(DatacrewAuthError) as err:
            _client(failing).exchange(SUBJECT, actor="a", agent_run_id="r")
        outputs += [str(err.value), repr(err.value), repr(err.value.args)]
        assert err.value.__cause__ is None or MINTED not in repr(err.value.__cause__)
    outputs.append(caplog.text)
    for text in outputs:
        for secret in SECRETS:
            assert secret not in text


@pytest.mark.unit
def test_token_repr_is_redacted_but_reveal_works():
    token = _token()
    assert "REDACTED" in repr(token).upper()
    assert token.reveal() == MINTED


@pytest.mark.unit
def test_public_names_exported():
    for name in (
        "DelegatedTokenClient",
        "DelegatedToken",
        "DelegatedIdentity",
        "AnonymousCallerError",
    ):
        assert name in crew_auth.__all__
