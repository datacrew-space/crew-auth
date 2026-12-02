"""``VerifiedClaims.user_id`` is the immutable ``user_id`` claim."""

from __future__ import annotations

import pytest
from test_multi_issuer import AUD, _Issuer, web  # noqa: F401  (web is a fixture)

from crew_auth import TokenInvalidError, VerifiedClaims, Verifier, datacrew_issuer
from crew_auth.constants import JWT_ISSUER
from crew_auth.issuers import DATACREW_ISSUER

UID = "00000000-0000-4000-8000-000000000001"


@pytest.fixture()
def dc(web):  # noqa: F811
    issuer = _Issuer("dc", manifest=True)
    issuer.iss = JWT_ISSUER
    issuer.publish(web, active=["j1"])
    return issuer


def _verifier(dc: _Issuer) -> Verifier:
    return Verifier([dc.config(allow_email_subject=True, user_id_claim=True)])


@pytest.mark.unit
def test_access_token_with_user_id_claim_yields_it_and_keeps_the_email_sub(dc):
    claims = _verifier(dc).verify(dc.access_token(sub="u@example.com", email="u@example.com", extra={"user_id": UID}))
    assert claims.user_id == UID
    assert claims.sub == "u@example.com"
    assert claims.user_id_immutable is True


@pytest.mark.unit
def test_credential_with_user_id_claim_yields_it_and_keeps_the_email_sub(dc):
    claims = _verifier(dc).verify(dc.credential(jti="j1", extra={"user_id": UID}))
    assert claims.user_id == UID
    assert claims.sub == "agent@example.com"
    assert claims.user_id_immutable is True


@pytest.mark.unit
def test_access_token_without_the_claim_still_verifies_and_says_the_id_is_not_immutable(dc):
    claims = _verifier(dc).verify(dc.access_token(sub="u@example.com", email="u@example.com"))
    assert claims.user_id == "u@example.com"
    assert claims.user_id_immutable is False


@pytest.mark.unit
def test_credential_without_the_claim_still_verifies_and_says_the_id_is_not_immutable(dc):
    claims = _verifier(dc).verify(dc.credential(jti="j1"))
    assert claims.user_id == "agent@example.com"
    assert claims.user_id_immutable is False


@pytest.mark.unit
def test_sub_that_is_already_the_user_id_verifies_with_and_without_the_claim(dc):
    v = _verifier(dc)
    plain = v.verify(dc.access_token(sub=UID, email="u@example.com"))
    with_claim = v.verify(dc.access_token(sub=UID, email="u@example.com", extra={"user_id": UID}))
    assert plain.user_id == with_claim.user_id == UID
    assert plain.user_id_immutable and with_claim.user_id_immutable


@pytest.mark.unit
@pytest.mark.parametrize("bad", ["u@example.com", "", "   ", 42, ["x"], " abc ", "u＠x.com"])
def test_malformed_user_id_claim_is_rejected_with_a_named_reason(dc, bad):
    v = _verifier(dc)
    with pytest.raises(TokenInvalidError) as access:
        v.verify(dc.access_token(sub="u@example.com", email="u@example.com", extra={"user_id": bad}))
    with pytest.raises(TokenInvalidError) as cred:
        v.verify(dc.credential(jti="j1", extra={"user_id": bad}))
    assert access.value.reason == cred.value.reason == "invalid_user_id"


@pytest.mark.unit
def test_user_id_claim_equal_to_the_email_claim_is_rejected(dc):
    with pytest.raises(TokenInvalidError) as exc:
        _verifier(dc).verify(dc.access_token(sub=UID, email="X", extra={"user_id": "X"}))
    assert exc.value.reason == "invalid_user_id"


@pytest.mark.unit
def test_other_issuers_are_unchanged(web):  # noqa: F811
    other = _Issuer("other")
    other.publish(web)
    v = Verifier([other.config()])
    with pytest.raises(TokenInvalidError) as exc:
        v.verify(other.access_token(sub="u@example.com", email="u@example.com", extra={"user_id": UID}))
    assert exc.value.reason == "missing_user_id"
    claims = v.verify(other.access_token(sub="stable-1", extra={"user_id": "ignored"}))
    assert claims.user_id == "stable-1"
    assert claims.user_id_immutable is True


@pytest.mark.unit
def test_verify_datacrew_token_uses_the_claim(dc, monkeypatch):
    from crew_auth import active_jti as aj
    from crew_auth import jwks as jw
    from crew_auth.verify import _reset_default_verifier_for_tests, verify_datacrew_token

    _reset_default_verifier_for_tests()
    monkeypatch.setattr(jw, "_fetch_jwks", lambda: {"keys": [dc.jwk]})
    monkeypatch.setattr(aj, "_fetch_active_jti", lambda: frozenset({"j1"}))
    claims = verify_datacrew_token(dc.credential(jti="j1", extra={"user_id": UID}), audience=AUD, required_scope="read")
    _reset_default_verifier_for_tests()
    assert claims.user_id == UID


# --- review fixes ---------------------------------------------------


@pytest.mark.unit
def test_non_email_sub_that_differs_from_the_claim_is_rejected(dc):
    v = _verifier(dc)
    with pytest.raises(TokenInvalidError) as access:
        v.verify(dc.access_token(sub="other-id", email="u@example.com", extra={"user_id": UID}))
    with pytest.raises(TokenInvalidError) as cred:
        v.verify(dc.credential(jti="j1", extra={"user_id": UID, "sub": "other-id", "email": "u@example.com"}))
    assert access.value.reason == cred.value.reason == "invalid_user_id"


@pytest.mark.unit
def test_null_claim_counts_as_absent(dc):
    v = _verifier(dc)
    claims = v.verify(dc.access_token(sub="u@example.com", email="u@example.com", extra={"user_id": None}))
    assert (claims.user_id, claims.user_id_immutable) == ("u@example.com", False)
    cred = v.verify(dc.credential(jti="j1", extra={"user_id": None}))
    assert (cred.user_id, cred.user_id_immutable) == ("agent@example.com", False)


@pytest.mark.unit
def test_user_id_immutable_defaults_to_false_and_is_last_so_positional_construction_is_unchanged():
    claims = VerifiedClaims("s", "e", "j", ["r"], 1, 2, {}, "credential", "iss", "uid", True)
    assert claims.email_verified is True
    assert claims.user_id_immutable is False


@pytest.mark.unit
def test_the_claim_is_honoured_only_on_entries_that_opt_in(dc):
    assert DATACREW_ISSUER.user_id_claim is True
    assert datacrew_issuer(audience=AUD).user_id_claim is True
    assert dc.config(allow_email_subject=True).user_id_claim is False
    v = Verifier([dc.config(allow_email_subject=True)])
    claims = v.verify(dc.access_token(sub="u@example.com", email="u@example.com", extra={"user_id": UID}))
    assert (claims.user_id, claims.user_id_immutable) == ("u@example.com", False)
    cred = v.verify(dc.credential(jti="j1", extra={"user_id": UID}))
    assert (cred.user_id, cred.user_id_immutable) == ("agent@example.com", False)
    # not an email, but nothing says this issuer's sub is an immutable id
    label = v.verify(dc.access_token(sub="svc-label", email="u@example.com"))
    assert label.user_id_immutable is False


@pytest.mark.unit
def test_credential_on_an_entry_without_allow_email_subject_ignores_the_claim_and_is_not_immutable(web):  # noqa: F811
    other = _Issuer("other", manifest=True)
    other.publish(web, active=["j1"])
    v = Verifier([other.config()])
    cred = v.verify(other.credential(jti="j1", extra={"user_id": UID}))
    assert (cred.user_id, cred.user_id_immutable) == ("agent@example.com", False)
    labelled = v.verify(other.credential(jti="j1", extra={"sub": "agent-7", "email": "a@example.com"}))
    assert labelled.user_id_immutable is False


@pytest.mark.unit
@pytest.mark.parametrize("bad", [["a"], 42, {"a": 1}, True, "   "])
@pytest.mark.parametrize("field", ["sub", "email"])
def test_credential_with_a_non_string_or_blank_sub_or_email_is_refused_not_crashed(dc, field, bad):
    with pytest.raises(TokenInvalidError):
        _verifier(dc).verify(dc.credential(jti="j1", extra={field: bad}))


@pytest.mark.unit
@pytest.mark.parametrize("bad", [["a"], 42, {"a": 1}, True, "   "])
@pytest.mark.parametrize("allow_email_subject", [True, False])
def test_access_token_with_a_non_string_or_blank_email_is_refused_not_crashed(dc, bad, allow_email_subject):
    v = Verifier([dc.config(allow_email_subject=allow_email_subject, user_id_claim=True)])
    with pytest.raises(TokenInvalidError):
        v.verify(dc.access_token(sub=UID, email=None, extra={"email": bad}))


@pytest.mark.unit
def test_ordinary_credential_and_access_token_are_still_accepted(dc):
    v = Verifier([dc.config(allow_email_subject=False, user_id_claim=True)])
    assert v.verify(dc.credential(jti="j1")).email == "agent@example.com"
    assert v.verify(dc.access_token(sub=UID, email="u@example.com")).user_id == UID


@pytest.mark.unit
def test_fullwidth_at_sub_is_treated_as_an_email_when_the_claim_is_present(dc):
    # NFKC maps U+FF20 to "@": this sub is an email, so the claim is the id.
    sub = "u＠example.com"
    v = _verifier(dc)
    for token in (
        dc.access_token(sub=sub, email="u@example.com", extra={"user_id": UID}),
        dc.credential(jti="j1", extra={"sub": sub, "user_id": UID}),
    ):
        claims = v.verify(token)
        assert claims.user_id == UID
        assert claims.user_id_immutable is True


@pytest.mark.unit
def test_fullwidth_at_sub_is_never_reported_immutable_without_the_claim(dc):
    sub = "u＠example.com"
    claims = _verifier(dc).verify(dc.access_token(sub=sub, email="u@example.com"))
    assert claims.user_id_immutable is False


@pytest.mark.unit
def test_fullwidth_at_sub_is_refused_where_an_email_sub_is_not_allowed(dc):
    v = Verifier([dc.config(allow_email_subject=False)])
    with pytest.raises(TokenInvalidError) as exc:
        v.verify(dc.access_token(sub="u＠example.com", email="x@example.com"))
    assert exc.value.reason == "missing_user_id"


@pytest.mark.unit
def test_fullwidth_equivalent_of_the_email_claim_counts_as_the_email(dc):
    v = Verifier([dc.config(allow_email_subject=False)])
    with pytest.raises(TokenInvalidError):
        v.verify(dc.access_token(sub="ＵＳＥＲ", email="user"))


@pytest.mark.unit
def test_fullwidth_email_claim_is_normalised_before_the_comparison(dc):
    # Only the email side is fullwidth: sub "user" equals NFKC("ＵＳＥＲ") ignoring case.
    v = Verifier([dc.config(allow_email_subject=False)])
    with pytest.raises(TokenInvalidError) as exc:
        v.verify(dc.access_token(sub="user", email="ＵＳＥＲ"))
    assert exc.value.reason == "missing_user_id"
