"""The contract every credential store plugin must pass. Subclass in a test module with a `backend` fixture."""

from __future__ import annotations

import asyncio

import pytest
from conftest import SEEDED

from crew_auth.credentials import (
    CredentialNotFoundError,
    CredentialPathNotAllowedError,
    CredentialRef,
    CredentialStoreConfigError,
    CredentialStoreReadOnlyError,
    SecretValue,
)

REF = CredentialRef("default", "/apps/demo", "TOKEN")


class ContractTests:
    def test_get_returns_a_redacted_secret_value(self, backend):
        value = asyncio.run(backend.stores.get(REF))
        assert isinstance(value, SecretValue)
        assert value.reveal() == SEEDED["/apps/demo"]["TOKEN"]
        assert "s3cret" not in str(value)
        assert "s3cret" not in repr(value)
        assert str(value) == "[REDACTED]"

    def test_missing_key_is_not_found(self, backend):
        with pytest.raises(CredentialNotFoundError):
            asyncio.run(backend.stores.get(CredentialRef("default", "/apps/demo", "NOPE")))

    def test_missing_path_inside_the_prefix_is_not_found(self, backend):
        with pytest.raises(CredentialNotFoundError):
            asyncio.run(backend.stores.get(CredentialRef("default", "/apps/demo/other", "TOKEN")))

    def test_exists_true_and_false(self, backend):
        assert asyncio.run(backend.stores.exists(REF)) is True
        assert asyncio.run(backend.stores.exists(CredentialRef("default", "/apps/demo", "NOPE"))) is False

    @pytest.mark.parametrize("method", ["get", "exists"])
    def test_path_outside_allowed_prefixes_never_reaches_the_plugin(self, backend, method):
        before = backend.calls()
        with pytest.raises(CredentialPathNotAllowedError):
            asyncio.run(getattr(backend.stores, method)(CredentialRef("default", "/other", "TOKEN")))
        assert backend.calls() == before

    @pytest.mark.parametrize(
        "path",
        [
            "/apps/demo/../secret",
            "/apps/demo/./x",
            "/apps/demo//x",
            "/apps/demo/",
            "/apps/demo/%2e%2e",
            "apps/demo",
            "/apps/demox",
        ],
    )
    def test_traversal_and_empty_segments_are_refused(self, backend, path):
        before = backend.calls()
        with pytest.raises(CredentialPathNotAllowedError):
            asyncio.run(backend.stores.get(CredentialRef("default", path, "TOKEN")))
        assert backend.calls() == before

    def test_unknown_store_instance_is_a_config_error(self, backend):
        with pytest.raises(CredentialStoreConfigError):
            asyncio.run(backend.stores.get(CredentialRef("nope", "/apps/demo", "TOKEN")))

    def test_put_is_read_only(self, backend):
        with pytest.raises(CredentialStoreReadOnlyError):
            asyncio.run(backend.stores.put(REF, SecretValue("x")))
