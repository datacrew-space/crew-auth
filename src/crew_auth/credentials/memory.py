"""The `memory` plugin: values held in a dict. It serves tests and is public API."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from crew_auth.credentials.errors import CredentialNotFoundError, CredentialStoreConfigError
from crew_auth.credentials.models import CredentialRef, SecretValue


class InMemoryCredentialStore:
    """A read-only `CredentialStore` over `{path: {key: value}}`."""

    def __init__(self, values: Mapping[str, Mapping[str, str]]) -> None:
        self._values = {path: dict(keys) for path, keys in values.items()}

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> InMemoryCredentialStore:
        unknown = set(settings) - {"values"}
        if unknown:
            raise CredentialStoreConfigError(f"memory plugin: unknown settings {sorted(unknown)}")
        values = settings.get("values", {})
        if not isinstance(values, Mapping):
            raise CredentialStoreConfigError("memory plugin: 'values' must be a mapping of path to keys")
        for path, keys in values.items():
            if not isinstance(path, str) or not isinstance(keys, Mapping):
                raise CredentialStoreConfigError("memory plugin: 'values' must map each path to a mapping of keys")
            if not all(isinstance(key, str) and isinstance(value, str) for key, value in keys.items()):
                raise CredentialStoreConfigError(f"memory plugin: keys and values at {path!r} must be strings")
        return cls(values)

    async def get(self, ref: CredentialRef) -> SecretValue:
        try:
            return SecretValue(self._values[ref.path][ref.key])
        except KeyError as error:
            raise CredentialNotFoundError(f"no credential at {ref.path!r} key {ref.key!r}") from error

    async def exists(self, ref: CredentialRef) -> bool:
        return ref.key in self._values.get(ref.path, {})
