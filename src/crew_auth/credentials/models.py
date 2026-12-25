"""Value types: where a credential lives (`CredentialRef`) and the credential itself (`SecretValue`)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from crew_auth.credentials.errors import CredentialPathNotAllowedError, CredentialStoreConfigError


@dataclass(frozen=True, slots=True)
class CredentialRef:
    """Where a credential lives: a configured store instance, a path and a key. Never the value."""

    store: str
    path: str
    key: str

    def __post_init__(self) -> None:
        for name in ("store", "path", "key"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise CredentialStoreConfigError(f"CredentialRef.{name} must be a non-empty string")


class SecretValue:
    """Wraps a secret string. `repr` and `str` print `[REDACTED]`; only `reveal()` returns the value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "SecretValue([REDACTED])"

    def __str__(self) -> str:
        return "[REDACTED]"


class CredentialStore(Protocol):
    """Reads credentials at the moment of use. Nothing is cached."""

    async def get(self, ref: CredentialRef) -> SecretValue: ...

    async def exists(self, ref: CredentialRef) -> bool: ...


_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")


def check_ref_allowed(ref: CredentialRef, allowed_prefixes: Mapping[str, Sequence[str]]) -> None:
    """Raise `CredentialPathNotAllowedError` unless `ref.path` is under one of the store's allowed prefixes.

    A store the config does not list has no allowed prefixes, so its references are refused too. A path
    must be `/` followed by non-empty segments of `[A-Za-z0-9._-]`, none of them `.` or `..`, so a prefix
    cannot be escaped by traversal or an encoded or empty segment.
    """
    prefixes = allowed_prefixes.get(ref.store)
    if prefixes is None:
        raise CredentialPathNotAllowedError(f"credential store {ref.store!r} is not configured")
    segments = ref.path.removeprefix("/").split("/")
    if not all(_SEGMENT.fullmatch(segment) and segment not in (".", "..") for segment in segments):
        raise CredentialPathNotAllowedError(f"credential path {ref.path!r} has an empty or unsafe segment")
    for prefix in prefixes:
        normalized = prefix if prefix.endswith("/") else prefix + "/"
        if ref.path == normalized.rstrip("/") or ref.path.startswith(normalized):
            return
    raise CredentialPathNotAllowedError(
        f"credential path {ref.path!r} is outside the allowed prefixes of {ref.store!r}"
    )
