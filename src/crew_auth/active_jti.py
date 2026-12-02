"""Per-issuer active-jti manifest fetch + cache (5min TTL, stale-while-revalidate).

The Python read side of the active-jti manifest an issuer publishes
(``{"active_jti": ["<jti1>", ...]}``). One ``ActiveJtiCache`` exists per
issuer entry that configures a manifest URL; an issuer without one has no
cache at all.

Same resilience shape as ``jwks.py`` with one deliberate difference in
fail-closed severity: a cold cache (never successfully fetched) must ALWAYS
raise rather than default to "nothing is revoked, so accept".
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

import httpx

from crew_auth.constants import ACTIVE_JTI_CACHE_TTL_SECONDS as ACTIVE_JTI_CACHE_TTL_SECONDS
from crew_auth.constants import ACTIVE_JTI_URL as ACTIVE_JTI_URL
from crew_auth.constants import HTTP_TIMEOUT_SECONDS
from crew_auth.exceptions import TrustStoreUnavailableError

__all__ = [
    "ACTIVE_JTI_CACHE_TTL_SECONDS",
    "ACTIVE_JTI_URL",
    "ActiveJtiCache",
    "_active_jti",
    "_fetch_active_jti",
    "_fetched_at",
    "_reset_cache_for_tests",
    "get_active_jti",
    "module_cache",
]

logger = logging.getLogger(__name__)


def _fetch_document(url: str) -> frozenset[str]:
    """Fetch and shape-check an active-jti manifest. The one fetch implementation."""
    response = httpx.get(url, timeout=HTTP_TIMEOUT_SECONDS)
    response.raise_for_status()
    body: Any = response.json()
    if not isinstance(body, dict) or not isinstance(body.get("active_jti"), list):
        # A missing/wrong-typed field must not be read as a legitimately
        # empty active set: a genuine `{"active_jti": []}` is cached as
        # empty, anything malformed triggers stale-while-revalidate
        # (review finding).
        raise ValueError("active-jti manifest response is not a valid document")  # noqa: TRY004 -- a bad document, not a bad argument; tests pin ValueError
    return frozenset(body["active_jti"])


class ActiveJtiCache:
    """The active-jti set of one issuer."""

    def __init__(self, url: str, *, ttl_seconds: float = ACTIVE_JTI_CACHE_TTL_SECONDS) -> None:
        self.url = url
        self.ttl_seconds = ttl_seconds
        self.active: frozenset[str] | None = None
        self.fetched_at: float = 0.0
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Drop the cached set. Tests only."""
        self.active = None
        self.fetched_at = 0.0

    def fetch(self) -> frozenset[str]:
        """Fetch the manifest over HTTP. Raises on HTTP/parse/shape failure."""
        return _fetch_document(self.url)

    def get(self, *, force: bool = False) -> frozenset[str]:
        """Return the active-jti set, refreshing if the cache is stale.

        If the manifest has NEVER been successfully fetched, raises
        ``TrustStoreUnavailableError`` instead of returning an empty set:
        "no data yet" must not read as "nothing is revoked".
        """
        now = time.monotonic()
        if not force and self.active is not None and (now - self.fetched_at) < self.ttl_seconds:
            return self.active

        with self._lock:
            now2 = time.monotonic()
            if not force and self.active is not None and (now2 - self.fetched_at) < self.ttl_seconds:
                return self.active
            try:
                fresh = self.fetch()
            # InvalidURL is not an HTTPError; RecursionError is deeply nested JSON.
            except (httpx.HTTPError, httpx.InvalidURL, OSError, TypeError, ValueError, RecursionError) as exc:
                if self.active is not None:
                    logger.warning(
                        f"active-jti manifest refresh failed for {self.url} ({exc}); serving stale copy from "
                        f"{now2 - self.fetched_at:.0f}s ago"
                    )
                    return self.active
                raise TrustStoreUnavailableError(
                    "active-jti manifest fetch failed and no cached copy is available",
                    reason="active_jti_unavailable",
                ) from exc
            self.active = fresh
            self.fetched_at = time.monotonic()
            return fresh


# --- Module-level surface (kept compatible with 0.2.0) ---------------------
#
# The cache of the built-in datacrew.space entry behind ``verify_datacrew_token``
# (consumers call ``get_active_jti()``, and a contract check may reassign
# ``ACTIVE_JTI_URL``). ``Verifier`` instances never read these.

_lock = threading.Lock()
_active_jti: frozenset[str] | None = None
_fetched_at: float = 0.0


def _fetch_active_jti() -> frozenset[str]:
    """Fetch the datacrew.space manifest from the module's current ``ACTIVE_JTI_URL``."""
    return _fetch_document(ACTIVE_JTI_URL)


class _FetchFailedError(OSError):
    """A module-level fetcher failed with an arbitrary exception (0.2.0 compatibility)."""


class _ModuleActiveJtiCache(ActiveJtiCache):
    """An ``ActiveJtiCache`` whose state and collaborators are the module globals (see jwks.py)."""

    def __init__(self) -> None:
        self._lock = _lock

    @property
    def url(self) -> str:  # type: ignore[override]
        return ACTIVE_JTI_URL

    @property
    def ttl_seconds(self) -> float:  # type: ignore[override]
        return ACTIVE_JTI_CACHE_TTL_SECONDS

    @property
    def active(self) -> frozenset[str] | None:  # type: ignore[override]
        return _active_jti

    @active.setter
    def active(self, value: frozenset[str] | None) -> None:
        global _active_jti
        _active_jti = value

    @property
    def fetched_at(self) -> float:  # type: ignore[override]
        return _fetched_at

    @fetched_at.setter
    def fetched_at(self, value: float) -> None:
        global _fetched_at
        _fetched_at = value

    def fetch(self) -> frozenset[str]:
        # Deliberately broad, as in jwks.py: 0.2.0 compatibility.
        try:
            return _fetch_active_jti()
        except Exception as exc:
            raise _FetchFailedError(str(exc)) from exc


_module_cache = _ModuleActiveJtiCache()


def module_cache() -> ActiveJtiCache:
    """The cache of the built-in datacrew.space entry (used by ``verify_datacrew_token``)."""
    return _module_cache


def _reset_cache_for_tests() -> None:
    """Drop the cached active-jti set. Tests only."""
    _module_cache.reset()


def get_active_jti(*, force: bool = False) -> frozenset[str]:
    """Return the datacrew.space active-jti set, refreshing if the cache is stale (5min TTL)."""
    return _module_cache.get(force=force)
