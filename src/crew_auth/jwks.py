"""Per-issuer JWKS fetch + in-process cache (1h TTL, stale-while-revalidate).

Sync + a plain ``threading.Lock``. crew_auth is framework-agnostic and picks
sync as the common denominator; async callers offload with
``asyncio.to_thread``.

One ``JwksCache`` exists per trusted issuer, so one issuer's outage, stale
copy or cold cache never touches another's.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

import httpx
from jwt.algorithms import RSAAlgorithm
from jwt.exceptions import InvalidKeyError

from crew_auth.constants import HTTP_TIMEOUT_SECONDS
from crew_auth.constants import JWKS_CACHE_TTL_SECONDS as JWKS_CACHE_TTL_SECONDS
from crew_auth.constants import JWKS_URL as JWKS_URL
from crew_auth.exceptions import TrustStoreUnavailableError

__all__ = [
    "JWKS_CACHE_TTL_SECONDS",
    "JWKS_URL",
    "JwksCache",
    "_doc",
    "_fetch_jwks",
    "_fetched_at",
    "_reset_cache_for_tests",
    "get_jwks",
    "key_for_kid",
    "module_cache",
]

logger = logging.getLogger(__name__)


def _fetch_document(url: str) -> dict[str, Any]:
    """Fetch and shape-check a JWKS document. The one fetch implementation."""
    response = httpx.get(url, timeout=HTTP_TIMEOUT_SECONDS)
    response.raise_for_status()
    body = response.json()
    if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
        # Malformed response shape -- raise rather than caching it, so
        # get()'s stale-while-revalidate serves the last-known-good
        # document instead of poisoning the cache (review finding).
        raise ValueError("JWKS response is not a valid keyset document")  # noqa: TRY004 -- a bad document, not a bad argument; tests pin ValueError
    return body


class JwksCache:
    """The JWKS document of one issuer."""

    def __init__(self, url: str, *, ttl_seconds: float = JWKS_CACHE_TTL_SECONDS) -> None:
        self.url = url
        self.ttl_seconds = ttl_seconds
        self.doc: dict[str, Any] | None = None
        self.fetched_at: float = 0.0
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Drop the cached document. Tests only."""
        self.doc = None
        self.fetched_at = 0.0

    def fetch(self) -> dict[str, Any]:
        """Fetch the JWKS document over HTTP. Raises on HTTP/parse/shape failure."""
        return _fetch_document(self.url)

    def get(self, *, force: bool = False) -> dict[str, Any]:
        """Return the JWKS document, refreshing if the cache is stale.

        Stale-while-revalidate: a refresh failure while a cached copy already
        exists serves that stale copy. Only when NO copy has ever been
        obtained does a fetch failure become fatal -- it raises
        ``TrustStoreUnavailableError`` rather than returning an empty
        document, so a cold-start outage can't be misread as "this token's
        kid just isn't in the (empty) keyset."
        """
        now = time.monotonic()
        if not force and self.doc is not None and (now - self.fetched_at) < self.ttl_seconds:
            return self.doc

        with self._lock:
            now2 = time.monotonic()
            if not force and self.doc is not None and (now2 - self.fetched_at) < self.ttl_seconds:
                return self.doc
            try:
                fresh = self.fetch()
            # InvalidURL is not an HTTPError; RecursionError is deeply nested JSON.
            except (httpx.HTTPError, httpx.InvalidURL, OSError, TypeError, ValueError, RecursionError) as exc:
                if self.doc is not None:
                    # A silent fallback would give zero signal about a
                    # degrading endpoint until the cache goes cold
                    # (review finding).
                    logger.warning(
                        f"JWKS refresh failed for {self.url} ({exc}); serving stale copy from "
                        f"{now2 - self.fetched_at:.0f}s ago"
                    )
                    return self.doc
                raise TrustStoreUnavailableError(
                    "JWKS fetch failed and no cached copy is available",
                    reason="jwks_unavailable",
                ) from exc
            self.doc = fresh
            self.fetched_at = time.monotonic()
            return fresh


# --- Module-level surface (kept compatible with 0.2.0) ---------------------
#
# The cache of the built-in datacrew.space entry behind ``verify_datacrew_token``.
# Consumers and contract checks reassign ``JWKS_URL``, monkeypatch
# ``_fetch_jwks``, seed ``_doc`` / ``_fetched_at`` and call
# ``_reset_cache_for_tests()``. These names are therefore supported. ``Verifier`` instances never read them.

_lock = threading.Lock()
_doc: dict[str, Any] | None = None
_fetched_at: float = 0.0


def _fetch_jwks() -> dict[str, Any]:
    """Fetch the datacrew.space JWKS from the module's current ``JWKS_URL``."""
    return _fetch_document(JWKS_URL)


class _FetchFailedError(OSError):
    """A module-level fetcher failed with an arbitrary exception (0.2.0 compatibility)."""


class _ModuleJwksCache(JwksCache):
    """A ``JwksCache`` whose state and collaborators are the module globals.

    Every attribute is resolved on the module at call time, so reassigning
    ``JWKS_URL`` / ``JWKS_CACHE_TTL_SECONDS``, seeding ``_doc`` / ``_fetched_at``
    or monkeypatching ``_fetch_jwks`` takes effect immediately. The
    stale-while-revalidate logic is ``JwksCache.get``, not a copy.
    """

    def __init__(self) -> None:
        self._lock = _lock

    @property
    def url(self) -> str:  # type: ignore[override]
        return JWKS_URL

    @property
    def ttl_seconds(self) -> float:  # type: ignore[override]
        return JWKS_CACHE_TTL_SECONDS

    @property
    def doc(self) -> dict[str, Any] | None:  # type: ignore[override]
        return _doc

    @doc.setter
    def doc(self, value: dict[str, Any] | None) -> None:
        global _doc
        _doc = value

    @property
    def fetched_at(self) -> float:  # type: ignore[override]
        return _fetched_at

    @fetched_at.setter
    def fetched_at(self, value: float) -> None:
        global _fetched_at
        _fetched_at = value

    def fetch(self) -> dict[str, Any]:
        # Deliberately broad: 0.2.0 treated ANY Exception from _fetch_jwks as a
        # failed refresh (serve stale / fail closed), and consumers patch it with
        # fetchers that raise e.g. RuntimeError. Re-raised as an OSError so the
        # one stale-while-revalidate implementation in JwksCache.get handles it.
        # Public Verifier caches keep the narrow list. Exception, not
        # BaseException: KeyboardInterrupt/SystemExit still propagate.
        try:
            return _fetch_jwks()
        except Exception as exc:
            raise _FetchFailedError(str(exc)) from exc


_module_cache = _ModuleJwksCache()


def module_cache() -> JwksCache:
    """The cache of the built-in datacrew.space entry (used by ``verify_datacrew_token``)."""
    return _module_cache


def _reset_cache_for_tests() -> None:
    """Drop the cached JWKS document. Tests only."""
    _module_cache.reset()


def get_jwks(*, force: bool = False) -> dict[str, Any]:
    """Return the datacrew.space JWKS document, refreshing if the cache is stale."""
    return _module_cache.get(force=force)


def key_for_kid(jwks: dict[str, Any], kid: str | None):
    """Return a public key from ``jwks`` whose ``kid`` matches, else ``None``.

    Tokens without a ``kid`` are rejected upstream (in ``verify.py``) before
    this is ever called -- selecting "the first key" would be a degree of
    freedom an attacker could exploit if multiple keys are ever served.
    Malformed JWK entries are skipped rather than raising, so one bad key in
    the set doesn't take down verification for every other kid.
    """
    if not kid:
        return None
    for key in jwks.get("keys", []):
        if key.get("kid") != kid:
            continue
        try:
            return RSAAlgorithm.from_jwk(key)
        except (ValueError, TypeError, KeyError, InvalidKeyError) as exc:
            # PyJWT raises its own `InvalidKeyError` for nearly all malformed
            # JWK shapes (confirmed against the installed pyjwt source), so it
            # must be caught alongside the builtin types. Logged and skipped
            # so one bad key doesn't take down verification for every kid.
            logger.warning("malformed JWK in JWKS (kid=%s): %s", kid, exc)
            return None
    return None
