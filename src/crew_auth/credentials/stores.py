"""Plugin registry, the `CredentialStores` facade and the sync wrapper."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from importlib.metadata import entry_points
from typing import Any

from crew_auth.credentials.errors import CredentialStoreConfigError, CredentialStoreReadOnlyError
from crew_auth.credentials.infisical import InfisicalCredentialStore
from crew_auth.credentials.memory import InMemoryCredentialStore
from crew_auth.credentials.models import CredentialRef, CredentialStore, SecretValue, check_ref_allowed

ENTRY_POINT_GROUP = "crew_auth.credential_stores"

PluginFactory = Callable[[Mapping[str, Any]], CredentialStore]

_PLUGINS: dict[str, PluginFactory] = {
    "memory": InMemoryCredentialStore.from_settings,
    "infisical": InfisicalCredentialStore.from_settings,
}


def register_plugin(name: str, factory: PluginFactory) -> None:
    """Register `factory(settings) -> CredentialStore` under `name`. A name can be registered once."""
    if not isinstance(name, str) or not name:
        raise CredentialStoreConfigError("a plugin name must be a non-empty string")
    if name in _PLUGINS:
        raise CredentialStoreConfigError(f"credential store plugin {name!r} is already registered")
    _PLUGINS[name] = factory


def _resolve_plugin(name: str) -> PluginFactory:
    if name in _PLUGINS:
        return _PLUGINS[name]
    for entry_point in entry_points(group=ENTRY_POINT_GROUP):
        if entry_point.name == name:
            try:
                factory = entry_point.load()
            except ImportError as error:
                raise CredentialStoreConfigError(f"credential store plugin {name!r} could not be loaded") from error
            if not callable(factory):
                raise CredentialStoreConfigError(f"credential store plugin {name!r} is not callable")
            return factory
    raise CredentialStoreConfigError(f"unknown credential store plugin {name!r}")


class CredentialStores:
    """The configured store instances. It enforces `allowed_prefixes` before any plugin is called."""

    def __init__(
        self,
        instances: Mapping[str, CredentialStore],
        allowed_prefixes: Mapping[str, list[str]],
    ) -> None:
        self._instances = dict(instances)
        self._allowed = {name: list(prefixes) for name, prefixes in allowed_prefixes.items()}

    @classmethod
    def from_config(cls, config: Mapping[str, Any]) -> CredentialStores:
        """Build every instance from the parsed `credentials` section, or raise `CredentialStoreConfigError`."""
        if not isinstance(config, Mapping) or set(config) != {"stores"}:
            raise CredentialStoreConfigError("the credentials section must be a mapping with only a 'stores' key")
        stores = config["stores"]
        if not isinstance(stores, Mapping) or not stores:
            raise CredentialStoreConfigError("credentials.stores must be a non-empty mapping")
        instances: dict[str, CredentialStore] = {}
        allowed: dict[str, list[str]] = {}
        for name, entry in stores.items():
            if not isinstance(name, str) or not name:
                raise CredentialStoreConfigError("a store instance name must be a non-empty string")
            if not isinstance(entry, Mapping):
                raise CredentialStoreConfigError(f"store {name!r} must be a mapping")
            unknown = set(entry) - {"plugin", "settings", "allowed_prefixes"}
            if unknown:
                raise CredentialStoreConfigError(f"store {name!r} has unknown keys {sorted(unknown)}")
            plugin = entry.get("plugin")
            if not isinstance(plugin, str) or not plugin:
                raise CredentialStoreConfigError(f"store {name!r} needs a 'plugin' name")
            settings = entry.get("settings", {})
            if not isinstance(settings, Mapping):
                raise CredentialStoreConfigError(f"store {name!r}: 'settings' must be a mapping")
            prefixes = entry.get("allowed_prefixes")
            if (
                not isinstance(prefixes, list | tuple)
                or not prefixes
                or not all(isinstance(prefix, str) and prefix for prefix in prefixes)
            ):
                raise CredentialStoreConfigError(f"store {name!r}: 'allowed_prefixes' must be a non-empty list")
            instances[name] = _resolve_plugin(plugin)(settings)
            allowed[name] = list(prefixes)
        return cls(instances, allowed)

    def _checked(self, ref: CredentialRef) -> CredentialStore:
        instance = self._instances.get(ref.store)
        if instance is None:
            raise CredentialStoreConfigError(f"credential store {ref.store!r} is not configured")
        check_ref_allowed(ref, self._allowed)
        return instance

    async def get(self, ref: CredentialRef) -> SecretValue:
        return await self._checked(ref).get(ref)

    async def exists(self, ref: CredentialRef) -> bool:
        return await self._checked(ref).exists(ref)

    async def put(self, ref: CredentialRef, value: SecretValue) -> CredentialRef:
        """Reserved for a later writable plugin. Every plugin is read-only today."""
        raise CredentialStoreReadOnlyError("credential stores are read-only; no plugin supports put")


def get_sync(stores: CredentialStores, ref: CredentialRef) -> SecretValue:
    """Read one credential from sync code (boot scripts). It cannot be called from a running event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(stores.get(ref))
    raise RuntimeError("get_sync cannot be called from a running event loop; await stores.get(ref) instead")
