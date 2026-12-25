"""Config validation, plugin resolution and the sync wrapper."""

from __future__ import annotations

import asyncio
from importlib.metadata import EntryPoint

import pytest

from crew_auth.credentials import (
    CredentialRef,
    CredentialStoreConfigError,
    CredentialStores,
    InMemoryCredentialStore,
    SecretValue,
    get_sync,
    register_plugin,
    stores,
)

REF = CredentialRef("default", "/apps/demo", "TOKEN")


def memory_config(**entry) -> dict:
    base = {"plugin": "memory", "settings": {"values": {"/apps/demo": {"TOKEN": "v"}}}, "allowed_prefixes": ["/apps"]}
    return {"stores": {"default": base | entry}}


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"stores": {}},
        {"stores": []},
        {"stores": {"default": "memory"}},
        {"stores": {"default": {"settings": {}, "allowed_prefixes": ["/a"]}}},
        {"stores": {"default": {"plugin": "no-such-plugin", "allowed_prefixes": ["/a"]}}},
        {"stores": {"default": {"plugin": "memory", "settings": {"bogus": 1}, "allowed_prefixes": ["/a"]}}},
        {"stores": {"default": {"plugin": "memory", "settings": [], "allowed_prefixes": ["/a"]}}},
        {"stores": {"default": {"plugin": "memory", "allowed_prefixes": []}}},
        {"stores": {"default": {"plugin": "memory"}}},
        {"stores": {"default": {"plugin": "memory", "allowed_prefixes": "/a"}}},
        {"stores": {"default": {"plugin": "memory", "allowed_prefixes": [""]}}},
        {"stores": {"default": {"plugin": "memory", "allowed_prefixes": ["/a"], "extra": 1}}},
        {"stores": {"default": {"plugin": "memory", "allowed_prefixes": ["/a"]}}, "other": 1},
    ],
)
def test_invalid_config_is_refused_at_construction(config):
    with pytest.raises(CredentialStoreConfigError):
        CredentialStores.from_config(config)


def test_infisical_config_errors_surface_through_from_config():
    entry = {"plugin": "infisical", "settings": {"api_url": "https://x.example.com", "environment": "dev"}}
    with pytest.raises(CredentialStoreConfigError, match="project_id"):
        CredentialStores.from_config({"stores": {"default": entry | {"allowed_prefixes": ["/a"]}}})


def test_infisical_plugin_needs_the_machine_identity(monkeypatch):
    monkeypatch.delenv("INFISICAL_CLIENT_ID")
    settings = {"api_url": "https://x.example.com", "environment": "dev", "project_slug": "demo"}
    entry = {"plugin": "infisical", "settings": settings, "allowed_prefixes": ["/a"]}
    with pytest.raises(CredentialStoreConfigError, match="INFISICAL_CLIENT_ID"):
        CredentialStores.from_config({"stores": {"default": entry}})


def test_registered_plugin_is_resolved_by_name_and_names_are_unique():
    register_plugin("custom", lambda settings: InMemoryCredentialStore({"/apps/demo": {"TOKEN": settings["v"]}}))
    config = memory_config(plugin="custom", settings={"v": "from-custom"})
    assert asyncio.run(CredentialStores.from_config(config).get(REF)).reveal() == "from-custom"
    with pytest.raises(CredentialStoreConfigError):
        register_plugin("custom", lambda settings: None)
    with pytest.raises(CredentialStoreConfigError):
        register_plugin("memory", lambda settings: None)


def fake_entry_points(monkeypatch, *points: EntryPoint) -> list[str]:
    groups: list[str] = []

    def fake(*, group):
        groups.append(group)
        return list(points)

    monkeypatch.setattr(stores, "entry_points", fake)
    return groups


def test_entry_point_plugin_is_resolved_by_name(monkeypatch):
    point = EntryPoint(name="vault", value="tests_fake_plugin_module:factory", group="crew_auth.credential_stores")
    monkeypatch.setattr(
        EntryPoint, "load", lambda self: lambda settings: InMemoryCredentialStore({"/apps/demo": {"TOKEN": "ep"}})
    )
    groups = fake_entry_points(monkeypatch, point)
    store = CredentialStores.from_config(memory_config(plugin="vault", settings={}))
    assert groups == ["crew_auth.credential_stores"]
    assert asyncio.run(store.get(REF)).reveal() == "ep"


def test_entry_point_that_cannot_load_or_is_not_callable_is_a_config_error(monkeypatch):
    point = EntryPoint(name="vault", value="no_such_module_here:factory", group="crew_auth.credential_stores")
    fake_entry_points(monkeypatch, point)
    with pytest.raises(CredentialStoreConfigError, match="could not be loaded"):
        CredentialStores.from_config(memory_config(plugin="vault", settings={}))
    monkeypatch.setattr(EntryPoint, "load", lambda self: "not callable")
    with pytest.raises(CredentialStoreConfigError, match="not callable"):
        CredentialStores.from_config(memory_config(plugin="vault", settings={}))


def test_entry_points_cannot_shadow_a_builtin(monkeypatch):
    groups = fake_entry_points(monkeypatch)
    CredentialStores.from_config(memory_config())
    assert groups == []


def test_unknown_plugin_without_entry_point_is_a_config_error(monkeypatch):
    fake_entry_points(monkeypatch)
    with pytest.raises(CredentialStoreConfigError, match="unknown"):
        CredentialStores.from_config(memory_config(plugin="missing"))


def test_ref_rejects_empty_fields():
    for args in (("", "/a", "k"), ("s", "", "k"), ("s", "/a", "")):
        with pytest.raises(CredentialStoreConfigError):
            CredentialRef(*args)


def test_get_sync_outside_a_loop():
    value = get_sync(CredentialStores.from_config(memory_config()), REF)
    assert isinstance(value, SecretValue)
    assert value.reveal() == "v"


def test_get_sync_inside_a_loop_raises_and_leaves_no_unawaited_coroutine(recwarn):
    store = CredentialStores.from_config(memory_config())

    async def inner():
        get_sync(store, REF)

    with pytest.raises(RuntimeError, match="running event loop"):
        asyncio.run(inner())
    assert not [w for w in recwarn if issubclass(w.category, RuntimeWarning)]
