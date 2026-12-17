"""The public and the supported underscore names are exported explicitly, so type checkers see them."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

import crew_auth
from crew_auth import ACCESS_TOKEN_TYP, ACTIVE_JTI_URL, JWKS_URL, JWT_ISSUER

SRC = Path(__file__).resolve().parent.parent / "src" / "crew_auth"

# The module-level names the README lists as supported (consumers import and patch them).
SUPPORTED = {
    "crew_auth.jwks": [
        "JWKS_URL",
        "JWKS_CACHE_TTL_SECONDS",
        "_doc",
        "_fetched_at",
        "_fetch_jwks",
        "get_jwks",
        "_reset_cache_for_tests",
    ],
    "crew_auth.active_jti": [
        "ACTIVE_JTI_URL",
        "ACTIVE_JTI_CACHE_TTL_SECONDS",
        "_active_jti",
        "_fetched_at",
        "_fetch_active_jti",
        "get_active_jti",
        "_reset_cache_for_tests",
    ],
}


@pytest.mark.unit
@pytest.mark.parametrize("module", ["crew_auth", "crew_auth.credentials", *SUPPORTED])
def test_every_name_in_all_exists(module):
    mod = importlib.import_module(module)
    assert all(hasattr(mod, name) for name in mod.__all__)


@pytest.mark.unit
@pytest.mark.parametrize(("module", "names"), SUPPORTED.items())
def test_supported_underscore_names_are_in_all(module, names):
    exported = set(importlib.import_module(module).__all__)
    assert set(names) <= exported


@pytest.mark.unit
def test_top_level_names_are_reexported_with_the_explicit_as_form():
    # `from x import Y as Y` is how a type checker is told a name is a deliberate re-export.
    tree = ast.parse((SRC / "__init__.py").read_text(encoding="utf8"))
    imported = [
        alias
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("crew_auth.")
        for alias in node.names
    ]
    assert imported
    assert all(alias.asname == alias.name for alias in imported)
    assert {alias.name for alias in imported} == set(crew_auth.__all__)


@pytest.mark.unit
def test_wire_constants_do_not_change():
    assert JWT_ISSUER == "https://datacrew.space"
    assert ACCESS_TOKEN_TYP == "at+jwt"
    assert JWKS_URL == "https://datacrew.space/.well-known/jwks.json"
    assert ACTIVE_JTI_URL == "https://datacrew.space/.well-known/dc-active-jti.json"


@pytest.mark.unit
def test_credentials_names_are_reexported_with_the_explicit_as_form():
    tree = ast.parse((SRC / "credentials" / "__init__.py").read_text(encoding="utf8"))
    imported = [
        alias
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("crew_auth.credentials.")
        for alias in node.names
    ]
    assert imported
    assert all(alias.asname == alias.name for alias in imported)
    credentials = importlib.import_module("crew_auth.credentials")
    assert {alias.name for alias in imported} == set(credentials.__all__)
