"""A read-only, pluggable credential store. Reads a credential at the moment of use; caches no value.

Configure named store instances, resolve a `CredentialRef` through `CredentialStores`, and add a plugin
with `register_plugin` or the `crew_auth.credential_stores` entry-point group.
"""

from __future__ import annotations

from crew_auth.credentials.errors import CredentialAccessDeniedError as CredentialAccessDeniedError
from crew_auth.credentials.errors import CredentialError as CredentialError
from crew_auth.credentials.errors import CredentialNotFoundError as CredentialNotFoundError
from crew_auth.credentials.errors import CredentialPathNotAllowedError as CredentialPathNotAllowedError
from crew_auth.credentials.errors import CredentialStoreConfigError as CredentialStoreConfigError
from crew_auth.credentials.errors import CredentialStoreReadOnlyError as CredentialStoreReadOnlyError
from crew_auth.credentials.errors import CredentialStoreUnavailableError as CredentialStoreUnavailableError
from crew_auth.credentials.infisical import InfisicalCredentialStore as InfisicalCredentialStore
from crew_auth.credentials.memory import InMemoryCredentialStore as InMemoryCredentialStore
from crew_auth.credentials.models import CredentialRef as CredentialRef
from crew_auth.credentials.models import CredentialStore as CredentialStore
from crew_auth.credentials.models import SecretValue as SecretValue
from crew_auth.credentials.models import check_ref_allowed as check_ref_allowed
from crew_auth.credentials.stores import ENTRY_POINT_GROUP as ENTRY_POINT_GROUP
from crew_auth.credentials.stores import CredentialStores as CredentialStores
from crew_auth.credentials.stores import get_sync as get_sync
from crew_auth.credentials.stores import register_plugin as register_plugin

__all__ = [
    "ENTRY_POINT_GROUP",
    "CredentialAccessDeniedError",
    "CredentialError",
    "CredentialNotFoundError",
    "CredentialPathNotAllowedError",
    "CredentialRef",
    "CredentialStore",
    "CredentialStoreConfigError",
    "CredentialStoreReadOnlyError",
    "CredentialStoreUnavailableError",
    "CredentialStores",
    "InMemoryCredentialStore",
    "InfisicalCredentialStore",
    "SecretValue",
    "check_ref_allowed",
    "get_sync",
    "register_plugin",
]
