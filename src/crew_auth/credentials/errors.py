"""Named failures of the credential store. Nothing returns None, an empty string or a default."""

from __future__ import annotations


class CredentialError(Exception):
    """Base class for every credential failure."""


class CredentialNotFoundError(CredentialError):
    """The store answered, and the reference does not exist."""


class CredentialAccessDeniedError(CredentialError):
    """The store refused. A refusal means the caller cannot see the credential, not that it is absent."""


class CredentialStoreUnavailableError(CredentialError):
    """Timeout, network failure or 5xx from the store."""


class CredentialPathNotAllowedError(CredentialError):
    """The reference is outside the store's `allowed_prefixes`."""


class CredentialStoreReadOnlyError(CredentialError):
    """A write on a store that cannot write. No plugin supports `put` yet."""


class CredentialStoreConfigError(CredentialError):
    """Bad or unknown store configuration."""
