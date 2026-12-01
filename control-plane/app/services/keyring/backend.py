# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Key backends: what protects the keyring's root keys at rest.

A backend holds a key-encryption key the keyring never sees. It wraps a
version's root when the version is created and unwraps it when the keyring is
loaded; sealing and opening values never reaches it. Every wrap binds the
version's key id as additional data, so a wrapped root moved to another
version does not unwrap. The local backend (`local.py`) and the provider
backends (`providers/`: AWS KMS, Google Cloud KMS, Azure Key Vault, Vault
Transit, PKCS#11) write the core's key references and blobs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, Iterable, List, Optional, Protocol

from app.services.keyring.errors import BackendError

if TYPE_CHECKING:
    from app.services.keyring.providers._common import BackendHealth


@dataclass(frozen=True)
class WrappedKey:
    """A root key as a backend wrapped it."""

    backend: str
    key_ref: str
    blob: bytes = field(repr=False)


class KeyBackend(Protocol):
    name: str

    def default_key_ref(self) -> Optional[str]: ...

    def wrap(self, key_ref: str, plaintext: bytes, aad: bytes) -> WrappedKey: ...

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes: ...

    def health(self) -> "BackendHealth": ...


class Backends:
    """The backends configured in this process, by name."""

    def __init__(self, backends: Iterable[KeyBackend] = ()):
        self._by_name: Dict[str, KeyBackend] = {b.name: b for b in backends}

    def get(self, name: str) -> KeyBackend:
        backend = self._by_name.get(name)
        if backend is None:
            raise BackendError(name, "", f"no key backend named {name} is configured")
        return backend

    def names(self) -> List[str]:
        return sorted(self._by_name)

    def all(self) -> List[KeyBackend]:
        return [self._by_name[n] for n in self.names()]
