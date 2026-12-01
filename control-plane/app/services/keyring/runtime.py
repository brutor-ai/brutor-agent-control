# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keyring of this process, read from the key table and kept current.

* **Source.** The rows of `keyring_versions` (`store.py`); none: the bootstrap
  version of the master secret. Every component of an installation reads the
  same rows, so every one holds the same keyring.
* **Freshness.** The rows are read again every `BRUTOR_KEYRING_RELOAD_SECS`
  (by the background loop, `start_reload_loop`, and on use when that has not
  happened). A keyring older than two intervals never seals: if the rows
  cannot be read, sealing is refused (`NotLoaded`) rather than done under a
  version the installation may have moved on from. Opening uses the keyring
  as it is, and a value under a key id it does not know makes it read the
  rows again at once (at most once a second): a version staged elsewhere is
  found without waiting for the interval.
* **Changes.** A changed table is installed only when the new keyring keeps
  every version that may still protect data (`Keyring.transition_to`); a
  table that does not load, or a change that would lose a key, leaves the
  running keyring in place and is audited.

A staged version activates by time at least `ACTIVATION_FLOOR_SECS` after it
was staged, longer than two intervals (the interval is at most 120 seconds):
by then every process has read it, so none meets a value under a key id it
cannot open.
"""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Callable, Dict, List, Optional

from app.services.keyring import audit
from app.services.keyring.backend import Backends
from app.services.keyring.document import KeyringDocument, VersionState
from app.services.keyring.errors import KeyringError, NotLoaded
from app.services.keyring.keyring import Keyring
from app.services.keyring.local import LocalBackend
from app.services.keyring.store import VersionRow, digest, document_of

from app.services.keyring.rotation import ACTIVATION_FLOOR_SECS  # noqa: E402 - re-exported
DEFAULT_RELOAD_SECS = 30

Reader = Callable[[], List[VersionRow]]


def _database_reader() -> List[VersionRow]:
    from app.database import engine
    from app.services.keyring.store import read_rows

    with engine.connect() as connection:
        return read_rows(connection)


def backends_for(master: bytes) -> Backends:
    """The key backends this process unwraps roots with: the local backend
    of `master` and every configured provider (`providers/`)."""
    from app.services.keyring import providers

    return providers.configured().backends(LocalBackend(master))


class KeyringRuntime:
    """The process's keyring, one per master secret, from one key table."""

    def __init__(self, reader: Reader = _database_reader, reload_every: int = DEFAULT_RELOAD_SECS,
                 clock: Callable[[], float] = time.monotonic, source: str = "keyring_versions"):
        self._reader = reader
        self.reload_every = reload_every
        self._clock = clock
        self._source = source
        self._lock = threading.RLock()
        self._loaded = False
        self._digest: Optional[bytes] = None
        self._doc: Optional[KeyringDocument] = None
        self._rows: List[VersionRow] = []
        self._read_at = 0.0
        self._forced_at = -1e9
        self._rings: Dict[bytes, Keyring] = {}
        self._masters: Dict[bytes, bytes] = {}

    # --- reading the table ---------------------------------------------------

    def refresh(self) -> bool:
        """Read the rows; install them if they changed and the change keeps
        every key. True when the table was read (changed or not)."""
        try:
            rows = self._reader()
        except Exception as e:  # noqa: BLE001 - any failure to read is reported the same way
            audit.record("keyring_load_failed", source=self._source, reason=f"the key table does not read: {e}")
            return False
        new_digest = digest(rows)
        with self._lock:
            if self._loaded and new_digest == self._digest:
                self._read_at = self._clock()
                return True
            try:
                doc = document_of(rows)
            except KeyringError as e:
                audit.record("keyring_load_failed", source=self._source, reason=str(e))
                return False
            # Each master secret this process has used (one, outside tests):
            # a master the new rows do not load under is dropped, and its
            # next use loads again and fails by name; when none loads, the
            # running keyring stays.
            rings: Dict[bytes, Keyring] = {}
            failure: Optional[str] = None
            for fp, master in self._masters.items():
                try:
                    rings[fp] = self._build(doc, master)
                except KeyringError as e:
                    failure = str(e)
            if failure is not None:
                audit.record("keyring_load_failed", source=self._source, reason=failure)
                if not rings and self._masters:
                    return False
            for fp, ring in rings.items():
                old = self._rings.get(fp)
                why = old.transition_to(ring) if old is not None else None
                if why is not None:
                    audit.record("keyring_change_refused", source=self._source, reason=why)
                    return False
            previous = self._rows
            self._masters = {fp: m for fp, m in self._masters.items() if fp in rings}
            self._doc, self._rows, self._digest, self._rings = doc, rows, new_digest, rings
            self._loaded = True
            self._read_at = self._clock()
        self._report_changes(previous, rows)
        return True

    def _report_changes(self, before: List[VersionRow], after: List[VersionRow]) -> None:
        old = {r.kid: r.state for r in before}
        for r in after:
            if old.get(r.kid) != r.state:
                audit.record("state_changed", kid=r.kid, **{"from": old.get(r.kid, "absent"), "to": r.state})
        if before != after:
            audit.record("keyring_loaded", source=self._source, kids=[r.kid for r in after] or ["bootstrap"])

    def _build(self, doc: Optional[KeyringDocument], master: bytes) -> Keyring:
        if doc is None:
            return Keyring.bootstrap(LocalBackend(master))
        return Keyring.load(doc, backends_for(master), self._source)

    def _ensure_loaded(self, *, sealing: bool) -> None:
        age = self._clock() - self._read_at
        if self._loaded and age <= self.reload_every:
            return
        self.refresh()
        if not self._loaded:
            raise NotLoaded("the keyring was never read from the key table, and the key table does not read")
        if sealing and self._clock() - self._read_at > 2 * self.reload_every:
            raise NotLoaded(
                "the keyring is older than two reload intervals and the key table does not read: "
                "nothing is sealed under a version the installation may have moved on from"
            )

    # --- what callers use ----------------------------------------------------

    def keyring(self, master: bytes, *, sealing: bool) -> Keyring:
        """The keyring of `master`: fresh enough to seal with when
        `sealing`, else as loaded."""
        self._ensure_loaded(sealing=sealing)
        fp = hashlib.sha256(b"brutor-keyring-runtime" + master).digest()
        with self._lock:
            ring = self._rings.get(fp)
            if ring is None:
                ring = self._build(self._doc, master)
                self._masters[fp] = master
                self._rings[fp] = ring
            return ring

    def unknown_kid(self, kid: str) -> bool:
        """A value names `kid`, which the keyring does not know: read the
        table again now (at most once a second). True when it was read."""
        with self._lock:
            now = self._clock()
            if now - self._forced_at < 1.0:
                return False
            self._forced_at = now
        return self.refresh()

    def rows(self) -> List[VersionRow]:
        """The rows as last read (for the status)."""
        self._ensure_loaded(sealing=False)
        with self._lock:
            return list(self._rows)

    def document(self) -> Optional[KeyringDocument]:
        self._ensure_loaded(sealing=False)
        with self._lock:
            return self._doc


_runtime = KeyringRuntime()
_runtime_lock = threading.Lock()


def runtime() -> KeyringRuntime:
    """The process's keyring runtime."""
    return _runtime


def configure(reader: Optional[Reader] = None, reload_every: Optional[int] = None,
              source: str = "keyring_versions") -> KeyringRuntime:
    """Replace the process's runtime: its key table reader and interval. The
    application's composition does this once at start (the interval from
    the environment); a test points it at its own table."""
    global _runtime
    with _runtime_lock:
        if reload_every is None:
            from app import env_vars

            reload_every = env_vars.BRUTOR_KEYRING_RELOAD_SECS.integer() or DEFAULT_RELOAD_SECS
        _runtime = KeyringRuntime(reader or _database_reader, reload_every, source=source)
        return _runtime


def now() -> int:
    """The current time in epoch seconds, as the keyring has it."""
    return int(time.time())


__all__ = ["ACTIVATION_FLOOR_SECS", "KeyringRuntime", "VersionState", "configure", "now", "runtime"]
