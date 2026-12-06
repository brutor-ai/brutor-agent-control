# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The managers of configuration stacks (the Declarative Configuration API,
`/v1/admin/config`).

A stack is the unit of ownership of configuration as code: every resource an
apply writes belongs to the stack that applied it. A **manager** is a
feature that keeps some stacks itself and changes them only its own way: the
Enterprise Edition's Policy-as-Code keeps each policy bundle as a stack of
the bundle's name, and a bundle is changed by applying a new version of it,
which the bundle records, so the bundle's history and its stack never part.

The configuration API asks the managers before it writes a stack: an apply
(a prune among them) or a release of a stack a manager keeps is refused with
409 `stack_managed`, naming the manager and how to change the stack instead,
unless the caller is that manager (`Context.stack_manager`). A plan of such a
stack is answered with a warning, never refused: it writes nothing. The
stacks listing and the ownership answer name a stack's manager.

With no manager registered (the Community Edition) every stack is the
configuration API's own.

The rules:

* a manager's name is `[a-z][a-z0-9_]{0,63}`, registered once; the same
  spec again is a no-op, a different one is refused;
* a manager names its Enterprise feature, or none;
* `manages(db, tenant_id, stacks)` answers which of `stacks` it keeps, in
  one query, reading only;
* no two managers keep the same stack (the first that answers wins, and the
  configuration API refuses to write a stack two managers claim).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Collection, Dict, Iterable, Optional, Set, Tuple

from app.composition.features import ENTERPRISE_FEATURES

_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")


@dataclass(frozen=True)
class ConfigStackManagerSpec:
    """A feature that keeps stacks. `label` names what keeps a stack in a
    sentence ("a policy bundle"); `remedy` says how to change one instead
    ("apply a new version of the bundle: `brutor bundles apply`")."""

    name: str
    label: str
    remedy: str
    manages: Callable[[Any, str, Collection[str]], Set[str]]
    feature: Optional[str] = None


def _check(spec: Any) -> None:
    name = getattr(spec, "name", None)
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError(f"config stack managers: a manager's name is [a-z][a-z0-9_]{{0,63}}: {name!r}")
    if not isinstance(spec.label, str) or not spec.label.strip():
        raise ValueError(f"config stack managers: {name}: a label is required")
    if not isinstance(spec.remedy, str) or not spec.remedy.strip():
        raise ValueError(f"config stack managers: {name}: a remedy is required")
    if not callable(spec.manages):
        raise ValueError(f"config stack managers: {name}: `manages` is a callable")
    if spec.feature is not None and spec.feature not in ENTERPRISE_FEATURES:
        raise ValueError(f"config stack managers: {name}: not an Enterprise Edition feature: {spec.feature!r}")


class ConfigStackManagerRegistry:
    """The managers, by name."""

    def __init__(self, specs: Iterable[ConfigStackManagerSpec] = ()) -> None:
        self._specs: Dict[str, ConfigStackManagerSpec] = {}
        self.register(specs)

    def register(self, specs: Iterable[ConfigStackManagerSpec]) -> None:
        """Add managers, all of them or none."""
        merged = dict(self._specs)
        seen = set()
        for spec in specs:
            _check(spec)
            if spec.name in seen:
                raise ValueError(f"config stack managers: registered twice in one call: {spec.name}")
            seen.add(spec.name)
            present = merged.get(spec.name)
            if present is not None:
                if present == spec:
                    continue
                raise ValueError(f"config stack managers: a different manager is already registered as {spec.name}")
            merged[spec.name] = spec
        self._specs = merged

    def specs(self) -> Tuple[ConfigStackManagerSpec, ...]:
        return tuple(self._specs[n] for n in sorted(self._specs))

    def get(self, name: Optional[str]) -> Optional[ConfigStackManagerSpec]:
        return self._specs.get(name) if isinstance(name, str) else None

    def managers_of(self, db: Any, tenant_id: str, stacks: Collection[str]) -> Dict[str, Tuple[ConfigStackManagerSpec, ...]]:
        """`{stack: (the managers that keep it)}` for the stacks some manager keeps."""
        wanted = {s for s in stacks if isinstance(s, str)}
        out: Dict[str, Tuple[ConfigStackManagerSpec, ...]] = {}
        if not wanted:
            return out
        for spec in self.specs():
            for stack in spec.manages(db, tenant_id, frozenset(wanted)) & wanted:
                out[stack] = out.get(stack, ()) + (spec,)
        return out


CONFIG_STACK_MANAGERS = ConfigStackManagerRegistry()
