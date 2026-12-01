# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Agent Skills format: the one definition every path of the product uses.

Conformance target: the Agent Skills specification, `agentskills/agentskills`
at `83021e2be457a9b6679148719c1f6074f0ad975e` (`docs/specification.mdx`),
strict, with no legacy mode. A zip import, a skill-source sync, the admin
API, the database model, the dry-run report and the export all read and
write skills through this package:

* `names`       the one name rule
* `yaml_strict` the one YAML reader (no duplicate keys, tags, anchors or
                aliases; bounded depth and size; every scalar a string)
* `skill_md`    the one SKILL.md parser, field check and canonical renderer
* `gateway`     the schema of a version's gateway settings
* `sidecar`     `brutor.skill.yaml`, the version's product settings
* `archive`     reading a zip safely, refusing what is unsafe
* `bundle`      the export's directory layout and deterministic zip
* `report`      the dry-run conformance report
"""

from app.services.agent_skill_format.diagnostics import (
    UPSTREAM_REPOSITORY,
    UPSTREAM_REVISION,
    Diagnostic,
    FormatRefused,
)

__all__ = ["UPSTREAM_REPOSITORY", "UPSTREAM_REVISION", "Diagnostic", "FormatRefused"]
