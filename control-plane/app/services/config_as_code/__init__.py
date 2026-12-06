# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Configuration as code: the Declarative Configuration API's engine.

A client sends a set of `ai.brutor/config/v1` documents (one resource each:
`apiVersion`, `kind`, `metadata`, `spec`); the server plans and applies them
in one transaction through the same service functions its REST endpoints
use, so validation, save-time checks and audit records are identical
whichever way a change arrives.

* `jcs`: RFC 8785 canonical JSON and the digests over it.
* `keys`: the per-tenant secret fingerprints and plan signatures.
* `documents`: the wire documents (requests, plans, results).
* `kinds/`: one handler per kind; the registry is `app/composition/config_kinds.py`.
* `engine`: plan, apply, export, stacks.
"""
