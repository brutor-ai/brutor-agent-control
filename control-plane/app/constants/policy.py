# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Policy-as-Code constants (the Enterprise Edition's policy bundles).

A policy bundle is a named, versioned, scoped set of `ai.brutor/config/v1`
documents applied through the Declarative Configuration API's engine; these
are the vocabularies its tables store.
"""

from enum import Enum


class PolicyBundleAction(str, Enum):
    """How a version of a bundle came to be."""
    #: New documents were applied.
    APPLY = "apply"
    #: The documents of an earlier version were applied again.
    ROLLBACK = "rollback"


class PolicyTemplateCategory(str, Enum):
    """Pre-built template categories"""
    COMPLIANCE = "compliance"
    SECURITY = "security"
    COST = "cost"
    DEVELOPMENT = "development"


class PolicyBundleSource(str, Enum):
    """Where the documents of a bundle version came from"""
    API = "api"
    CI_CD = "ci_cd"
    ADMIN_UI = "admin_ui"
    CLI = "cli"
