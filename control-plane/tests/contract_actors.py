# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Who acts on a contract, for tests that call the contract service
directly (`app/services/ai_system_contract_service.py`, `Actor`): a person
of the tenant principal, named and identified by the same word."""

from app.services.ai_system_contract_service import Actor


def person(name: str = "approver") -> Actor:
    return Actor(principal="tenant", id=f"id-{name}", username=name, is_person=True)
