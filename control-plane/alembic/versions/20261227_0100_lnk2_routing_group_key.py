# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A routing group's id is one within its tenant.

The caller types the id, and it was the key across all tenants: a taken id
said so to another tenant, and could be occupied. The key is the tenant and the
id now, with what points to it: the models and the tier map by a key with the
tenant in it, and the derived bindings of `resource_group_llm_models`, which
has no tenant column, by two triggers. See `app/database/tenant_links.py`.

No row changes. A group's virtual model keeps the id it has; a new one gets an
id of its own. The way back is refused while two tenants have a group of one id.

Revision ID: lnk2_routing_group_key
Revises: lnk1_one_tenant_links
Create Date: 2026-12-27
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "lnk2_routing_group_key"
down_revision: Union[str, None] = "lnk1_one_tenant_links"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

BOUND_VIA = (
    """
CREATE OR REPLACE FUNCTION brutor_bound_via_of_the_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM llm_routing_group r JOIN resource_groups g ON g.tenant_id = r.tenant_id
      WHERE g.id = NEW.resource_group_id AND r.id = NEW.bound_via_routing_group_id FOR KEY SHARE OF r;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'a binding is derived from a routing group its tenant does not have'
            USING ERRCODE = 'foreign_key_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END
$$""",
    """
CREATE OR REPLACE FUNCTION brutor_bound_via_goes_with_its_group() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM resource_group_llm_models b USING resource_groups g
     WHERE g.id = b.resource_group_id AND g.tenant_id = OLD.tenant_id AND b.bound_via_routing_group_id = OLD.id;
    RETURN NULL;
END
$$""",
    "CREATE TRIGGER resource_group_llm_models_bound_via BEFORE INSERT OR UPDATE OF "
    "bound_via_routing_group_id, resource_group_id ON resource_group_llm_models FOR EACH ROW "
    "WHEN (NEW.bound_via_routing_group_id IS NOT NULL) EXECUTE FUNCTION brutor_bound_via_of_the_tenant()",
    "CREATE TRIGGER llm_routing_group_takes_its_bindings AFTER DELETE ON llm_routing_group FOR EACH ROW "
    "EXECUTE FUNCTION brutor_bound_via_goes_with_its_group()",
)


#: table, what happens when the group goes
POINT_TO_IT = (("llm_model", "SET NULL (routing_group_id)"), ("llm_routing_group_tier", "CASCADE"))


def _keys_off() -> None:
    for table, _ in POINT_TO_IT:
        op.execute(f"ALTER TABLE {table} DROP CONSTRAINT {table}_routing_group_id_fkey")


def _keys_on() -> None:
    for table, deleted in POINT_TO_IT:
        op.execute(f"ALTER TABLE {table} ADD CONSTRAINT {table}_routing_group_id_fkey "
                   f"FOREIGN KEY (tenant_id, routing_group_id) REFERENCES llm_routing_group (tenant_id, id) ON DELETE {deleted}")


def _membership_trigger(*sides: str) -> None:
    parents = {"bound_via_routing_group_id": "llm_routing_group", "llm_model_id": "llm_model",
               "resource_group_id": "resource_groups"}
    arguments = ", ".join(f"'{side}', '{parents[side]}'" for side in sides)
    op.execute("DROP TRIGGER resource_group_llm_models_one_tenant ON resource_group_llm_models")
    op.execute(f"CREATE TRIGGER resource_group_llm_models_one_tenant BEFORE INSERT OR UPDATE OF {', '.join(sides)} "
               f"ON resource_group_llm_models FOR EACH ROW EXECUTE FUNCTION brutor_one_tenant_membership({arguments})")


def upgrade() -> None:
    _membership_trigger("llm_model_id", "resource_group_id")
    op.execute("ALTER TABLE resource_group_llm_models DROP CONSTRAINT fk_rg_llm_models_bound_via")
    _keys_off()
    op.execute("ALTER TABLE llm_routing_group DROP CONSTRAINT uq_llm_routing_group_tenant_row, "
               "DROP CONSTRAINT llm_routing_group_pkey, ADD CONSTRAINT llm_routing_group_pkey PRIMARY KEY (tenant_id, id)")
    _keys_on()
    for statement in BOUND_VIA:
        op.execute(statement)


def downgrade() -> None:
    twice = op.get_bind().execute(sa.text(
        "SELECT count(*) FROM (SELECT id FROM llm_routing_group GROUP BY id HAVING count(*) > 1) x")).scalar()
    if twice:
        raise RuntimeError(f"{twice} ids of llm_routing_group are used by more than one tenant: the revision before "
                           "allows each once. Nothing was changed.")
    op.execute("DROP TRIGGER resource_group_llm_models_bound_via ON resource_group_llm_models")
    op.execute("DROP TRIGGER llm_routing_group_takes_its_bindings ON llm_routing_group")
    op.execute("DROP FUNCTION brutor_bound_via_of_the_tenant()")
    op.execute("DROP FUNCTION brutor_bound_via_goes_with_its_group()")
    _keys_off()
    op.execute("ALTER TABLE llm_routing_group DROP CONSTRAINT llm_routing_group_pkey, "
               "ADD CONSTRAINT llm_routing_group_pkey PRIMARY KEY (id), "
               "ADD CONSTRAINT uq_llm_routing_group_tenant_row UNIQUE (tenant_id, id)")
    _keys_on()
    op.execute("ALTER TABLE resource_group_llm_models ADD CONSTRAINT fk_rg_llm_models_bound_via "
               "FOREIGN KEY (bound_via_routing_group_id) REFERENCES llm_routing_group (id) ON DELETE CASCADE")
    _membership_trigger("bound_via_routing_group_id", "llm_model_id", "resource_group_id")
