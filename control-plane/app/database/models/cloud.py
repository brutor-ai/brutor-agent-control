# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The records of an installation whose tenants are provisioned from outside.

Written and read by the Enterprise Edition's tenant management only, and only
where an installation's tenants have plans; empty everywhere else.

* `cloud_tenants`: for each customer the wanted state that was accepted last,
  whole, and what is still to be done for it. The row outlives the tenant.
* `tenant_addresses`: the address names of the tenants. A name is never given
  to a second customer, so its row outlives the tenant too.
* `cloud_jobs`: exports, deletions and recoveries with their reports. They
  outlive the tenant.
* `cloud_token_uses`: which tokens of the provisioning credential were used,
  until they expire.
* `cloud_idempotency_keys`: which requests were answered, and with what, for
  seven days.
* `cloud_usage_days`: the counts of each day.
* `tenant_call_counts`: the gateway's counters of a tenant's calls. It goes with
  the tenant.
* `admin_invitations`: who is invited to administer a tenant. It goes with the
  tenant, and thirty days after the invitation ended.
* `support_grants`: when the operator's staff may see or change a tenant's
  data, because an administrator of the tenant allowed it. It goes with the
  tenant.
* `cloud_entra_applications`: which tenant a token of Microsoft Entra is for.
  It goes with the tenant.
* `whole_exports`: the archives of everything that is a tenant's, which it
  asked for: how far each is, what is in it and until when. It goes with the
  tenant.

None holds content of a tenant, only `admin_invitations` a person's address (and
for seconds, sealed, what somebody typed who forgot a password), only `support_grants` and `whole_exports` the names of who gave, ended or asked
for something, and only `whole_exports` a secret: the sealed key of an archive.
"""

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base

#: The states a customer's document can state (`tenants.cloud_state` too).
CLOUD_STATES = ("active", "read_only", "suspended", "closing")
#: Where a customer's data is.
PRESENCES = ("present", "deleting", "deleted")
ADDRESS_ROLES = ("main", "kept", "retired")
JOB_KINDS = ("export", "deletion", "recovery")
#: Why the archive of an export is there no more.
EXPORT_ENDS = ("expired", "replaced", "customer", "failed", "stopped")
INVITATION_KINDS = ("first", "recovery", "colleague", "password", "forgotten")
#: What is counted of a tenant's calls.
CALL_COUNT_KINDS = ("governed", "test", "refused")
#: Why an invitation works no more.
INVITATION_ENDS = ("accepted", "replaced", "withdrawn", "state", "administrator", "refused", "stopped", "expired", "no_factor")
#: What a support grant allows, and in which part of the tenant's data.
GRANT_MODES = ("read", "read_and_change")
GRANT_AREAS = ("all", "logs", "configuration")
#: Who ended one: its time, the customer, the operator, or the customer's state.
GRANT_ENDS = ("time", "customer", "brutor", "state")


def _one_of(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class CloudTenant(Base):
    """One customer: the document accepted last and what became of it."""

    __tablename__ = "cloud_tenants"

    customer_id = Column(String(40), primary_key=True, comment="The customer's id, made by whoever provisions it")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="SET NULL"), nullable=True, unique=True,
        comment="Its tenant here. NULL once the tenant is deleted",
    )
    presence = Column(String(20), nullable=False, default="present", server_default="present")

    document = Column(JSONB, nullable=False, comment="The accepted document, as received")
    document_sha256 = Column(String(64), nullable=False, comment="SHA-256 of its canonical JSON (RFC 8785)")
    revision = Column(BigInteger, nullable=False, comment="Its revision; only rises")
    accepted_at = Column(DateTime(timezone=True), nullable=False)
    applied_revision = Column(BigInteger, nullable=True, comment="The highest revision whose steps are all done")

    # The periods a deletion date belongs to: each begins with the first
    # accepted document that has the member and ends with one that does not.
    closing_since = Column(DateTime(timezone=True), nullable=True, comment="When `closing` was first accepted")
    over_plan_since = Column(DateTime(timezone=True), nullable=True, comment="When `over_plan_data` was first accepted")
    log_days_kept = Column(
        Integer, nullable=True,
        comment="The ceiling of the log days that still holds, because the lower one of the document "
                "may delete nothing before its date. NULL: the document's",
    )
    ai_systems_swapped_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="When its administrators last changed which AI Systems run while the plan has some paused. NULL: never",
    )

    # What is left to do for the accepted revision.
    steps = Column(JSONB, nullable=False, comment="[{name, status, attempts, error_code}], in their order")
    steps_due_at = Column(DateTime(timezone=True), nullable=True, comment="When an open step is tried next. NULL: none")
    steps_claim = Column(String(40), nullable=True, comment="Who works on the steps")
    steps_claimed_until = Column(DateTime(timezone=True), nullable=True, comment="Until when; then anybody may")

    administrator_since = Column(
        DateTime(timezone=True), nullable=True,
        comment="When the tenant first had an administrator. Set once: an invitation is refused for ever after",
    )
    first_call_at = Column(DateTime(timezone=True), nullable=True, comment="The tenant's first governed call")

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    deleted_at = Column(DateTime(timezone=True), nullable=True)
    deletion_job_id = Column(String(40), nullable=True, comment="The job that deleted it")

    __table_args__ = (
        CheckConstraint(_one_of("presence", PRESENCES), name="ck_cloud_tenants_presence"),
        CheckConstraint("revision >= 1", name="ck_cloud_tenants_revision"),
        CheckConstraint(
            "applied_revision IS NULL OR applied_revision <= revision", name="ck_cloud_tenants_applied_revision"
        ),
        CheckConstraint("(presence = 'deleted') = (deleted_at IS NOT NULL)", name="ck_cloud_tenants_deleted_at"),
        Index("ix_cloud_tenants_steps_due_at", "steps_due_at"),
        {"comment": "The customers of an installation that is provisioned from outside; empty elsewhere"},
    )


class TenantAddress(Base):
    """An address name and whose it is or was."""

    __tablename__ = "tenant_addresses"

    name = Column(String(40), primary_key=True)
    customer_id = Column(String(40), nullable=False, comment="Never changes: a name has one customer for ever")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="SET NULL"), nullable=True,
        comment="NULL once the tenant is deleted",
    )
    role = Column(String(20), nullable=False, comment="main, kept (still works) or retired (works no more)")
    fold = Column(String(40), nullable=False, comment="The name with look-alike characters made equal")
    fold_version = Column(Integer, nullable=False)
    similar_allowed = Column(
        Boolean, nullable=False, default=False, server_default="false",
        comment="Not held to the unique fold: allowed beside a look-alike, or beside its own customer's",
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    retired_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(_one_of("role", ADDRESS_ROLES), name="ck_tenant_addresses_role"),
        CheckConstraint("(role = 'retired') = (retired_at IS NOT NULL)", name="ck_tenant_addresses_retired_at"),
        Index(
            "uq_tenant_addresses_main", "customer_id", unique=True,
            postgresql_where=text("role = 'main'"), sqlite_where=text("role = 'main'"),
        ),
        Index(
            "uq_tenant_addresses_fold", "fold", unique=True,
            postgresql_where=text("NOT similar_allowed"), sqlite_where=text("NOT similar_allowed"),
        ),
        Index("ix_tenant_addresses_customer", "customer_id"),
        Index("ix_tenant_addresses_tenant", "tenant_id"),
        {"comment": "The address names of provisioned tenants, for ever; empty elsewhere"},
    )


class CloudJob(Base):
    """An export, a deletion or a recovery, with its report."""

    __tablename__ = "cloud_jobs"

    id = Column(String(40), primary_key=True, comment="cjob- and a ULID")
    customer_id = Column(String(40), nullable=False)
    kind = Column(String(20), nullable=False, comment="export, deletion or recovery")
    scope = Column(String(20), nullable=True, comment="Of a deletion: tenant or over_plan_data")
    status = Column(String(30), nullable=False)
    revision = Column(BigInteger, nullable=True, comment="Of a deletion: the accepted revision that asked for it")
    period_since = Column(DateTime(timezone=True), nullable=True, comment="Of a deletion: the period it belongs to")

    requested_at = Column(DateTime(timezone=True), nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    report = Column(JSONB(none_as_null=True), nullable=True, comment="Ids, codes, counts and dates; never a name")
    work = Column(
        JSONB(none_as_null=True), nullable=True,
        comment="What an unfinished job has to remember, ids only; in no answer. NULL once it is completed",
    )
    error_code = Column(String(100), nullable=True)

    claim = Column(String(40), nullable=True, comment="Who works on it")
    # Of a waiting job that stepped aside: when it goes on.
    claimed_until = Column(DateTime(timezone=True), nullable=True, comment="Until when; then anybody may")

    __table_args__ = (
        CheckConstraint(_one_of("kind", JOB_KINDS), name="ck_cloud_jobs_kind"),
        CheckConstraint(
            "(kind = 'deletion') = (scope IS NOT NULL) AND (scope IS NULL OR scope IN ('tenant', 'over_plan_data'))",
            name="ck_cloud_jobs_scope",
        ),
        # One job for one scope and period of a customer.
        Index(
            "uq_cloud_jobs_deletion_period", "customer_id", "scope", "period_since", unique=True,
            postgresql_where=text("kind = 'deletion' AND status <> 'superseded'"),
            sqlite_where=text("kind = 'deletion' AND status <> 'superseded'"),
        ),
        # One export at a time for a customer.
        Index(
            "uq_cloud_jobs_export_open", "customer_id", unique=True,
            postgresql_where=text("kind = 'export' AND status IN ('waiting', 'running')"),
            sqlite_where=text("kind = 'export' AND status IN ('waiting', 'running')"),
        ),
        Index("ix_cloud_jobs_customer", "customer_id", "kind", "requested_at"),
        Index("ix_cloud_jobs_status", "status", "claimed_until"),
        {"comment": "Exports, deletions and recoveries of provisioned tenants; empty elsewhere"},
    )


class CloudTokenUse(Base):
    """A token of the provisioning credential that was used."""

    __tablename__ = "cloud_token_uses"

    jti = Column(String(64), primary_key=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, comment="When nobody would accept the token anyway")

    __table_args__ = (
        Index("ix_cloud_token_uses_expires_at", "expires_at"),
        {"comment": "Tokens of the provisioning credential that were used, until they expire; empty elsewhere"},
    )


class CloudIdempotencyKey(Base):
    """A request that was answered, and the answer."""

    __tablename__ = "cloud_idempotency_keys"

    key = Column(String(26), primary_key=True, comment="The caller's id of its own job, a ULID")
    customer_id = Column(String(40), nullable=False)
    operation = Column(String(60), nullable=False)
    request_sha256 = Column(String(64), nullable=False, comment="Of method, path and body")
    status_code = Column(Integer, nullable=False)
    answer = Column(JSONB, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("ix_cloud_idempotency_keys_created_at", "created_at"),
        Index("ix_cloud_idempotency_keys_customer", "customer_id", "operation", "created_at"),
        {"comment": "Requests of the provisioning API and their answers, for seven days; empty elsewhere"},
    )


class CloudUsageDay(Base):
    """The counts of one customer on one day, in UTC."""

    __tablename__ = "cloud_usage_days"

    customer_id = Column(String(40), primary_key=True)
    day = Column(Date, primary_key=True)
    ai_systems_in_production_peak = Column(BigInteger, nullable=False)
    governed_calls = Column(BigInteger, nullable=False)
    test_calls = Column(BigInteger, nullable=False, comment="Also in governed_calls")
    calls_refused_by_plan = Column(BigInteger, nullable=False)
    administrators = Column(BigInteger, nullable=False)
    end_users = Column(BigInteger, nullable=False)
    media_storage_bytes = Column(BigInteger, nullable=False)
    skill_runs = Column(BigInteger, nullable=False)
    counted_at = Column(DateTime(timezone=True), nullable=False)
    final = Column(Boolean, nullable=False, default=False, server_default="false", comment="Never changes again")

    __table_args__ = (
        Index("ix_cloud_usage_days_day", "day", "customer_id"),
        {"comment": "Counts of provisioned tenants by day, without any name; empty elsewhere"},
    )


class TenantCallCount(Base):
    """One of the gateway's counters of a tenant, as it was last written down.
    After a loss the counter is this, and the marked rows since."""

    __tablename__ = "tenant_call_counts"

    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    kind = Column(String(20), primary_key=True, comment="governed, test (also in governed) or refused")
    period_start = Column(
        Date, primary_key=True, comment="In UTC: the first day of the month; of refused calls, the day")
    calls = Column(BigInteger, nullable=False)
    counted_at = Column(DateTime(timezone=True), nullable=False, comment="The calls counted until then are in it")

    __table_args__ = (
        CheckConstraint(_one_of("kind", CALL_COUNT_KINDS), name="ck_tenant_call_counts_kind"),
        CheckConstraint("calls >= 0", name="ck_tenant_call_counts_calls"),
        {"comment": "The gateway's counters of what a tenant's plan limits, written down every minute; "
                    "empty elsewhere"},
    )


class AdminInvitation(Base):
    """The invitation of a tenant's first administrator, of a new one when the
    last is lost, or of a colleague whom an administrator invites; or the link
    with which an administrator chooses a new password, which is sent and ended in
    the same way: `password` when a colleague asked for it, `forgotten` when
    somebody did at the sign-in, who may be anybody. It works while it has a hash, has
    not ended and has not expired; what else has to hold is asked when it is
    used."""

    __tablename__ = "admin_invitations"

    id = Column(String(40), primary_key=True, comment="inv- and a ULID")
    customer_id = Column(String(40), nullable=False)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind = Column(String(20), nullable=False, comment="first, recovery, colleague, password, or forgotten")
    job_id = Column(String(40), nullable=True, unique=True, comment="Of a recovery: its job")
    email = Column(
        String(254), nullable=True, comment="The person invited, or whose password it is. NULL: not looked up yet")
    sealed_name = Column(
        Text, nullable=True,
        comment="Of a forgotten password: what was typed, encrypted, until the account is looked up")
    full_name = Column(String(200), nullable=True, comment="Of a colleague: the name the inviter gave")
    role_id = Column(String(50), nullable=True, comment="Of a colleague: the role they will have")
    invited_by = Column(
        String(50), nullable=True, comment="Of a colleague and a password: the administrator who asked for it last")
    invited_by_name = Column(String(255), nullable=True, comment="Its name then: the account may be gone")
    account_id = Column(String(50), nullable=True, comment="Of a password, also a forgotten one: the administrator who chooses a new one")
    secret_sha256 = Column(
        String(64), nullable=True, unique=True,
        comment="Of the tenant and the secret in the link. The secret is made when the mail is, and is kept nowhere",
    )

    created_at = Column(DateTime(timezone=True), nullable=False)
    approved_at = Column(DateTime(timezone=True), nullable=True, comment="Of a recovery")
    approved_by = Column(String(50), nullable=True, comment="Of a recovery: the system administrator")
    due_at = Column(
        DateTime(timezone=True), nullable=True, comment="When the link may go out. NULL: not before somebody approves")
    expires_at = Column(DateTime(timezone=True), nullable=True, comment="NULL until the link of a recovery goes out")
    sent_at = Column(DateTime(timezone=True), nullable=True, comment="When the link went out")
    ended_at = Column(DateTime(timezone=True), nullable=True)
    end_reason = Column(String(20), nullable=True)
    accepted_by = Column(String(50), nullable=True, comment="The administrator it made")

    # What is left to send.
    notices = Column(
        JSONB, nullable=False,
        comment="[{kind, admin_id, status, attempts}]: whom to tell what. admin_id null: the person invited")
    attempts = Column(Integer, nullable=False, default=0, server_default="0", comment="At sending the link")
    try_at = Column(DateTime(timezone=True), nullable=True, comment="When something is sent next. NULL: nothing is left")
    claimed_until = Column(DateTime(timezone=True), nullable=True, comment="Somebody is sending until then")

    __table_args__ = (
        CheckConstraint(_one_of("kind", INVITATION_KINDS), name="ck_admin_invitations_kind"),
        CheckConstraint("(kind = 'recovery') = (job_id IS NOT NULL)", name="ck_admin_invitations_job"),
        CheckConstraint("(ended_at IS NULL) = (end_reason IS NULL)", name="ck_admin_invitations_ended"),
        CheckConstraint(
            f"end_reason IS NULL OR {_one_of('end_reason', INVITATION_ENDS)}", name="ck_admin_invitations_end_reason"),
        CheckConstraint(
            "(kind = 'colleague') = (role_id IS NOT NULL AND invited_by IS NOT NULL AND invited_by_name IS NOT NULL)",
            name="ck_admin_invitations_colleague"),
        CheckConstraint(
            "(kind = 'password' OR (kind = 'forgotten' AND sealed_name IS NULL)) = (account_id IS NOT NULL) AND "
            "(kind <> 'password' OR (invited_by IS NOT NULL AND invited_by_name IS NOT NULL)) AND "
            "(kind <> 'forgotten' OR (invited_by IS NULL AND invited_by_name IS NULL))",
            name="ck_admin_invitations_password"),
        CheckConstraint(
            "(sealed_name IS NULL) = (email IS NOT NULL) AND (sealed_name IS NULL OR kind = 'forgotten')",
            name="ck_admin_invitations_name"),
        # Of the first two kinds one at a time for a tenant: a new one ends the one before.
        Index(
            "uq_admin_invitations_open", "tenant_id", unique=True,
            postgresql_where=text("ended_at IS NULL AND kind IN ('first', 'recovery')"),
            sqlite_where=text("ended_at IS NULL AND kind IN ('first', 'recovery')"),
        ),
        # Of colleagues any number, one for an address.
        Index(
            "uq_admin_invitations_colleague", "tenant_id", text("lower(email)"), unique=True,
            postgresql_where=text("ended_at IS NULL AND kind = 'colleague'"),
            sqlite_where=text("ended_at IS NULL AND kind = 'colleague'"),
        ),
        # Of an account's password one at a time.
        Index(
            "uq_admin_invitations_password", "account_id", unique=True,
            postgresql_where=text("ended_at IS NULL AND kind = 'password'"),
            sqlite_where=text("ended_at IS NULL AND kind = 'password'"),
        ),
        Index("ix_admin_invitations_tenant", "tenant_id", "created_at"),
        Index("ix_admin_invitations_try_at", "try_at"),
        {"comment": "Invitations of administrators of provisioned tenants; empty elsewhere"},
    )


class SupportGrant(Base):
    """The permission of a tenant's administrator for the operator's staff to
    see, or to see and change, the tenant's data for some hours. Alive from
    `starts_at` until `ends_at`, unless it was ended before."""

    __tablename__ = "support_grants"

    id = Column(String(40), primary_key=True, comment="sgr- and a ULID")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    mode = Column(String(20), nullable=False, comment="read, or read_and_change")
    area = Column(String(20), nullable=False, comment="all, logs or configuration")
    note = Column(String(500), nullable=True, comment="What it is for, in the words of who gave it")

    given_by = Column(String(50), nullable=False, comment="The administrator of the tenant")
    given_by_name = Column(String(255), nullable=False, comment="Its name then: the account may be gone")
    starts_at = Column(DateTime(timezone=True), nullable=False)
    ends_at = Column(DateTime(timezone=True), nullable=False, comment="1 to 72 hours after the start")
    ended_at = Column(DateTime(timezone=True), nullable=True, comment="When it ended. Past `ends_at` it is over without it")
    ended_by = Column(String(20), nullable=True, comment="time, customer, brutor or state")
    ended_by_name = Column(String(255), nullable=True, comment="The person, when one ended it")

    # What is left to send.
    notices = Column(
        JSONB, nullable=False, comment="[{kind, admin_id, status, attempts}]: whom to tell of the start or the end")
    try_at = Column(DateTime(timezone=True), nullable=True, comment="When something is sent next. NULL: nothing is left")
    claimed_until = Column(DateTime(timezone=True), nullable=True, comment="Somebody is sending until then")

    __table_args__ = (
        CheckConstraint(_one_of("mode", GRANT_MODES), name="ck_support_grants_mode"),
        CheckConstraint(_one_of("area", GRANT_AREAS), name="ck_support_grants_area"),
        CheckConstraint("ends_at > starts_at", name="ck_support_grants_time"),
        CheckConstraint("(ended_at IS NULL) = (ended_by IS NULL)", name="ck_support_grants_ended"),
        CheckConstraint(f"ended_by IS NULL OR {_one_of('ended_by', GRANT_ENDS)}", name="ck_support_grants_ended_by"),
        Index("ix_support_grants_tenant", "tenant_id", "starts_at"),
        Index("ix_support_grants_ends_at", "ends_at", postgresql_where=text("ended_at IS NULL"),
              sqlite_where=text("ended_at IS NULL")),
        Index("ix_support_grants_try_at", "try_at"),
        {"comment": "When the operator's staff may see a provisioned tenant's data; empty elsewhere"},
    )


class CloudEntraApplication(Base):
    """Whose an application of Microsoft Entra is. A token of Entra is made
    for an application and cannot carry an address, so an application is one
    tenant's in the whole installation."""

    __tablename__ = "cloud_entra_applications"

    application = Column(String(500), primary_key=True, comment="The audience without `api://`, in lower case")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index("ix_cloud_entra_applications_tenant", "tenant_id"),
        {"comment": "Which provisioned tenant a token of Microsoft Entra is made for; empty elsewhere"},
    )


class WholeExport(Base):
    """An archive of everything that is a tenant's, from the moment it was
    asked for until its pieces are gone. Its job is the `cloud_jobs` row with
    the same id, which holds how far the work is and the report. The archive
    can be opened while `sealed_key` is there."""

    __tablename__ = "whole_exports"

    id = Column(String(40), primary_key=True, comment="The id of its job")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    asked_at = Column(DateTime(timezone=True), nullable=False)
    asked_by = Column(String(50), nullable=True, comment="The administrator of the tenant. NULL: asked for from outside")
    asked_by_name = Column(String(255), nullable=True, comment="Its name then: the account may be gone")

    progress = Column(JSONB(none_as_null=True), nullable=True, comment="{part, done, total}: counts only")
    contents = Column(JSONB(none_as_null=True), nullable=True, comment="What is in it and what is not: names of ours and counts")
    archive_bytes = Column(BigInteger, nullable=True)
    archive_sha256 = Column(String(64), nullable=True)
    ready_at = Column(DateTime(timezone=True), nullable=True)
    available_until = Column(DateTime(timezone=True), nullable=True, comment="7 days after `ready_at`")
    sealed_key = Column(Text, nullable=True, comment="The key of its pieces, encrypted. NULL: nobody can open them any more")

    ended_at = Column(DateTime(timezone=True), nullable=True, comment="From when it can be downloaded no more")
    ended_by = Column(String(20), nullable=True, comment="expired, replaced, customer, failed or stopped")
    removed_at = Column(DateTime(timezone=True), nullable=True, comment="When the last of its pieces was gone")

    permits = Column(
        JSONB, nullable=False, server_default=text("'[]'"),
        comment="[{admin_id, session, until, last}]: who proved a second factor for a download, in which session")
    downloads = Column(Integer, nullable=False, server_default=text("0"), comment="How often it was downloaded to its end")

    # What is left to send.
    notices = Column(
        JSONB, nullable=False, server_default=text("'[]'"),
        comment="[{kind, admin_id, status, attempts}]: whom to tell that it was asked for or is ready")
    try_at = Column(DateTime(timezone=True), nullable=True, comment="When something is sent next. NULL: nothing is left")
    claimed_until = Column(DateTime(timezone=True), nullable=True, comment="Somebody is sending until then")

    __table_args__ = (
        CheckConstraint("(ended_at IS NULL) = (ended_by IS NULL)", name="ck_whole_exports_ended"),
        CheckConstraint(f"ended_by IS NULL OR {_one_of('ended_by', EXPORT_ENDS)}", name="ck_whole_exports_ended_by"),
        CheckConstraint("ended_at IS NULL OR sealed_key IS NULL", name="ck_whole_exports_key"),
        CheckConstraint(
            "ready_at IS NULL OR (archive_bytes IS NOT NULL AND archive_sha256 IS NOT NULL AND available_until IS NOT NULL)",
            name="ck_whole_exports_ready"),
        Index("ix_whole_exports_tenant", "tenant_id", "asked_at"),
        Index("ix_whole_exports_there", "id", postgresql_where=text("removed_at IS NULL"),
              sqlite_where=text("removed_at IS NULL")),
        Index("ix_whole_exports_try_at", "try_at"),
        {"comment": "The whole exports of provisioned tenants; empty elsewhere"},
    )
