-- GENERATED FILE — DO NOT EDIT.
--
-- Produced by `tests/schema/gen-test-superset.py` from
-- `tests/schema/schema.sql`. Re-run that script after regenerating the
-- fixture; CI fails if this file is stale.
--
-- Every table the application knows about, permissive: NOT NULL and
-- foreign keys are omitted so tests can insert narrow rows. See the
-- script's docstring for why each piece is here.



-- Enum types. CREATE TYPE has no IF NOT EXISTS, so each is
-- wrapped in a DO block that swallows duplicate_object.

DO $$ BEGIN
    CREATE TYPE approvalstatus AS ENUM ('NOT_REQUIRED', 'PENDING', 'APPROVED', 'REJECTED', 'EXPIRED');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE assettype AS ENUM ('TEMPLATE', 'IMAGE', 'DATA');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE dependencytype AS ENUM ('REQUIRED', 'OPTIONAL', 'CONDITIONAL');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE executionstatus AS ENUM ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE grouptype AS ENUM ('ORGANIZATION', 'DIVISION', 'DEPARTMENT', 'BUSINESS_UNIT', 'TEAM', 'PROJECT', 'PROGRAM', 'INITIATIVE', 'AI_SYSTEM', 'CUSTOM');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE scriptexecutionmode AS ENUM ('SANDBOX', 'TRUSTED', 'DISABLED');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE scriptlanguage AS ENUM ('PYTHON', 'JAVASCRIPT', 'TYPESCRIPT', 'BASH');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE skilldisclosuremode AS ENUM ('PROGRESSIVE', 'EXECUTE', 'BOTH');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE skillresourcetype AS ENUM ('REFERENCE', 'FORM', 'SCHEMA', 'TEMPLATE', 'EXAMPLE', 'ASSET');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE skillstatus AS ENUM ('DRAFT', 'VALIDATED', 'PUBLISHED', 'DEPRECATED', 'ARCHIVED', 'REVOKED');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;


-- Functions the tables' CHECKs call, callees first.

CREATE OR REPLACE FUNCTION brutor_skill_risk_classes_valid(p jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    AS $$
SELECT CASE
    WHEN p IS NULL THEN true
    WHEN jsonb_typeof(p) <> 'array' THEN false
    ELSE NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements(p) AS e
             WHERE jsonb_typeof(e) <> 'string'
                OR e #>> '{}' NOT IN ('destructive', 'idempotent', 'open_world', 'read_only'))
        -- canonical: sorted bytewise, no duplicates
        AND p = coalesce((SELECT jsonb_agg(x ORDER BY x)
                            FROM (SELECT DISTINCT x COLLATE "C" AS x
                                    FROM jsonb_array_elements_text(p) AS x) AS d), '[]'::jsonb)
END
$$;

CREATE OR REPLACE FUNCTION brutor_skill_metadata_valid(p json) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    AS $$
SELECT CASE
    WHEN p IS NULL OR json_typeof(p) = 'null' THEN true
    WHEN json_typeof(p) <> 'object' THEN false
    ELSE NOT EXISTS (SELECT 1 FROM json_each(p) AS e WHERE json_typeof(e.value) <> 'string')
END
$$;

CREATE OR REPLACE FUNCTION brutor_skill_manifest_bundle(p text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT
    AS $_$
SELECT substring(p from E'\nbundle (sha256:[0-9a-f]{64})\n$')
$_$;

CREATE OR REPLACE FUNCTION brutor_skill_base64_canonical(p text) RETURNS boolean
    LANGUAGE sql IMMUTABLE STRICT
    AS $_$
SELECT CASE
    WHEN p ~ '^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$'
        THEN translate(encode(decode(p, 'base64'), 'base64'), E'\n', '') = p
    ELSE false
END
$_$;


-- Tables.

CREATE TABLE IF NOT EXISTS agent_skills (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(64),
    description character varying(1024),
    license character varying(1024),
    compatibility text,
    allowed_tools text,
    tenant_limits json,
    tenant_governance json,
    skill_md_content text,
    skill_md_hash character varying(64),
    metadata json,
    version character varying(50),
    status skillstatus,
    enabled boolean,
    distribution_enabled boolean DEFAULT false,
    disclosure_mode skilldisclosuremode DEFAULT 'PROGRESSIVE'::skilldisclosuremode,
    published_at timestamp with time zone,
    published_by character varying(255),
    deprecated_at timestamp with time zone,
    deprecation_reason text,
    validation_errors json,
    last_validated_at timestamp with time zone,
    execution_count integer,
    last_executed_at timestamp with time zone,
    workflow_definition json,
    workflow_executions json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    source_repo_id character varying(255),
    source_commit_sha character varying(64),
    source_path character varying(1024),
    created_by character varying(255),
    updated_by character varying(255),
    egress_allowlist json DEFAULT '[]'::json,
    content_manifest text,
    content_hash character varying(64),
    risk_classes jsonb,
    pricing jsonb,
    trusted_fact_source boolean DEFAULT false,
    skill_md text,
    gateway_config jsonb DEFAULT '{}'::jsonb,
    skill_sidecar text,
    bundle_digest character varying(71),
    parent_version_id character varying(255),
    source_digest character varying(1200),
    source_locator character varying(2048),
    verification_status character varying(16) DEFAULT 'unsigned'::character varying,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    revocation_reason text,
    origin_type character varying(16) DEFAULT 'manual'::character varying,
    content_authors json DEFAULT '[]'::json,
    source_repository character varying(1024),
    original_digest character varying(71),
    original_bundle_digest character varying(71),
    CONSTRAINT ck_agent_skills_bundle_digest CHECK ((((bundle_digest IS NULL) = (content_hash IS NULL)) AND ((bundle_digest IS NULL) OR ((bundle_digest)::text = brutor_skill_manifest_bundle(content_manifest))))),
    CONSTRAINT ck_agent_skills_content_hash_of_manifest CHECK (((content_hash IS NULL) OR ((content_manifest IS NOT NULL) AND ((content_hash)::text = encode(sha256(convert_to(content_manifest, 'UTF8'::name)), 'hex'::text))))),
    CONSTRAINT ck_agent_skills_content_hash_when_locked CHECK (((status = 'DRAFT'::skillstatus) = (content_hash IS NULL))),
    CONSTRAINT ck_agent_skills_gateway_config CHECK ((jsonb_typeof(gateway_config) = 'object'::text)),
    CONSTRAINT ck_agent_skills_metadata CHECK (((skill_md IS NULL) OR brutor_skill_metadata_valid(metadata))),
    CONSTRAINT ck_agent_skills_origin_type CHECK (((origin_type)::text = ANY ((ARRAY['manual'::character varying, 'zip'::character varying, 'git'::character varying, 'new_version'::character varying])::text[]))),
    CONSTRAINT ck_agent_skills_original_digest CHECK ((((original_digest IS NULL) = (original_bundle_digest IS NULL)) AND ((original_digest IS NULL) OR (((original_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text) AND ((original_bundle_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text))))),
    CONSTRAINT ck_agent_skills_parent_version CHECK (((parent_version_id)::text IS DISTINCT FROM (id)::text)),
    CONSTRAINT ck_agent_skills_pricing CHECK (((pricing IS NULL) OR (jsonb_typeof(pricing) = 'object'::text))),
    CONSTRAINT ck_agent_skills_revocation_stated CHECK ((((revoked_at IS NULL) = (revoked_by IS NULL)) AND ((revoked_at IS NULL) = (revocation_reason IS NULL)) AND ((revocation_reason IS NULL) OR (btrim(revocation_reason) <> ''::text)))),
    CONSTRAINT ck_agent_skills_revoked_when CHECK ((((status)::text = 'REVOKED'::text) = (revoked_at IS NOT NULL))),
    CONSTRAINT ck_agent_skills_risk_classes CHECK (brutor_skill_risk_classes_valid(risk_classes)),
    CONSTRAINT ck_agent_skills_sidecar_when_servable CHECK ((((status)::text = ANY (ARRAY['DRAFT'::text, 'ARCHIVED'::text, 'REVOKED'::text])) OR (skill_sidecar IS NOT NULL))),
    CONSTRAINT ck_agent_skills_skill_md_when_servable CHECK ((((status)::text = ANY (ARRAY['DRAFT'::text, 'ARCHIVED'::text, 'REVOKED'::text])) OR (skill_md IS NOT NULL))),
    CONSTRAINT ck_agent_skills_source_digest CHECK (((source_digest IS NULL) OR ((source_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text) OR ((source_digest)::text ~ '^git:([0-9a-f]{40}|[0-9a-f]{64}):[^[:cntrl:]]+$'::text))),
    CONSTRAINT ck_agent_skills_source_locator CHECK (((source_locator IS NULL) OR (((source_locator)::text <> ''::text) AND ((source_locator)::text !~ '[[:cntrl:]]'::text) AND ((source_locator)::text !~ '^[A-Za-z][A-Za-z0-9+.-]*://[^/]*@'::text) AND ((source_locator)::text !~ '^[A-Za-z][A-Za-z0-9+.-]*://[^?#]*[?#]'::text)))),
    CONSTRAINT ck_agent_skills_source_repository CHECK (((((COALESCE(source_digest, ''::character varying))::text ~~ 'git:%'::text) = (source_repository IS NOT NULL)) AND (NOT ((source_repository)::text IS DISTINCT FROM lower((source_repository)::text))))),
    CONSTRAINT ck_agent_skills_verification_status CHECK (((verification_status)::text = ANY ((ARRAY['unsigned'::character varying, 'unknown'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS a2a_card_signing_keys (
    id character varying(64),
    tenant_id character varying(255),
    kid character varying(64),
    algorithm character varying(8),
    public_jwk jsonb,
    private_key_encrypted text,
    status character varying(16),
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    activate_at timestamp with time zone,
    retire_after timestamp with time zone,
    retired_at timestamp with time zone,
    CONSTRAINT ck_a2a_card_signing_keys_algorithm CHECK (((algorithm)::text = 'ES256'::text)),
    CONSTRAINT ck_a2a_card_signing_keys_status CHECK (((((status)::text = 'staged'::text) AND (activate_at IS NOT NULL) AND (retire_after IS NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'active'::text) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retiring'::text) AND (retire_after IS NOT NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retired'::text) AND (retired_at IS NOT NULL) AND (private_key_encrypted IS NULL))))
);

CREATE TABLE IF NOT EXISTS a2a_push_notification_configs (
    id character varying(64),
    tenant_id character varying(255),
    task_id character varying(64),
    config_json json,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS a2a_tasks (
    id character varying(64),
    tenant_id character varying(255),
    resource_group_id character varying(255),
    context_id character varying(64),
    state character varying(32),
    status_timestamp timestamp with time zone DEFAULT now(),
    task_json jsonb,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    api_key_id character varying(255),
    gateway_user_id character varying(255),
    idp_user_id character varying(255),
    subject_id character varying(255),
    actor_agent_id character varying(255)
);

CREATE TABLE IF NOT EXISTS acs_policy_attachments (
    id character varying(64),
    tenant_id character varying(255),
    group_id character varying(255),
    name character varying(128),
    "position" integer,
    mode character varying(16) DEFAULT 'enforce'::character varying,
    scope character varying(16) DEFAULT 'all'::character varying,
    enabled boolean DEFAULT true,
    spec_version character varying(32),
    engine_version character varying(32),
    manifest jsonb,
    rego_bundles jsonb,
    cedar_documents jsonb,
    manifest_sha256 character varying(64),
    bound_points jsonb,
    annotator_bindings jsonb DEFAULT '{}'::jsonb,
    gateway_acknowledgement jsonb,
    version integer DEFAULT 1,
    created_by character varying(255),
    updated_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_acs_policy_attachments_acknowledgement CHECK (((gateway_acknowledgement IS NULL) OR (jsonb_typeof(gateway_acknowledgement) = 'object'::text))),
    CONSTRAINT ck_acs_policy_attachments_counts CHECK ((("position" >= 0) AND (version >= 1))),
    CONSTRAINT ck_acs_policy_attachments_json CHECK (((jsonb_typeof(manifest) = 'object'::text) AND ((rego_bundles IS NULL) OR (jsonb_typeof(rego_bundles) = 'object'::text)) AND ((cedar_documents IS NULL) OR (jsonb_typeof(cedar_documents) = 'object'::text)) AND (jsonb_typeof(bound_points) = 'array'::text) AND (jsonb_typeof(annotator_bindings) = 'object'::text))),
    CONSTRAINT ck_acs_policy_attachments_mode CHECK (((mode)::text = ANY ((ARRAY['enforce'::character varying, 'evaluate_only'::character varying])::text[]))),
    CONSTRAINT ck_acs_policy_attachments_scope CHECK (((scope)::text = ANY ((ARRAY['all'::character varying, 'hooks'::character varying, 'gateway'::character varying])::text[]))),
    CONSTRAINT ck_acs_policy_attachments_sha CHECK (((manifest_sha256)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_acs_policy_attachments_spec CHECK (((spec_version)::text = ANY ((ARRAY['0.4.0-alpha.1'::character varying, '0.5.0-alpha.1'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS action_records (
    record_id character varying(64),
    tenant_id character varying(255),
    log_id character varying(64),
    seq bigint,
    ai_system_id character varying(255),
    root_task_id character varying(255),
    proxy_log_id character varying(255),
    verdict character varying(32),
    kind character varying(8),
    surface character varying(32),
    epoch character varying(96),
    "timestamp" timestamp with time zone,
    tags jsonb,
    record jsonb,
    statement bytea,
    kid character varying(182),
    chain_parent_record_id character varying(64) GENERATED ALWAYS AS (((record -> 'chain'::text) ->> 'parent_record_id'::text)) STORED,
    chain_relation character varying(32) GENERATED ALWAYS AS (((record -> 'chain'::text) ->> 'relation'::text)) STORED,
    human_disposed boolean GENERATED ALWAYS AS (COALESCE((((record -> 'disposition'::text) -> 'human_disposed'::text) = 'true'::jsonb), false)) STORED,
    backfilled boolean GENERATED ALWAYS AS (COALESCE((((record -> 'context'::text) -> 'backfilled'::text) = 'true'::jsonb), false)) STORED,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS admin_device_authorizations (
    id character varying(50),
    device_code_sha256 character varying(64),
    user_code_sha256 character varying(64),
    client_kind character varying(16),
    client character varying(128),
    host_label character varying(128),
    ip_address character varying(45),
    user_agent text,
    requested_scope json,
    read_only boolean,
    status character varying(16),
    interval_seconds integer,
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    last_polled_at timestamp with time zone,
    decided_at timestamp with time zone,
    approver_admin_type character varying(32),
    approver_admin_id character varying(50),
    approver_tenant_id character varying(255),
    granted_scope json,
    session_id character varying(50),
    issued_at timestamp with time zone,
    CONSTRAINT ck_admin_device_authorizations_client_kind CHECK (((client_kind)::text = 'cli'::text)),
    CONSTRAINT ck_admin_device_authorizations_interval CHECK ((interval_seconds > 0)),
    CONSTRAINT ck_admin_device_authorizations_status CHECK (((status)::text = ANY ((ARRAY['approved'::character varying, 'denied'::character varying, 'expired'::character varying, 'issued'::character varying, 'pending'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS admin_invitations (
    id character varying(40),
    customer_id character varying(40),
    tenant_id character varying(255),
    kind character varying(20),
    job_id character varying(40),
    email character varying(254),
    secret_sha256 character varying(64),
    created_at timestamp with time zone,
    approved_at timestamp with time zone,
    approved_by character varying(50),
    due_at timestamp with time zone,
    expires_at timestamp with time zone,
    sent_at timestamp with time zone,
    ended_at timestamp with time zone,
    end_reason character varying(20),
    accepted_by character varying(50),
    notices jsonb,
    attempts integer DEFAULT 0,
    try_at timestamp with time zone,
    claimed_until timestamp with time zone,
    full_name character varying(200),
    role_id character varying(50),
    invited_by character varying(50),
    invited_by_name character varying(255),
    account_id character varying(50),
    sealed_name text,
    CONSTRAINT ck_admin_invitations_colleague CHECK ((((kind)::text = 'colleague'::text) = ((role_id IS NOT NULL) AND (invited_by IS NOT NULL) AND (invited_by_name IS NOT NULL)))),
    CONSTRAINT ck_admin_invitations_end_reason CHECK (((end_reason IS NULL) OR ((end_reason)::text = ANY ((ARRAY['accepted'::character varying, 'replaced'::character varying, 'withdrawn'::character varying, 'state'::character varying, 'administrator'::character varying, 'refused'::character varying, 'stopped'::character varying, 'expired'::character varying, 'no_factor'::character varying])::text[])))),
    CONSTRAINT ck_admin_invitations_ended CHECK (((ended_at IS NULL) = (end_reason IS NULL))),
    CONSTRAINT ck_admin_invitations_job CHECK ((((kind)::text = 'recovery'::text) = (job_id IS NOT NULL))),
    CONSTRAINT ck_admin_invitations_kind CHECK (((kind)::text = ANY ((ARRAY['first'::character varying, 'recovery'::character varying, 'colleague'::character varying, 'password'::character varying, 'forgotten'::character varying])::text[]))),
    CONSTRAINT ck_admin_invitations_name CHECK ((((sealed_name IS NULL) = (email IS NOT NULL)) AND ((sealed_name IS NULL) OR ((kind)::text = 'forgotten'::text)))),
    CONSTRAINT ck_admin_invitations_password CHECK ((((((kind)::text = 'password'::text) OR (((kind)::text = 'forgotten'::text) AND (sealed_name IS NULL))) = (account_id IS NOT NULL)) AND (((kind)::text <> 'password'::text) OR ((invited_by IS NOT NULL) AND (invited_by_name IS NOT NULL))) AND (((kind)::text <> 'forgotten'::text) OR ((invited_by IS NULL) AND (invited_by_name IS NULL)))))
);

CREATE TABLE IF NOT EXISTS admin_mfa_resets (
    id character varying(36),
    principal character varying(32),
    target_admin_id character varying(50),
    target_username character varying(100),
    tenant_id character varying(255),
    reason text,
    via character varying(32),
    status character varying(16),
    requested_by_principal character varying(32),
    requested_by_id character varying(50),
    requested_by_name character varying(255),
    requested_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    approved_by_principal character varying(32),
    approved_by_id character varying(50),
    approved_by_name character varying(255),
    completed_at timestamp with time zone,
    cancelled_by_name character varying(255),
    cancelled_at timestamp with time zone,
    CONSTRAINT ck_admin_mfa_resets_completed CHECK ((((status)::text = 'completed'::text) = (completed_at IS NOT NULL))),
    CONSTRAINT ck_admin_mfa_resets_status CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'completed'::character varying, 'cancelled'::character varying, 'expired'::character varying])::text[]))),
    CONSTRAINT ck_admin_mfa_resets_via CHECK (((via)::text = ANY ((ARRAY['api'::character varying, 'break_glass'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS admin_passkey_challenges (
    sha256 character varying(64),
    ends_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS admin_passkeys (
    id character varying(36),
    principal character varying(32),
    admin_id character varying(50),
    tenant_id character varying(255),
    rp_id character varying(255),
    credential_id bytea,
    public_key bytea,
    sign_count bigint DEFAULT '0'::bigint,
    backup_eligible boolean,
    backed_up boolean,
    transports json,
    name character varying(60),
    created_at timestamp with time zone DEFAULT now(),
    last_used_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS admin_recovery_codes (
    id character varying(36),
    principal character varying(32),
    admin_id character varying(50),
    code_sha256 character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    used_at timestamp with time zone,
    CONSTRAINT ck_admin_recovery_codes_sha256 CHECK (((code_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);

CREATE TABLE IF NOT EXISTS admin_stream_tickets (
    ticket_hash character varying(64),
    stream character varying(64),
    admin_id character varying(255),
    admin_type character varying(32),
    tenant_id character varying(255),
    session_claims json,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_card_capabilities (
    id character varying(255),
    agent_card_id character varying(255),
    capability_name character varying(255),
    description text,
    input_schema json,
    output_schema json,
    timeout_secs integer,
    rate_limit_per_hour integer,
    data_classification json,
    handler_type character varying(32),
    handler_ref character varying(255),
    extensions jsonb,
    enabled boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    risk_classes jsonb,
    CONSTRAINT ck_agent_card_capabilities_risk_classes CHECK (((risk_classes IS NULL) OR ((jsonb_typeof(risk_classes) = 'array'::text) AND (risk_classes <@ '["destructive", "idempotent", "open_world", "read_only"]'::jsonb))))
);

CREATE TABLE IF NOT EXISTS agent_cards (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    version character varying(64) DEFAULT '1.0.0'::character varying,
    description text,
    source_url character varying(1024),
    icon_url character varying(2048),
    card_json json,
    supported_interfaces jsonb,
    extensions jsonb,
    protocol_version character varying(8) DEFAULT '0.3'::character varying,
    extended_card_json jsonb,
    tenant_limits json,
    tenant_governance json,
    signed_by character varying(255),
    signed_at timestamp with time zone,
    trust_tier character varying(32) DEFAULT 'unsigned'::character varying,
    revoked_at timestamp with time zone,
    revoked_reason text,
    enabled boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    health_status character varying(32) DEFAULT 'unknown'::character varying,
    last_health_check_at timestamp with time zone,
    health_check_error text,
    created_by character varying(255),
    updated_by character varying(255),
    signed_card_json jsonb,
    signature_kid character varying(255),
    require_signed_cards boolean,
    partner_jwks_url character varying(2048),
    serving_agent_id character varying(255),
    task_pricing jsonb,
    outcome_signing_jwks jsonb,
    trusted_fact_source boolean DEFAULT false,
    skill_settings jsonb,
    region character varying(32),
    received_card bytea,
    CONSTRAINT ck_agent_cards_one_signed_document CHECK (((received_card IS NULL) OR (signed_card_json IS NULL))),
    CONSTRAINT ck_agent_cards_outcome_signing_jwks_shape CHECK (((outcome_signing_jwks IS NULL) OR ((jsonb_typeof(outcome_signing_jwks) = 'object'::text) AND (COALESCE(jsonb_typeof((outcome_signing_jwks -> 'keys'::text)), 'none'::text) = 'array'::text) AND (NOT jsonb_path_exists(outcome_signing_jwks, '$."keys"[*]?(@.type() != "object")'::jsonpath))))),
    CONSTRAINT ck_agent_cards_skill_settings CHECK (((skill_settings IS NULL) OR (jsonb_typeof(skill_settings) = 'object'::text))),
    CONSTRAINT ck_agent_cards_task_pricing CHECK (((task_pricing IS NULL) OR (jsonb_typeof(task_pricing) = 'object'::text)))
);

CREATE TABLE IF NOT EXISTS agent_certificate_denials (
    id character varying(64),
    tenant_id character varying(255),
    agent_id character varying(255),
    x5t_s256 character(43),
    spiffe_id character varying(2048),
    not_after timestamp with time zone,
    reason character varying(500),
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_agent_certificate_denials_reason CHECK (((char_length((reason)::text) >= 1) AND (char_length((reason)::text) <= 500))),
    CONSTRAINT ck_agent_certificate_denials_spiffe_id CHECK (((spiffe_id IS NULL) OR ((spiffe_id)::text ~ '^spiffe://[a-z0-9._-]{1,255}/[^\s?#]+$'::text))),
    CONSTRAINT ck_agent_certificate_denials_x5t CHECK ((x5t_s256 ~ '^[A-Za-z0-9_-]{43}$'::text))
);

CREATE TABLE IF NOT EXISTS agent_grants (
    id character varying(255),
    tenant_id character varying(255),
    agent_id character varying(255),
    action_type character varying(16),
    target character varying(512) DEFAULT '*'::character varying,
    effect character varying(32),
    constraints jsonb,
    enabled boolean DEFAULT true,
    expires_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    revision integer DEFAULT 1,
    CONSTRAINT ck_agent_grants_action_type CHECK (((action_type)::text = ANY ((ARRAY['llm_call'::character varying, 'mcp_tool'::character varying, 'a2a_call'::character varying, 'skill_exec'::character varying, 'host_tool'::character varying])::text[]))),
    CONSTRAINT ck_agent_grants_mcp_target CHECK ((((action_type)::text <> 'mcp_tool'::text) OR ((target)::text ~ '^[^/]+/.+$'::text))),
    CONSTRAINT ck_agent_grants_revision CHECK ((revision >= 1))
);

CREATE TABLE IF NOT EXISTS agent_identities (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description text,
    owner_user_id integer,
    owner_label character varying(255),
    idp_server_id character varying(255),
    idp_subject character varying(512),
    source character varying(16) DEFAULT 'manual'::character varying,
    enabled boolean DEFAULT true,
    revoked_at timestamp with time zone,
    expires_at timestamp with time zone,
    status character varying(16) DEFAULT 'active'::character varying,
    default_deny boolean DEFAULT true,
    enforcement_mode character varying(16) DEFAULT 'enforce'::character varying,
    autonomy_level character varying(24),
    implementation_name character varying(64),
    approved_versions jsonb DEFAULT '[]'::jsonb,
    require_release boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    required_claims jsonb,
    deleted_at timestamp with time zone,
    deleted_by character varying(255),
    credential_binding character varying(16) DEFAULT 'any'::character varying,
    approved_builds jsonb DEFAULT '[]'::jsonb,
    CONSTRAINT ck_agent_identities_approved_builds CHECK (((jsonb_typeof(approved_builds) = 'array'::text) AND (jsonb_array_length(approved_builds) <= 64) AND (NOT jsonb_path_exists(approved_builds, '$[*]?(!(@ like_regex "^sha256:[0-9a-f]{64}$"))'::jsonpath)))),
    CONSTRAINT ck_agent_identities_credential_binding CHECK (((credential_binding)::text = ANY ((ARRAY['any'::character varying, 'token'::character varying, 'mtls'::character varying, 'pop'::character varying])::text[]))),
    CONSTRAINT ck_agent_identities_deleted CHECK ((((status)::text = 'deleted'::text) = (deleted_at IS NOT NULL))),
    CONSTRAINT ck_agent_identities_required_claims CHECK (((required_claims IS NULL) OR (jsonb_typeof(required_claims) = 'object'::text)))
);

CREATE TABLE IF NOT EXISTS agent_identity_approval_history (
    id character varying(64),
    tenant_id character varying(255),
    agent_id character varying(255),
    approved_versions jsonb,
    valid_from timestamp with time zone DEFAULT now(),
    valid_to timestamp with time zone,
    changed_by character varying(255),
    source character varying(32),
    approved_builds jsonb DEFAULT '[]'::jsonb,
    CONSTRAINT ck_agent_identity_approval_history_period CHECK (((valid_to IS NULL) OR (valid_to >= valid_from))),
    CONSTRAINT ck_agent_identity_approval_history_source CHECK (((source)::text = ANY ((ARRAY['declaration'::character varying, 'backfill_contract'::character varying, 'backfill_live'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS agent_implementation_releases (
    id character varying(64),
    tenant_id character varying(255),
    agent_id character varying(255),
    name character varying(64),
    version character varying(64),
    build character varying(128) DEFAULT ''::character varying,
    trust character varying(16),
    first_seen_at timestamp with time zone,
    last_seen_at timestamp with time zone,
    run_count integer DEFAULT 0,
    fingerprints jsonb DEFAULT '[]'::jsonb,
    CONSTRAINT ck_agent_implementation_releases_trust CHECK (((trust)::text = ANY ((ARRAY['verified'::character varying, 'declared'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS agent_skill_activations (
    id character varying(32),
    tenant_id character varying(255),
    root_task_id character varying(255),
    principal_ref character varying(512),
    group_id character varying(255),
    skill_id character varying(255),
    skill_name character varying(64),
    skill_version character varying(50),
    content_hash character varying(64),
    parent_id character varying(32),
    depth integer,
    origin character varying(24),
    issued_at timestamp with time zone,
    expires_at timestamp with time zone,
    closed_at timestamp with time zone,
    close_reason character varying(16),
    revoked_seen_at timestamp with time zone,
    CONSTRAINT ck_agent_skill_activations_close_reason CHECK (((close_reason IS NULL) OR ((close_reason)::text = ANY ((ARRAY['closed'::character varying, 'run_ended'::character varying, 'expired'::character varying, 'cascade'::character varying])::text[])))),
    CONSTRAINT ck_agent_skill_activations_closed CHECK (((closed_at IS NULL) = (close_reason IS NULL))),
    CONSTRAINT ck_agent_skill_activations_depth CHECK (((depth >= 1) AND (depth <= 8))),
    CONSTRAINT ck_agent_skill_activations_origin CHECK (((origin)::text = ANY ((ARRAY['mcp_load'::character varying, 'mcp_skill_entry'::character varying, 'rest'::character varying, 'a2a'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS agent_skill_active_versions (
    tenant_id character varying(255),
    skill_name character varying(255),
    agent_skill_id character varying(255),
    selected_by character varying(255),
    selected_at timestamp with time zone,
    reason text
);

CREATE TABLE IF NOT EXISTS agent_skill_admission_exceptions (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    content_hash character varying(64),
    scanner_id character varying(64),
    kind character varying(32),
    reason text,
    expires_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    revoke_reason text,
    CONSTRAINT ck_skill_admission_exception_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_skill_admission_exception_expiry CHECK ((expires_at > created_at)),
    CONSTRAINT ck_skill_admission_exception_kind CHECK (((kind)::text = ANY ((ARRAY['findings'::character varying, 'scanner_failure'::character varying, 'commands_on_load'::character varying, 'preapproved_shells'::character varying])::text[]))),
    CONSTRAINT ck_skill_admission_exception_reason CHECK ((length(TRIM(BOTH FROM reason)) > 0)),
    CONSTRAINT ck_skill_admission_exception_subject CHECK ((((scanner_id)::text = 'brutor-content-check'::text) = ((kind)::text = ANY ((ARRAY['commands_on_load'::character varying, 'preapproved_shells'::character varying])::text[]))))
);

CREATE TABLE IF NOT EXISTS agent_skill_admission_policies (
    id character varying(255),
    tenant_id character varying(255),
    version integer,
    policy json,
    reason text,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_skill_admission_policy_version CHECK ((version >= 1))
);

CREATE TABLE IF NOT EXISTS agent_skill_assets (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    asset_type assettype,
    filename character varying(255),
    description text,
    content text,
    content_hash character varying(64),
    mime_type character varying(100),
    size_bytes integer,
    encoding character varying(20),
    vars_schema json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_agent_skill_assets_encoding CHECK ((((encoding)::text = ANY ((ARRAY['utf-8'::character varying, 'base64'::character varying])::text[])) AND (((encoding)::text <> 'base64'::text) OR brutor_skill_base64_canonical(content))))
);

CREATE TABLE IF NOT EXISTS agent_skill_blocks (
    id character varying(255),
    tenant_id character varying(255),
    kind character varying(16),
    value character varying(1024),
    bundle_digest character varying(71),
    reason text,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    lifted_by character varying(255),
    lifted_at timestamp with time zone,
    lift_reason text,
    original_digest character varying(71),
    CONSTRAINT ck_agent_skill_blocks_bundle_digest CHECK (((bundle_digest IS NULL) OR (((kind)::text = 'content_hash'::text) AND ((bundle_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_agent_skill_blocks_kind CHECK (((kind)::text = ANY ((ARRAY['content_hash'::character varying, 'repository'::character varying])::text[]))),
    CONSTRAINT ck_agent_skill_blocks_lifted CHECK ((((lifted_at IS NULL) = (lifted_by IS NULL)) AND ((lifted_at IS NULL) = (lift_reason IS NULL)))),
    CONSTRAINT ck_agent_skill_blocks_original_digest CHECK (((original_digest IS NULL) OR (((kind)::text = 'content_hash'::text) AND ((original_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_agent_skill_blocks_reason CHECK (((TRIM(BOTH FROM reason) <> ''::text) AND ((lift_reason IS NULL) OR (TRIM(BOTH FROM lift_reason) <> ''::text)))),
    CONSTRAINT ck_agent_skill_blocks_value CHECK ( CASE kind WHEN 'content_hash'::text THEN ((value)::text ~ '^[0-9a-f]{64}$'::text) ELSE (((value)::text = lower((value)::text)) AND ((value)::text ~ '^[^/[:space:]]+(/[^/[:space:]]+)+$'::text)) END)
);

CREATE TABLE IF NOT EXISTS agent_skill_dependencies (
    id character varying(255),
    tenant_id character varying(255),
    parent_skill_id character varying(255),
    dependency_skill_id character varying(255),
    dependency_type dependencytype,
    execution_order integer,
    condition json,
    description character varying(500),
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS agent_skill_dependency_inventories (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    content_hash character varying(64),
    format_version integer,
    publisher_trust character varying(16),
    signature_files json,
    complete boolean,
    truncated boolean,
    manifests json,
    dependency_count integer,
    unpinned_count integer,
    unhashed_count integer,
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_skill_dependency_inventory_counts CHECK (((dependency_count >= 0) AND (unpinned_count >= 0) AND (unhashed_count >= 0) AND (unpinned_count <= dependency_count) AND (unhashed_count <= dependency_count))),
    CONSTRAINT ck_skill_dependency_inventory_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_skill_dependency_inventory_trust CHECK (((publisher_trust)::text = ANY ((ARRAY['verified'::character varying, 'unsigned'::character varying, 'unknown'::character varying, 'invalid'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS agent_skill_distribution_clearances (
    skill_id character varying(255),
    tenant_id character varying(255),
    content_hash character varying(64),
    admitted boolean,
    policy_version integer,
    scanner_versions json,
    refused json DEFAULT '[]'::json,
    decided_at timestamp with time zone DEFAULT now(),
    valid_until timestamp with time zone,
    decided_by character varying(255),
    CONSTRAINT ck_skill_clearance_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text))
);

CREATE TABLE IF NOT EXISTS agent_skill_executions (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    group_id character varying(255),
    user_id integer,
    skill_name character varying(64),
    skill_version character varying(50),
    group_name character varying(255),
    username character varying(255),
    request_id character varying(255),
    correlation_id character varying(255),
    parent_execution_id character varying(255),
    execution_status executionstatus,
    started_at timestamp with time zone DEFAULT now(),
    running_at timestamp with time zone,
    completed_at timestamp with time zone,
    duration_ms integer,
    mcp_servers_used json,
    llm_models_used json,
    total_tokens integer,
    total_mcp_calls integer,
    estimated_cost_usd double precision,
    approval_status approvalstatus,
    approved_by character varying(255),
    approved_at timestamp with time zone,
    approval_notes text,
    approval_expires_at timestamp with time zone,
    error_type character varying(100),
    error_message text,
    error_details json,
    execution_context json,
    created_at timestamp with time zone DEFAULT now(),
    skill_content_hash character varying(64),
    principal_ref character varying(512),
    root_task_id character varying(255)
);

CREATE TABLE IF NOT EXISTS agent_skill_inventory_dependencies (
    id character varying(255),
    inventory_id character varying(255),
    tenant_id character varying(255),
    "position" integer,
    ecosystem character varying(16),
    name character varying(214),
    version_spec character varying(128),
    source_kind character varying(16),
    pinned boolean,
    hashed boolean,
    locked_by character varying(1024),
    effectively_pinned boolean,
    effectively_hashed boolean,
    scope character varying(16),
    lockfile boolean,
    source_file character varying(1024),
    line integer,
    CONSTRAINT ck_skill_inventory_dependency_ecosystem CHECK (((ecosystem)::text = ANY ((ARRAY['pypi'::character varying, 'npm'::character varying])::text[]))),
    CONSTRAINT ck_skill_inventory_dependency_no_url CHECK ((((source_kind)::text = 'registry'::text) OR (version_spec IS NULL))),
    CONSTRAINT ck_skill_inventory_dependency_scope CHECK (((scope)::text = ANY ((ARRAY['runtime'::character varying, 'optional'::character varying, 'dev'::character varying, 'build'::character varying, 'peer'::character varying])::text[]))),
    CONSTRAINT ck_skill_inventory_dependency_source_kind CHECK (((source_kind)::text = ANY ((ARRAY['registry'::character varying, 'vcs'::character varying, 'url'::character varying, 'path'::character varying, 'workspace'::character varying, 'alias'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS agent_skill_rescan_results (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    evidence_id character varying(255),
    content_hash character varying(64),
    scanner_id character varying(64),
    outcome character varying(16),
    action character varying(16),
    policy_version integer,
    created_at timestamp with time zone,
    CONSTRAINT ck_skill_rescan_result_action CHECK (((action)::text = ANY ((ARRAY['none'::character varying, 'alerted'::character varying, 'switched_off'::character varying])::text[]))),
    CONSTRAINT ck_skill_rescan_result_outcome CHECK (((outcome)::text = ANY ((ARRAY['passed'::character varying, 'findings'::character varying, 'failed'::character varying, 'not_required'::character varying, 'superseded'::character varying])::text[]))),
    CONSTRAINT ck_skill_rescan_result_switched_off CHECK ((((action)::text <> 'switched_off'::text) OR ((outcome)::text = 'findings'::text)))
);

CREATE TABLE IF NOT EXISTS agent_skill_resources (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    resource_type skillresourcetype,
    filename character varying(255),
    content text,
    content_hash character varying(64),
    mime_type character varying(100),
    size_bytes integer,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_skill_scan_evidence (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    content_hash character varying(64),
    scanner_id character varying(64),
    scanner_version character varying(64),
    rules_digest character varying(64),
    policy_fingerprint character varying(64),
    status character varying(16),
    error_code character varying(64),
    max_severity character varying(16),
    findings_count integer,
    findings json,
    findings_truncated boolean,
    analyzers json,
    trigger character varying(16),
    requested_by character varying(255),
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    duration_ms integer,
    incomplete_reasons json DEFAULT '[]'::json,
    scan_request_id character varying(255),
    CONSTRAINT ck_skill_scan_evidence_analysis_identified CHECK ((((status)::text <> ALL ((ARRAY['clean'::character varying, 'findings'::character varying, 'incomplete'::character varying])::text[])) OR ((scanner_version IS NOT NULL) AND (rules_digest IS NOT NULL)))),
    CONSTRAINT ck_skill_scan_evidence_clean_has_none CHECK ((((status)::text <> 'clean'::text) OR (findings_count = 0))),
    CONSTRAINT ck_skill_scan_evidence_digests CHECK ((((content_hash)::text ~ '^[0-9a-f]{64}$'::text) AND ((rules_digest IS NULL) OR ((rules_digest)::text ~ '^[0-9a-f]{64}$'::text)) AND ((policy_fingerprint IS NULL) OR ((policy_fingerprint)::text ~ '^[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_skill_scan_evidence_findings_count CHECK ((findings_count >= 0)),
    CONSTRAINT ck_skill_scan_evidence_findings_has_some CHECK ((((status)::text <> 'findings'::text) OR (findings_count > 0))),
    CONSTRAINT ck_skill_scan_evidence_incomplete_reasons CHECK (((json_typeof(incomplete_reasons) = 'array'::text) AND (((status)::text = 'incomplete'::text) OR (json_array_length(incomplete_reasons) = 0)))),
    CONSTRAINT ck_skill_scan_evidence_severity CHECK (((max_severity IS NULL) OR ((max_severity)::text = ANY ((ARRAY['info'::character varying, 'low'::character varying, 'medium'::character varying, 'high'::character varying, 'critical'::character varying])::text[])))),
    CONSTRAINT ck_skill_scan_evidence_status CHECK (((status)::text = ANY ((ARRAY['clean'::character varying, 'findings'::character varying, 'error'::character varying, 'timeout'::character varying, 'not_run'::character varying, 'incomplete'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS agent_skill_scan_requests (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    content_hash character varying(64),
    scanner_id character varying(64),
    scanner_version character varying(64),
    status character varying(16),
    trigger character varying(16),
    requested_by character varying(255),
    attempts integer,
    lease_owner character varying(64),
    lease_expires_at timestamp with time zone,
    next_attempt_at timestamp with time zone,
    deadline_at timestamp with time zone,
    error_code character varying(64),
    created_at timestamp with time zone,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    CONSTRAINT ck_skill_scan_request_attempts CHECK ((attempts >= 0)),
    CONSTRAINT ck_skill_scan_request_completed CHECK ((((status)::text = ANY ((ARRAY['done'::character varying, 'failed'::character varying, 'timeout'::character varying])::text[])) = (completed_at IS NOT NULL))),
    CONSTRAINT ck_skill_scan_request_deadline CHECK ((deadline_at > created_at)),
    CONSTRAINT ck_skill_scan_request_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_skill_scan_request_lease CHECK ((((status)::text = 'running'::text) = ((lease_owner IS NOT NULL) AND (lease_expires_at IS NOT NULL)))),
    CONSTRAINT ck_skill_scan_request_status CHECK (((status)::text = ANY ((ARRAY['queued'::character varying, 'running'::character varying, 'done'::character varying, 'failed'::character varying, 'timeout'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS agent_skill_scripts (
    id character varying(255),
    tenant_id character varying(255),
    skill_id character varying(255),
    filename character varying(255),
    description text,
    script_content text,
    script_hash character varying(64),
    language scriptlanguage,
    execution_mode scriptexecutionmode,
    args_schema json,
    approved_by character varying(255),
    approved_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_asset_factsheets (
    id character varying(255),
    tenant_id character varying(255),
    asset_id character varying(255),
    period_hours integer,
    snapshot_json jsonb,
    trigger character varying(32),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_assets (
    id character varying(255),
    tenant_id character varying(255),
    asset_kind character varying(32),
    ref_id character varying(255),
    display_name character varying(255),
    icon_url character varying(1024),
    source_enabled boolean,
    observed boolean,
    owner character varying(255),
    lifecycle_stage character varying(32) DEFAULT 'active'::character varying,
    risk_tier character varying(32),
    intended_use text,
    gpai_classification character varying(24),
    operated_by character varying(16),
    enforcement_mode character varying(16) DEFAULT 'off'::character varying,
    tags jsonb,
    status character varying(32) DEFAULT 'ok'::character varying,
    source character varying(16) DEFAULT 'discovered'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_system_assurance_reports (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    period_hours integer,
    report_json jsonb,
    health_state character varying(16),
    contract_version integer,
    contract_hash character varying(80),
    trigger character varying(24) DEFAULT 'manual'::character varying,
    captured_by character varying(255),
    signature_json jsonb,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_system_baseline_epochs (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    metric_key character varying(64),
    basis character varying(16) DEFAULT 'runs'::character varying,
    caller_system_id character varying(255) DEFAULT 'all'::character varying,
    bucket character varying(128) DEFAULT 'all'::character varying,
    starts_at timestamp with time zone,
    kind character varying(32),
    drift_event_id character varying(64),
    measurement_change_id character varying(64),
    reason text,
    declared_by character varying(255),
    declared_at timestamp with time zone DEFAULT now(),
    record_id character varying(64),
    sealed_at timestamp with time zone,
    CONSTRAINT ck_ai_system_baseline_epochs_basis CHECK (((basis)::text = ANY ((ARRAY['runs'::character varying, 'segments'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_baseline_epochs_kind CHECK (((kind)::text = ANY ((ARRAY['accepted_change'::character varying, 'false_positive'::character varying, 'measurement_change'::character varying, 'catalogue_change'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS ai_system_baselines (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    metric_key character varying(64),
    bucket character varying(128) DEFAULT 'all'::character varying,
    actor_id character varying(255) DEFAULT 'all'::character varying,
    basis character varying(16) DEFAULT 'runs'::character varying,
    caller_system_id character varying(255) DEFAULT 'all'::character varying,
    median double precision,
    mad double precision,
    p50 double precision,
    p90 double precision,
    p99 double precision,
    distribution jsonb,
    sample_count integer DEFAULT 0,
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    state character varying(16) DEFAULT 'learning'::character varying,
    computed_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_ai_system_baselines_basis CHECK (((basis)::text = ANY ((ARRAY['runs'::character varying, 'segments'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS ai_system_change_previews (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    note text,
    changes jsonb,
    base_closure jsonb,
    base_hash character varying(80),
    draft_closure jsonb,
    draft_hash character varying(80),
    diff_summary jsonb,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    applied_at timestamp with time zone,
    applied_by character varying(255),
    CONSTRAINT ck_change_previews_expiry CHECK ((expires_at > created_at))
);

CREATE TABLE IF NOT EXISTS ai_system_compliance_profiles (
    ai_system_id character varying(255),
    tenant_id character varying(255),
    core jsonb DEFAULT '{}'::jsonb,
    frameworks jsonb DEFAULT '{}'::jsonb,
    declaration_record_id character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255)
);

CREATE TABLE IF NOT EXISTS ai_system_contracts (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    version integer,
    contract_hash character varying(80),
    resolved_closure jsonb,
    status character varying(16) DEFAULT 'draft'::character varying,
    diff_from_version integer,
    diff_summary jsonb,
    lifecycle_stage_at_promotion character varying(32),
    dry_run_summary jsonb,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    approved_by character varying(255),
    approved_at timestamp with time zone,
    promoted_at timestamp with time zone,
    rejection_reason text,
    created_by_principal character varying(32),
    created_by_id character varying(64),
    approved_by_principal character varying(32),
    approved_by_id character varying(64),
    self_approved boolean DEFAULT false
);

CREATE TABLE IF NOT EXISTS ai_system_data_scopes (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    mode character varying(8) DEFAULT 'audit'::character varying,
    on_unbound character varying(8) DEFAULT 'deny'::character varying,
    keys jsonb DEFAULT '[]'::jsonb,
    rules jsonb DEFAULT '[]'::jsonb,
    unscoped_tools jsonb DEFAULT '[]'::jsonb,
    version integer DEFAULT 1,
    updated_at timestamp with time zone DEFAULT now(),
    updated_by character varying(255),
    CONSTRAINT ck_data_scope_mcp_names CHECK (((NOT jsonb_path_exists(rules, '$[*]."tool"?(!(@ like_regex "^(skill|a2a|model):.|^[^/*?:\\s[:cntrl:]]+/[^/*?:\\s[:cntrl:]]+$"))'::jsonpath)) AND (NOT jsonb_path_exists(unscoped_tools, '$[*]?(!(@ like_regex "^(skill|a2a|model):.|^[^/*?:\\s[:cntrl:]]+/[^/*?:\\s[:cntrl:]]+$"))'::jsonpath)))),
    CONSTRAINT ck_data_scope_mode CHECK (((mode)::text = ANY ((ARRAY['off'::character varying, 'audit'::character varying, 'enforce'::character varying])::text[]))),
    CONSTRAINT ck_data_scope_on_unbound CHECK (((on_unbound)::text = ANY ((ARRAY['deny'::character varying, 'allow'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS ai_system_dependencies (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    role character varying(32),
    depends_on_system_id character varying(255),
    agent_card_id character varying(255),
    criticality character varying(16) DEFAULT 'critical'::character varying,
    fallback text,
    contributes_to_decision boolean DEFAULT true,
    separability_rationale text,
    separability_record_id character varying(64),
    separability_sealed_at timestamp with time zone,
    contract_pin character varying(64),
    supplier_legal_entity character varying(255),
    assumptions jsonb DEFAULT '{}'::jsonb,
    expected_outcomes jsonb,
    declared_by character varying(255),
    declared_at timestamp with time zone DEFAULT now(),
    updated_by character varying(255),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_ai_system_dependencies_criticality CHECK (((criticality)::text = ANY ((ARRAY['critical'::character varying, 'degradable'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_dependencies_no_self_edge CHECK (((ai_system_id)::text <> (depends_on_system_id)::text)),
    CONSTRAINT ck_ai_system_dependencies_role CHECK (((role)::text = ANY ((ARRAY['shared_service'::character varying, 'external'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS ai_system_drift_events (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    actor_id character varying(255),
    basis character varying(16) DEFAULT 'runs'::character varying,
    caller_system_id character varying(255),
    drift_class character varying(24),
    metric_key character varying(64),
    detected_at timestamp with time zone DEFAULT now(),
    change_point_at timestamp with time zone,
    baseline_value double precision,
    observed_value double precision,
    effect_size double precision,
    direction character varying(8),
    severity character varying(16) DEFAULT 'medium'::character varying,
    attributed_cause character varying(32) DEFAULT 'unexplained'::character varying,
    cause_confidence double precision,
    cause_evidence jsonb,
    correlated_metrics jsonb,
    response_taken jsonb,
    system_alert_id character varying(64),
    status character varying(16) DEFAULT 'active'::character varying,
    resolution_note text,
    resolved_by character varying(255),
    resolved_at timestamp with time zone,
    resolution_kind character varying(32),
    CONSTRAINT ck_ai_system_drift_events_basis CHECK (((basis)::text = ANY ((ARRAY['runs'::character varying, 'segments'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_drift_events_open_no_kind CHECK ((((status)::text <> ALL ((ARRAY['active'::character varying, 'acknowledged'::character varying])::text[])) OR (resolution_kind IS NULL))),
    CONSTRAINT ck_ai_system_drift_events_resolution_kind CHECK (((resolution_kind IS NULL) OR ((resolution_kind)::text = ANY ((ARRAY['accepted_change'::character varying, 'cause_fixed'::character varying, 'false_positive'::character varying, 'auto_cleared'::character varying])::text[]))))
);

CREATE TABLE IF NOT EXISTS ai_system_evidence (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    kind character varying(40),
    title character varying(500),
    notes text,
    uri text,
    sha256 character varying(64),
    assessor character varying(255),
    independent boolean,
    produced_at timestamp with time zone,
    valid_until timestamp with time zone,
    dependency_id character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255)
);

CREATE TABLE IF NOT EXISTS ai_system_gate_exceptions (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    requirement character varying(64),
    granted_level character varying(16),
    justification text,
    granted_by character varying(255),
    granted_by_id character varying(255),
    granted_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    reminded_at timestamp with time zone,
    CONSTRAINT ck_gate_exceptions_justification CHECK (((char_length(justification) >= 20) AND (char_length(justification) <= 4000))),
    CONSTRAINT ck_gate_exceptions_level CHECK (((granted_level)::text = 'bound_key'::text)),
    CONSTRAINT ck_gate_exceptions_requirement CHECK (((requirement)::text = 'workload_identity_enforced'::text)),
    CONSTRAINT ck_gate_exceptions_window CHECK (((expires_at > granted_at) AND (expires_at <= (granted_at + '180 days'::interval))))
);

CREATE TABLE IF NOT EXISTS ai_system_health (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    health_state character varying(16) DEFAULT 'unknown'::character varying,
    health_score double precision,
    liveness_score double precision,
    behaviour_score double precision,
    reliability_score double precision,
    cost_score double precision,
    conformance_score double precision,
    oversight_score double precision,
    review_score double precision,
    chain_integrity_pct double precision,
    baseline_state character varying(16),
    verdict_status character varying(32),
    t_class character varying(12),
    k_median double precision,
    a_max integer,
    runs_24h integer DEFAULT 0,
    last_run_at timestamp with time zone,
    open_drift_events integer DEFAULT 0,
    reasons jsonb,
    dependency_cap jsonb,
    recent_runs jsonb,
    computed_at timestamp with time zone DEFAULT now(),
    delegate_basis_score double precision,
    CONSTRAINT ck_ai_system_health_delegate_basis_score CHECK (((delegate_basis_score IS NULL) OR ((delegate_basis_score >= (0)::double precision) AND (delegate_basis_score <= (1)::double precision))))
);

CREATE TABLE IF NOT EXISTS ai_system_incident_window_findings (
    incident_window_id character varying(64),
    drift_event_id character varying(64),
    tenant_id character varying(255),
    role character varying(16),
    attached_by character varying(255),
    attached_at timestamp with time zone DEFAULT now(),
    record_id character varying(64),
    sealed_at timestamp with time zone,
    CONSTRAINT ck_ai_system_incident_window_findings_role CHECK (((role)::text = ANY ((ARRAY['declared'::character varying, 'attached'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS ai_system_incident_windows (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    resource_type character varying(32),
    resource_id character varying(255),
    starts_at timestamp with time zone,
    ends_at timestamp with time zone,
    cause_category character varying(32),
    reason text,
    drift_event_id character varying(64),
    declared_by character varying(255),
    declared_at timestamp with time zone DEFAULT now(),
    updated_by character varying(255),
    updated_at timestamp with time zone,
    record_id character varying(64),
    sealed_at timestamp with time zone,
    CONSTRAINT ck_ai_system_incident_windows_bounds CHECK ((ends_at > starts_at)),
    CONSTRAINT ck_ai_system_incident_windows_cause CHECK (((cause_category)::text = ANY ((ARRAY['provider_outage'::character varying, 'platform_incident'::character varying, 'maintenance'::character varying, 'other'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_incident_windows_resource CHECK (((resource_type IS NULL) = (resource_id IS NULL))),
    CONSTRAINT ck_ai_system_incident_windows_resource_type CHECK (((resource_type IS NULL) OR ((resource_type)::text = ANY ((ARRAY['model'::character varying, 'provider'::character varying, 'mcp_server'::character varying, 'skill'::character varying, 'knowledge_base'::character varying, 'agent'::character varying])::text[]))))
);

CREATE TABLE IF NOT EXISTS ai_system_lifecycle_events (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    event_type character varying(32) DEFAULT 'stage_transition'::character varying,
    from_stage character varying(32),
    to_stage character varying(32),
    subject_id character varying(64),
    details jsonb,
    approved_by character varying(255),
    recorded_by character varying(255),
    recorded_by_id character varying(255),
    successor_system_id character varying(255),
    no_successor boolean DEFAULT false,
    note text,
    created_at timestamp with time zone,
    CONSTRAINT ck_ai_system_lifecycle_events_stage CHECK ((((event_type)::text <> 'stage_transition'::text) OR (to_stage IS NOT NULL))),
    CONSTRAINT ck_ai_system_lifecycle_events_type CHECK (((event_type)::text = ANY ((ARRAY['stage_transition'::character varying, 'agent.new_release'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS ai_system_liveness_expectations (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    mode character varying(16) DEFAULT 'on_demand'::character varying,
    expected_min_runs integer DEFAULT 1,
    window_seconds integer DEFAULT 3600,
    grace_seconds integer DEFAULT 300,
    enabled boolean DEFAULT true,
    max_quiet_processed_seconds integer,
    learned_from_runs integer,
    learned_median_gap_seconds integer,
    learned_p95_gap_seconds integer,
    learned_at timestamp with time zone,
    accepted_from_learned boolean DEFAULT false,
    last_seen_run_at timestamp with time zone,
    last_checked_at timestamp with time zone,
    last_alert_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_system_reach_rules (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    scope_key character varying(64),
    group_by character varying(72),
    window_hours integer DEFAULT 24,
    max_distinct integer,
    severity character varying(8) DEFAULT 'high'::character varying,
    enabled boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    CONSTRAINT ck_reach_max CHECK ((max_distinct >= 1)),
    CONSTRAINT ck_reach_severity CHECK (((severity)::text = ANY ((ARRAY['low'::character varying, 'medium'::character varying, 'high'::character varying, 'critical'::character varying])::text[]))),
    CONSTRAINT ck_reach_window CHECK (((window_hours >= 1) AND (window_hours <= 720)))
);

CREATE TABLE IF NOT EXISTS ai_system_record_access (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    root_task_id character varying(255),
    correlation_id character varying(255),
    tool character varying(255),
    scope_key character varying(64),
    record_ref character varying(64),
    verdict character varying(20),
    mode character varying(8),
    subject_id character varying(255),
    api_key_id character varying(255),
    agent_id character varying(255),
    accessed_at timestamp with time zone DEFAULT now(),
    record_ref_kid character varying(16),
    record_refs jsonb,
    CONSTRAINT ck_record_access_refs CHECK ((((record_ref IS NULL) AND (record_ref_kid IS NULL) AND (record_refs IS NULL)) OR COALESCE((((record_ref)::text ~ '^[0-9a-f]{64}$'::text) AND ((record_ref_kid)::text ~ '^[a-z][a-z0-9-]{2,15}$'::text) AND (jsonb_typeof(record_refs) = 'object'::text) AND ((record_refs ->> (record_ref_kid)::text) = (record_ref)::text)), false)))
);

CREATE TABLE IF NOT EXISTS ai_system_replay_cases (
    id character varying(64),
    tenant_id character varying(255),
    suite_id character varying(64),
    source_run_id character varying(64),
    source_root_task_id character varying(255),
    recorded_request jsonb,
    recorded_trajectory jsonb,
    recorded_terminal_state character varying(32),
    recorded_action_count integer,
    recorded_tool_signature character varying(512),
    stratum character varying(64),
    side_effect_policy character varying(16) DEFAULT 'mock'::character varying,
    criticality character varying(16) DEFAULT 'normal'::character varying,
    enabled boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    recorded_at timestamp with time zone DEFAULT now(),
    request_body_pruned_at timestamp with time zone,
    subject_gateway_user_id character varying(255),
    subject_idp_user_id character varying(255),
    subject_id character varying(255),
    subject_email_sha256 character varying(64)
);

CREATE TABLE IF NOT EXISTS ai_system_replay_runs (
    id character varying(64),
    tenant_id character varying(255),
    suite_id character varying(64),
    ai_system_id character varying(255),
    contract_id character varying(64),
    status character varying(16) DEFAULT 'running'::character varying,
    triggered_by character varying(24) DEFAULT 'manual'::character varying,
    triggered_by_actor character varying(255),
    started_at timestamp with time zone DEFAULT now(),
    finished_at timestamp with time zone,
    total_cases integer DEFAULT 0,
    matched integer DEFAULT 0,
    policy_changed integer DEFAULT 0,
    outcome_changed integer DEFAULT 0,
    failed integer DEFAULT 0,
    skipped integer DEFAULT 0,
    pass_rate double precision,
    critical_outcome_changed integer DEFAULT 0,
    case_results jsonb,
    error_message text,
    preview_id character varying(64),
    preview_side character varying(8),
    CONSTRAINT ck_replay_runs_one_closure CHECK ((((contract_id IS NOT NULL) AND (preview_id IS NULL) AND (preview_side IS NULL)) OR ((contract_id IS NULL) AND (preview_id IS NOT NULL) AND (preview_side IS NOT NULL) AND ((preview_side)::text = ANY ((ARRAY['base'::character varying, 'draft'::character varying])::text[])))))
);

CREATE TABLE IF NOT EXISTS ai_system_replay_suites (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    name character varying(255),
    description text,
    pass_threshold double precision DEFAULT '0.9'::double precision,
    sampling_strategy character varying(16) DEFAULT 'stratified'::character varying,
    target_case_count integer DEFAULT 30,
    replayable boolean DEFAULT true,
    not_replayable_reason text,
    enabled boolean DEFAULT true,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    cases_removed integer DEFAULT 0,
    stale_since timestamp with time zone,
    stale_reason text,
    case_set_accepted_at timestamp with time zone,
    case_set_accepted_by character varying(255)
);

CREATE TABLE IF NOT EXISTS ai_system_response_policies (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    name character varying(255),
    description text,
    enabled boolean DEFAULT true,
    signal_kind character varying(16) DEFAULT 'drift'::character varying,
    drift_class character varying(24),
    severity_at_least character varying(16) DEFAULT 'high'::character varying,
    actions jsonb,
    allow_suspend boolean DEFAULT false,
    require_human_to_restore boolean DEFAULT true,
    response_cooldown_seconds integer DEFAULT 3600,
    last_fired_at timestamp with time zone,
    last_fired_drift_event_id character varying(64),
    fire_count integer DEFAULT 0,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_system_run_feedback (
    id character varying(64),
    tenant_id character varying(255),
    root_task_id character varying(255),
    user_id character varying(255),
    score smallint,
    comment text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_system_run_scopes (
    id character varying(64),
    tenant_id character varying(255),
    root_task_id character varying(255),
    scope_key character varying(64),
    scope_values jsonb,
    source character varying(16) DEFAULT 'declared'::character varying,
    declared_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ai_system_run_segments (
    id character varying(64),
    run_id character varying(64),
    tenant_id character varying(255),
    root_task_id character varying(255),
    root_system_id character varying(255),
    segment_system_id character varying(255),
    caller_system_id character varying(255),
    min_depth smallint DEFAULT '0'::smallint,
    first_action_at timestamp with time zone,
    last_action_at timestamp with time zone,
    active_ms integer DEFAULT 0,
    action_count integer DEFAULT 0,
    llm_call_count integer DEFAULT 0,
    tool_call_count integer DEFAULT 0,
    error_count integer DEFAULT 0,
    tool_error_count integer DEFAULT 0,
    guardrail_block_count integer DEFAULT 0,
    policy_denial_count integer DEFAULT 0,
    approval_request_count integer DEFAULT 0,
    total_tokens bigint DEFAULT '0'::bigint,
    cost_usd numeric(18,8) DEFAULT '0'::numeric,
    models_used jsonb DEFAULT '{}'::jsonb,
    tool_set_signature character varying(64),
    caller_agent_id character varying(255),
    a2a_task_state character varying(32),
    outcome character varying(16),
    outcome_id character varying(128),
    outcome_conformance character varying(16),
    error_cause character varying(32),
    held_approval_request_id character varying(64),
    agent_impl_name character varying(64),
    agent_impl_version character varying(64),
    agent_impl_build character varying(128),
    agent_impl_trust character varying(16),
    delegate_agent_id character varying(255),
    contract_id character varying(64),
    contract_hash character varying(80),
    created_at timestamp with time zone DEFAULT now(),
    tool_cost_usd numeric(18,8) DEFAULT '0'::numeric,
    unpriced_tool_call_count integer DEFAULT 0,
    unpriced_by_kind jsonb DEFAULT '{}'::jsonb,
    outcome_basis jsonb,
    outcome_basis_conformance character varying(16),
    CONSTRAINT ck_ai_system_run_segments_agent_impl_trust CHECK (((agent_impl_trust)::text = ANY ((ARRAY['verified'::character varying, 'declared'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_run_segments_outcome CHECK (((outcome)::text = ANY ((ARRAY['answered'::character varying, 'failed'::character varying, 'rejected'::character varying, 'timed_out'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_run_segments_outcome_basis_conformance CHECK (((outcome_basis_conformance IS NULL) OR ((outcome_basis_conformance)::text = ANY ((ARRAY['none'::character varying, 'ok'::character varying, 'capped'::character varying, 'missing'::character varying, 'invalid'::character varying])::text[])))),
    CONSTRAINT ck_ai_system_run_segments_outcome_basis_object CHECK (((outcome_basis IS NULL) OR (jsonb_typeof(outcome_basis) = 'object'::text))),
    CONSTRAINT ck_ai_system_run_segments_outcome_basis_sealed_form CHECK (((outcome_basis IS NULL) OR ((NOT (outcome_basis ? 'raw'::text)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]."id"'::jsonpath)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]?((!(exists (@."id_hmac")) || @."id_hmac".type() != "string") || !(@."id_hmac" like_regex "^rid1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$"))'::jsonpath)) AND ((NOT (outcome_basis ? 'raw_hmac'::text)) OR ((outcome_basis ->> 'raw_hmac'::text) ~ '^rraw1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$'::text)) AND ((NOT (outcome_basis ? 'basis_signature'::text)) OR ((jsonb_typeof((outcome_basis -> 'basis_signature'::text)) = 'object'::text) AND (NOT jsonb_path_exists(outcome_basis, '$."basis_signature"?(((((exists (@.keyvalue()?(!(@."key" == "verdict" || @."key" == "kid"))) || !(exists (@."verdict"))) || @."verdict".type() != "string") || !((@."verdict" == "verified" || @."verdict" == "invalid") || @."verdict" == "absent")) || exists (@."kid") && ((@."kid".type() != "string" || !(@."kid" like_regex "^[A-Za-z0-9._-]{1,64}$")) || @."verdict" == "absent")) || @."verdict" == "verified" && !(exists (@."kid")))'::jsonpath)))) AND (NOT jsonb_path_exists(outcome_basis, '$.keyvalue()?(!((((((((((@."key" == "carrier" || @."key" == "received_at") || @."key" == "basis_signature") || @."key" == "raw_hmac") || @."key" == "problem") || @."key" == "records") || @."key" == "as_of") || @."key" == "ruleset") || @."key" == "expires") || @."key" == "expires_effective") || @."key" == "missing"))'::jsonpath)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]?(@.type() != "object" || exists (@.keyvalue()?(!((@."key" == "kind" || @."key" == "id_hmac") || @."key" == "version"))))'::jsonpath))))),
    CONSTRAINT ck_ai_system_run_segments_unpriced_by_kind CHECK ((jsonb_typeof(unpriced_by_kind) = 'object'::text))
);

CREATE TABLE IF NOT EXISTS ai_system_runs (
    id character varying(64),
    tenant_id character varying(255),
    root_task_id character varying(255),
    ai_system_id character varying(255),
    resource_group_id character varying(255),
    via_system_ids jsonb,
    system_kind character varying(24),
    actor_type character varying(24),
    actor_id character varying(255),
    agent_id character varying(255),
    subject_id character varying(255),
    subject_kind character varying(16),
    ai_asset_id character varying(255),
    contract_id character varying(64),
    contract_hash character varying(80),
    trace_root_kind character varying(32),
    started_at timestamp with time zone,
    ended_at timestamp with time zone,
    duration_ms integer,
    awaiting_human_ms integer DEFAULT 0,
    active_duration_ms integer DEFAULT 0,
    terminal_state character varying(24),
    finalized_by character varying(16),
    action_count integer DEFAULT 0,
    llm_call_count integer DEFAULT 0,
    tool_call_count integer DEFAULT 0,
    skill_call_count integer DEFAULT 0,
    a2a_call_count integer DEFAULT 0,
    turn_count integer DEFAULT 0,
    turn_attribution character varying(16) DEFAULT 'inferred'::character varying,
    step_count integer DEFAULT 0,
    max_delegation_depth integer DEFAULT 0,
    distinct_tools integer DEFAULT 0,
    tools_used jsonb,
    scope_declared boolean,
    records_touched integer,
    scope_violation_count integer,
    scope_unbound_count integer,
    tool_signature character varying(64),
    tool_set_signature character varying(64),
    total_tokens integer DEFAULT 0,
    prompt_tokens integer DEFAULT 0,
    completion_tokens integer DEFAULT 0,
    total_cost_usd numeric(18,8) DEFAULT '0'::numeric,
    models_used jsonb,
    cache_hit_count integer DEFAULT 0,
    tokens_saved integer DEFAULT 0,
    error_count integer DEFAULT 0,
    retry_count integer DEFAULT 0,
    fallback_count integer DEFAULT 0,
    tool_error_count integer DEFAULT 0,
    tool_error_types jsonb,
    guardrail_trip_count integer DEFAULT 0,
    guardrail_block_count integer DEFAULT 0,
    policy_denial_count integer DEFAULT 0,
    approval_request_count integer DEFAULT 0,
    input_bytes integer DEFAULT 0,
    output_bytes integer DEFAULT 0,
    first_prompt_tokens integer,
    peak_context_tokens integer,
    peak_context_utilization double precision,
    context_growth double precision,
    client_label character varying(255),
    client_user_agent_hash character varying(64),
    agent_impl_name character varying(64),
    agent_impl_version character varying(64),
    agent_impl_build character varying(128),
    agent_impl_trust character varying(16),
    rag_used boolean DEFAULT false,
    rag_chunks integer DEFAULT 0,
    prompt_fingerprint character varying(64),
    rag_collection_ids character varying(1024),
    outcome_id character varying(128),
    outcome_conformance character varying(16),
    outcome_counts_toward_baseline boolean,
    outcome_contract_version integer,
    error_cause character varying(32),
    chain_integrity character varying(24) DEFAULT 'intact'::character varying,
    reopened_count integer DEFAULT 0,
    source character varying(16) DEFAULT 'gateway'::character varying,
    feedback_score smallint,
    created_at timestamp with time zone DEFAULT now(),
    credential_assurance_min character varying(16),
    credential_mixed boolean,
    credential_refs jsonb,
    tool_cost_usd numeric(18,8) DEFAULT '0'::numeric,
    unpriced_tool_call_count integer DEFAULT 0,
    unpriced_by_kind jsonb DEFAULT '{}'::jsonb,
    source_network_count integer,
    delegate_basis_deviation_count integer DEFAULT 0,
    run_policy_denial_count integer DEFAULT 0,
    run_policy_hold_count integer DEFAULT 0,
    run_policy_audit_hit_count integer DEFAULT 0,
    run_history_events integer DEFAULT 0,
    run_history_level smallint DEFAULT '0'::smallint,
    run_history_incomplete boolean DEFAULT false,
    implementation_fingerprints jsonb,
    CONSTRAINT ck_ai_system_runs_agent_impl_trust CHECK (((agent_impl_trust)::text = ANY ((ARRAY['verified'::character varying, 'declared'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_runs_credential_assurance_min CHECK (((credential_assurance_min IS NULL) OR ((credential_assurance_min)::text = ANY ((ARRAY['key'::character varying, 'bound_key'::character varying, 'workload'::character varying, 'workload_pop'::character varying])::text[])))),
    CONSTRAINT ck_ai_system_runs_delegate_basis_deviation_count CHECK ((delegate_basis_deviation_count >= 0)),
    CONSTRAINT ck_ai_system_runs_history_events CHECK (((run_history_events >= 0) AND (run_history_events <= 100000))),
    CONSTRAINT ck_ai_system_runs_history_level CHECK ((run_history_level = ANY (ARRAY[0, 80, 100]))),
    CONSTRAINT ck_ai_system_runs_run_policy_counts CHECK (((run_policy_denial_count >= 0) AND (run_policy_hold_count >= 0) AND (run_policy_audit_hit_count >= 0))),
    CONSTRAINT ck_ai_system_runs_unpriced_by_kind CHECK ((jsonb_typeof(unpriced_by_kind) = 'object'::text))
);

CREATE TABLE IF NOT EXISTS ai_system_runtime_hooks (
    id character varying(64),
    tenant_id character varying(255),
    group_id character varying(255),
    mode character varying(16) DEFAULT 'off'::character varying,
    declared_host_tools jsonb,
    coverage_policy jsonb,
    created_by character varying(255),
    updated_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    evaluations_per_minute integer,
    hold_principal_on_critical boolean DEFAULT true,
    CONSTRAINT ck_ai_system_runtime_hooks_coverage CHECK (((coverage_policy IS NULL) OR (jsonb_typeof(coverage_policy) = 'object'::text))),
    CONSTRAINT ck_ai_system_runtime_hooks_mode CHECK (((mode)::text = ANY ((ARRAY['off'::character varying, 'observe'::character varying, 'enforce'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_runtime_hooks_rate CHECK (((evaluations_per_minute IS NULL) OR ((evaluations_per_minute >= 1) AND (evaluations_per_minute <= 1000000)))),
    CONSTRAINT ck_ai_system_runtime_hooks_tools CHECK (((declared_host_tools IS NULL) OR (jsonb_typeof(declared_host_tools) = 'array'::text)))
);

CREATE TABLE IF NOT EXISTS api_keys (
    id character varying(255),
    tenant_id character varying(255),
    key_hash character varying(255),
    key_prefix character varying(50),
    name character varying(200),
    description text,
    scope character varying(20),
    allowed_skill_ids json,
    skill_rate_limit_daily integer,
    user_id integer,
    user_email character varying(255),
    agent_id character varying(255),
    group_id character varying(255),
    expires_at timestamp with time zone,
    enabled boolean,
    is_platform_service boolean DEFAULT false,
    revoked boolean,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    revoked_reason text,
    last_used_at timestamp with time zone,
    last_used_by_user_id integer,
    usage_count integer,
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_at timestamp with time zone DEFAULT now(),
    updated_by character varying(255),
    allowed_cidrs jsonb,
    rotated_from_id character varying(255),
    rotation_overlap_until timestamp with time zone,
    last_used_ip character varying(45),
    last_used_network character varying(64),
    CONSTRAINT ck_api_keys_allowed_cidrs CHECK (((allowed_cidrs IS NULL) OR ((jsonb_typeof(allowed_cidrs) = 'array'::text) AND ((jsonb_array_length(allowed_cidrs) >= 1) AND (jsonb_array_length(allowed_cidrs) <= 20))))),
    CONSTRAINT ck_api_keys_not_own_successor CHECK (((rotated_from_id IS NULL) OR ((rotated_from_id)::text <> (id)::text)))
);

CREATE TABLE IF NOT EXISTS argument_policies (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description character varying(1024),
    surface character varying(64),
    target character varying(255),
    argument_key character varying(255),
    analyzer character varying(32),
    analyzer_config jsonb,
    rules jsonb DEFAULT '[]'::jsonb,
    enabled boolean DEFAULT true,
    severity character varying(32) DEFAULT 'deny'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    revision integer DEFAULT 1,
    during_skill character varying(255),
    CONSTRAINT ck_argument_policies_analyzer CHECK (((analyzer)::text = ANY ((ARRAY['sql'::character varying, 'url'::character varying, 'shell'::character varying, 'path'::character varying, 'json'::character varying])::text[]))),
    CONSTRAINT ck_argument_policies_during_skill CHECK (((during_skill IS NULL) OR ((during_skill)::text ~ '^[a-z0-9*?-]{1,128}$'::text))),
    CONSTRAINT ck_argument_policies_mcp_target CHECK ((((surface)::text <> 'mcp_input'::text) OR ((target)::text ~ '^[^/]+/.+$'::text))),
    CONSTRAINT ck_argument_policies_revision CHECK ((revision >= 1)),
    CONSTRAINT ck_argument_policies_severity CHECK (((severity)::text = ANY ((ARRAY['deny'::character varying, 'warn'::character varying, 'approval_required'::character varying])::text[]))),
    CONSTRAINT ck_argument_policies_surface CHECK (((surface)::text = ANY ((ARRAY['llm_output_tool_calls'::character varying, 'mcp_input'::character varying, 'skill_input'::character varying, 'host_tool_input'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS assurance_check_results (
    id character varying(64),
    tenant_id character varying(255),
    check_id character varying(64),
    check_version integer,
    run_id character varying(64),
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    value jsonb,
    evidence jsonb DEFAULT '{}'::jsonb,
    evaluator_fingerprint character varying(64),
    backtest boolean DEFAULT false,
    tokens_used integer,
    evaluated_at timestamp with time zone DEFAULT now(),
    seal_state character varying(16),
    seal_attempts integer DEFAULT 0,
    seal_next_attempt_at timestamp with time zone,
    seal_error character varying(32),
    seal_detail character varying(300),
    CONSTRAINT ck_ckr_seal_due CHECK ( CASE WHEN ((seal_state)::text = 'pending'::text) THEN (seal_next_attempt_at IS NOT NULL) ELSE (seal_next_attempt_at IS NULL) END),
    CONSTRAINT ck_ckr_seal_state CHECK (((seal_state)::text = ANY ((ARRAY['sealed'::character varying, 'pending'::character varying, 'exhausted'::character varying, 'refused'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS assurance_check_reviews (
    id character varying(64),
    tenant_id character varying(255),
    check_id character varying(64),
    evaluator_fingerprint character varying(64),
    week date,
    sample_key character varying(255),
    assessment_record_id character varying(64),
    judged_result character varying(16),
    judged_score numeric(10,4),
    human_result character varying(16),
    human_score numeric(10,4),
    status character varying(16) DEFAULT 'pending'::character varying,
    blind boolean DEFAULT true,
    reviewer_id character varying(255),
    reviewed_at timestamp with time zone,
    adjudication_record_id character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    seal_state character varying(16),
    seal_attempts integer DEFAULT 0,
    seal_next_attempt_at timestamp with time zone,
    seal_error character varying(32),
    seal_detail character varying(300),
    CONSTRAINT ck_review_seal_due CHECK ( CASE WHEN ((seal_state)::text = 'pending'::text) THEN (seal_next_attempt_at IS NOT NULL) ELSE (seal_next_attempt_at IS NULL) END),
    CONSTRAINT ck_review_seal_state CHECK (((seal_state)::text = ANY ((ARRAY['sealed'::character varying, 'pending'::character varying, 'exhausted'::character varying, 'refused'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS assurance_check_rubrics (
    id character varying(64),
    tenant_id character varying(255),
    check_id character varying(64),
    rubric_digest character varying(64),
    rubric jsonb,
    period_start date,
    period_end date,
    record_id character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    seal_state character varying(16),
    seal_attempts integer DEFAULT 0,
    seal_next_attempt_at timestamp with time zone,
    seal_error character varying(32),
    seal_detail character varying(300),
    CONSTRAINT ck_rubric_seal_due CHECK ( CASE WHEN ((seal_state)::text = 'pending'::text) THEN (seal_next_attempt_at IS NOT NULL) ELSE (seal_next_attempt_at IS NULL) END),
    CONSTRAINT ck_rubric_seal_state CHECK (((seal_state)::text = ANY ((ARRAY['sealed'::character varying, 'pending'::character varying, 'exhausted'::character varying, 'refused'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS assurance_check_versions (
    id character varying(64),
    tenant_id character varying(255),
    check_id character varying(64),
    version integer,
    spec_hash character varying(64),
    spec jsonb,
    backtest_summary jsonb,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS assurance_checks (
    id character varying(64),
    tenant_id character varying(255),
    name character varying(255),
    description_nl text,
    version integer DEFAULT 1,
    spec_hash character varying(64),
    scope jsonb DEFAULT '{}'::jsonb,
    tier character varying(16),
    evaluator jsonb,
    output character varying(24),
    trigger character varying(16),
    threshold jsonb,
    route_to_inbox boolean DEFAULT true,
    enabled boolean DEFAULT false,
    created_by character varying(255),
    approved_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_achk_output CHECK (((output)::text = ANY ((ARRAY['boolean'::character varying, 'classification'::character varying, 'score'::character varying, 'count'::character varying, 'extraction'::character varying])::text[]))),
    CONSTRAINT ck_achk_tier CHECK (((tier)::text = ANY ((ARRAY['deterministic'::character varying, 'semantic'::character varying])::text[]))),
    CONSTRAINT ck_achk_trigger CHECK (((trigger)::text = ANY ((ARRAY['on_finalize'::character varying, 'batch'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS assurance_digests (
    id character varying(64),
    tenant_id character varying(255),
    week_start date,
    content jsonb,
    generated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS assurance_inbox_events (
    id character varying(64),
    item_id character varying(64),
    tenant_id character varying(255),
    at timestamp with time zone DEFAULT now(),
    admin character varying(255),
    event character varying(32),
    detail jsonb,
    CONSTRAINT ck_inbox_event CHECK (((event)::text = ANY ((ARRAY['created'::character varying, 'reoccurred'::character varying, 'acknowledged'::character varying, 'assigned'::character varying, 'resolved'::character varying, 'reopened'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS assurance_inbox_items (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    category character varying(32),
    severity character varying(16),
    fingerprint character varying(512),
    title character varying(500),
    evidence jsonb DEFAULT '{}'::jsonb,
    occurrence_count integer DEFAULT 1,
    first_seen_at timestamp with time zone DEFAULT now(),
    last_seen_at timestamp with time zone DEFAULT now(),
    state character varying(16) DEFAULT 'open'::character varying,
    acknowledged_at timestamp with time zone,
    acknowledged_by character varying(255),
    assignee_admin character varying(255),
    disposition character varying(32),
    resolution_note text,
    resolved_at timestamp with time zone,
    resolved_by character varying(255),
    source character varying(64),
    health_exempt boolean DEFAULT false,
    CONSTRAINT ck_inbox_disposition CHECK (((disposition IS NULL) OR ((disposition)::text = ANY ((ARRAY['true_positive'::character varying, 'false_positive'::character varying, 'expected'::character varying, 'fixed'::character varying, 'expired'::character varying])::text[])))),
    CONSTRAINT ck_inbox_health_exempt_external CHECK (((NOT health_exempt) OR (source IS NOT NULL))),
    CONSTRAINT ck_inbox_severity CHECK (((severity)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[]))),
    CONSTRAINT ck_inbox_source CHECK (((source IS NULL) OR ((source)::text ~ '^external:[a-z0-9][a-z0-9-]{1,31}$'::text))),
    CONSTRAINT ck_inbox_state CHECK (((state)::text = ANY ((ARRAY['open'::character varying, 'acknowledged'::character varying, 'resolved'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS audit_chain_checkpoints (
    id character varying(64),
    chain_id character varying(64),
    seq_start bigint,
    seq_end bigint,
    head_hash character varying(64),
    signature character varying(128),
    public_key character varying(182),
    signed_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_chain_prunes (
    id character varying(64),
    chain_id character varying(64),
    tenant_id character varying(255),
    seq_min bigint,
    seq_max bigint,
    row_count integer,
    runs jsonb,
    reason character varying(16),
    actor character varying(255),
    pruned_at timestamp with time zone DEFAULT now(),
    signature character varying(128),
    public_key character varying(182),
    CONSTRAINT ck_audit_chain_prunes_seal_complete CHECK (((signature IS NULL) = (public_key IS NULL)))
);

CREATE TABLE IF NOT EXISTS audit_export_destinations (
    id character varying(64),
    tenant_id character varying(255),
    name character varying(255),
    destination_type character varying(32),
    enabled boolean,
    config json,
    field_allowlist json,
    interval_seconds integer,
    last_exported_at timestamp with time zone,
    last_run_at timestamp with time zone,
    last_run_status character varying(32),
    last_run_rows integer,
    last_run_error text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    preset character varying(32),
    address_hmac_key_encrypted text,
    CONSTRAINT ck_audit_export_hmac_needs_preset CHECK (((address_hmac_key_encrypted IS NULL) OR COALESCE(((preset)::text = 'abuse_detection'::text), false))),
    CONSTRAINT ck_audit_export_preset CHECK (((preset IS NULL) OR ((preset)::text = 'abuse_detection'::text))),
    CONSTRAINT ck_audit_export_preset_or_allowlist CHECK (((preset IS NULL) OR (field_allowlist IS NULL) OR (json_typeof(field_allowlist) = 'null'::text)))
);

CREATE TABLE IF NOT EXISTS batch_jobs (
    id character varying(255),
    tenant_id character varying(255),
    resource_group_id character varying(255),
    resource_group_name character varying(255),
    user_id integer,
    username character varying(255),
    api_key_id character varying(255),
    agent_id character varying(255),
    llm_model_id character varying(255),
    llm_model_name character varying(255),
    provider character varying(100),
    model character varying(255),
    endpoint character varying(255),
    completion_window character varying(50),
    provider_batch_id character varying(500),
    provider_input_file_id character varying(500),
    provider_output_file_id character varying(500),
    provider_error_file_id character varying(500),
    description text,
    custom_metadata json,
    status character varying(50),
    created_at timestamp with time zone DEFAULT now(),
    submitted_at timestamp with time zone,
    validating_at timestamp with time zone,
    in_progress_at timestamp with time zone,
    completed_at timestamp with time zone,
    expires_at timestamp with time zone,
    cancelled_at timestamp with time zone,
    cancelled_by character varying(255),
    root_task_id character varying(255),
    submit_task_id character varying(255),
    delegation_depth integer,
    total_requests integer,
    completed_requests integer,
    failed_requests integer,
    total_input_tokens integer,
    total_output_tokens integer,
    estimated_cost_usd double precision,
    error_type character varying(100),
    error_message text,
    error_details json,
    reserved_cost_micros bigint,
    settled_cost_micros bigint,
    run_event_parked jsonb,
    CONSTRAINT ck_batch_jobs_reserved_cost_nonneg CHECK (((reserved_cost_micros IS NULL) OR (reserved_cost_micros >= 0))),
    CONSTRAINT ck_batch_jobs_run_event_parked CHECK (((run_event_parked IS NULL) OR ((jsonb_typeof(run_event_parked) = 'object'::text) AND (jsonb_typeof((run_event_parked -> 'parked'::text)) = 'object'::text) AND (jsonb_typeof((run_event_parked -> 'due_ms'::text)) = 'number'::text)))),
    CONSTRAINT ck_batch_jobs_settled_cost_nonneg CHECK (((settled_cost_micros IS NULL) OR (settled_cost_micros >= 0)))
);

CREATE TABLE IF NOT EXISTS batch_requests (
    id character varying(255),
    tenant_id character varying(255),
    batch_job_id character varying(255),
    custom_id character varying(500),
    request_index integer,
    status character varying(50),
    request_body json,
    model_requested character varying(255),
    response_status_code integer,
    response_body json,
    input_tokens integer,
    output_tokens integer,
    estimated_cost_usd double precision,
    error_type character varying(100),
    error_message text,
    created_at timestamp with time zone DEFAULT now(),
    completed_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS brutor_token_keys (
    id character varying(64),
    tenant_id character varying(255),
    kid character varying(64),
    algorithm character varying(8),
    public_jwk jsonb,
    private_key_encrypted text,
    status character varying(16),
    created_at timestamp with time zone DEFAULT now(),
    retire_after timestamp with time zone,
    retired_at timestamp with time zone,
    CONSTRAINT ck_brutor_token_keys_algorithm CHECK (((algorithm)::text = ANY ((ARRAY['ES256'::character varying, 'EdDSA'::character varying])::text[]))),
    CONSTRAINT ck_brutor_token_keys_status CHECK ((((status)::text = ANY ((ARRAY['active'::character varying, 'retiring'::character varying, 'retired'::character varying])::text[])) AND (((status)::text <> 'retiring'::text) OR (retire_after IS NOT NULL))))
);

CREATE TABLE IF NOT EXISTS cloud_entra_applications (
    application character varying(500),
    tenant_id character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cloud_idempotency_keys (
    key character varying(26),
    customer_id character varying(40),
    operation character varying(60),
    request_sha256 character varying(64),
    status_code integer,
    answer jsonb,
    created_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS cloud_jobs (
    id character varying(40),
    customer_id character varying(40),
    kind character varying(20),
    scope character varying(20),
    status character varying(30),
    revision bigint,
    period_since timestamp with time zone,
    requested_at timestamp with time zone,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    report jsonb,
    error_code character varying(100),
    claim character varying(40),
    claimed_until timestamp with time zone,
    work jsonb,
    CONSTRAINT ck_cloud_jobs_kind CHECK (((kind)::text = ANY ((ARRAY['export'::character varying, 'deletion'::character varying, 'recovery'::character varying])::text[]))),
    CONSTRAINT ck_cloud_jobs_scope CHECK (((((kind)::text = 'deletion'::text) = (scope IS NOT NULL)) AND ((scope IS NULL) OR ((scope)::text = ANY ((ARRAY['tenant'::character varying, 'over_plan_data'::character varying])::text[])))))
);

CREATE TABLE IF NOT EXISTS cloud_tenants (
    customer_id character varying(40),
    tenant_id character varying(255),
    presence character varying(20) DEFAULT 'present'::character varying,
    document jsonb,
    document_sha256 character varying(64),
    revision bigint,
    accepted_at timestamp with time zone,
    applied_revision bigint,
    closing_since timestamp with time zone,
    over_plan_since timestamp with time zone,
    log_days_kept integer,
    steps jsonb,
    steps_due_at timestamp with time zone,
    steps_claim character varying(40),
    steps_claimed_until timestamp with time zone,
    administrator_since timestamp with time zone,
    first_call_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    deleted_at timestamp with time zone,
    deletion_job_id character varying(40),
    ai_systems_swapped_at timestamp with time zone,
    CONSTRAINT ck_cloud_tenants_applied_revision CHECK (((applied_revision IS NULL) OR (applied_revision <= revision))),
    CONSTRAINT ck_cloud_tenants_deleted_at CHECK ((((presence)::text = 'deleted'::text) = (deleted_at IS NOT NULL))),
    CONSTRAINT ck_cloud_tenants_presence CHECK (((presence)::text = ANY ((ARRAY['present'::character varying, 'deleting'::character varying, 'deleted'::character varying])::text[]))),
    CONSTRAINT ck_cloud_tenants_revision CHECK ((revision >= 1))
);

CREATE TABLE IF NOT EXISTS cloud_token_uses (
    jti character varying(64),
    expires_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS cloud_usage_days (
    customer_id character varying(40),
    day date,
    ai_systems_in_production_peak bigint,
    governed_calls bigint,
    test_calls bigint,
    calls_refused_by_plan bigint,
    administrators bigint,
    end_users bigint,
    media_storage_bytes bigint,
    skill_runs bigint,
    counted_at timestamp with time zone,
    final boolean DEFAULT false
);

CREATE TABLE IF NOT EXISTS collector_keys (
    key_id character varying(255),
    tenant_id character varying(255),
    collector_id character varying(255),
    collector_type character varying(64),
    public_key text,
    trust_tier character varying(16) DEFAULT 'customer'::character varying,
    enabled boolean DEFAULT true,
    revoked_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    last_used_at timestamp with time zone,
    expires_at timestamp with time zone,
    superseded_by character varying(255)
);

CREATE TABLE IF NOT EXISTS compliance_documentation_exports (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    framework_id character varying(64),
    template character varying(64),
    contract_version integer,
    content jsonb,
    digest character varying(64),
    record_id character varying(64),
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS compliance_frameworks (
    id character varying(64),
    tag_key character varying(64),
    title character varying(255),
    kind character varying(16),
    jurisdiction character varying(64),
    reference text,
    catalog_version character varying(32) DEFAULT '2026-09'::character varying,
    verified_against_instrument boolean DEFAULT false,
    retention_floor_days integer,
    deadline_rules jsonb DEFAULT '{}'::jsonb,
    sort_order integer DEFAULT 100,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS compliance_incident_events (
    id character varying(64),
    incident_id character varying(64),
    tenant_id character varying(255),
    event character varying(16),
    at timestamp with time zone DEFAULT now(),
    actor_id character varying(255),
    detail jsonb DEFAULT '{}'::jsonb,
    record_id character varying(64)
);

CREATE TABLE IF NOT EXISTS compliance_incidents (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    title character varying(255),
    description text DEFAULT ''::text,
    classification character varying(64),
    severity character varying(16),
    became_aware_at timestamp with time zone,
    classified_at timestamp with time zone,
    frameworks jsonb DEFAULT '[]'::jsonb,
    deadlines jsonb DEFAULT '{}'::jsonb,
    status character varying(16) DEFAULT 'open'::character varying,
    reported_at timestamp with time zone,
    authority character varying(255),
    external_reference character varying(255),
    linked_run_ids jsonb DEFAULT '[]'::jsonb,
    linked_inbox_item_ids jsonb DEFAULT '[]'::jsonb,
    stage_submissions jsonb DEFAULT '{}'::jsonb,
    last_record_id character varying(64),
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS compliance_notice_configs (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    enabled boolean DEFAULT true,
    surface character varying(16) DEFAULT 'both'::character varying,
    texts jsonb DEFAULT '{}'::jsonb,
    text_digests jsonb DEFAULT '{}'::jsonb,
    exemption jsonb,
    record_id character varying(64),
    updated_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS compliance_reports (
    id character varying(64),
    tenant_id character varying(255),
    framework_id character varying(64),
    ai_system_id character varying(255),
    cadence character varying(16),
    period_start date,
    period_end date,
    catalog_version character varying(32),
    status character varying(16) DEFAULT 'generating'::character varying,
    summary jsonb DEFAULT '{}'::jsonb,
    rows jsonb DEFAULT '[]'::jsonb,
    error text,
    record_id character varying(64),
    bundle_id character varying(64),
    countersignatures jsonb DEFAULT '[]'::jsonb,
    generated_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config_ownership (
    id character varying(64),
    tenant_id character varying(255),
    kind character varying(64),
    resource_id character varying(255),
    name character varying(255),
    stack character varying(63),
    applied_digest character varying(71),
    plan_digest character varying(71),
    fingerprint_kid character varying(16),
    labels jsonb,
    generated_by character varying(128),
    applied_at timestamp with time zone DEFAULT now(),
    applied_by character varying(255),
    channel character varying(20),
    CONSTRAINT ck_config_ownership_channel CHECK (((channel)::text = ANY ((ARRAY['api_token'::character varying, 'cli'::character varying, 'console'::character varying, 'service_account'::character varying, 'system'::character varying])::text[]))),
    CONSTRAINT ck_config_ownership_stack CHECK (((stack)::text ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'::text)),
    CONSTRAINT ck_config_ownership_stack_length CHECK (((length((stack)::text) >= 1) AND (length((stack)::text) <= 63)))
);

CREATE TABLE IF NOT EXISTS config_stacks (
    id character varying(64),
    tenant_id character varying(255),
    name character varying(63),
    description text,
    labels jsonb,
    prune boolean DEFAULT false,
    generated_by character varying(128),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_config_stacks_description_length CHECK (((description IS NULL) OR (length(description) <= 1024))),
    CONSTRAINT ck_config_stacks_name CHECK (((name)::text ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'::text)),
    CONSTRAINT ck_config_stacks_name_length CHECK (((length((name)::text) >= 1) AND (length((name)::text) <= 63)))
);

CREATE TABLE IF NOT EXISTS cost_rollup_daily (
    id bigint GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    day date,
    cost_kind character varying(16),
    provider character varying(100),
    model_name character varying(200),
    target_id character varying(255),
    target_name character varying(255),
    capability_name character varying(1024),
    group_id character varying(255),
    user_id character varying(255),
    list_currency character varying(3),
    list_unit_price numeric(24,8),
    fx_rate numeric(30,18),
    calls bigint,
    failed_calls bigint,
    unpriced_calls bigint,
    cost_usd numeric(18,8),
    total_tokens bigint,
    CONSTRAINT ck_cost_rollup_daily_cost_kind CHECK (((cost_kind)::text = ANY ((ARRAY['model'::character varying, 'tool'::character varying, 'resource'::character varying, 'prompt'::character varying, 'skill'::character varying, 'a2a_task'::character varying])::text[]))),
    CONSTRAINT ck_cost_rollup_daily_counts CHECK (((calls >= 0) AND (failed_calls >= 0) AND (failed_calls <= calls) AND (unpriced_calls >= 0) AND (unpriced_calls <= calls) AND (cost_usd >= (0)::numeric) AND (total_tokens >= 0))),
    CONSTRAINT ck_cost_rollup_daily_kind_measures CHECK (((((cost_kind)::text = 'model'::text) AND (unpriced_calls = 0)) OR (((cost_kind)::text <> 'model'::text) AND (total_tokens = 0)))),
    CONSTRAINT ck_cost_rollup_daily_list_price CHECK ((((list_currency IS NULL) = (list_unit_price IS NULL)) AND ((list_currency IS NULL) = (fx_rate IS NULL)) AND ((list_currency IS NULL) OR ((cost_kind)::text <> 'model'::text)) AND ((list_currency IS NULL) OR ((length((list_currency)::text) = 3) AND (upper((list_currency)::text) = (list_currency)::text) AND (list_unit_price >= (0)::numeric) AND (fx_rate > (0)::numeric) AND (((list_currency)::text <> 'USD'::text) OR (fx_rate = (1)::numeric))))))
);

CREATE TABLE IF NOT EXISTS cost_rollup_days (
    tenant_id character varying(255),
    day date,
    closed_at timestamp with time zone,
    row_count bigint,
    source_max_created_at timestamp with time zone,
    source_max_id character varying(255),
    pruned_before timestamp with time zone,
    pruned_rows bigint DEFAULT '0'::bigint,
    CONSTRAINT ck_cost_rollup_days_pruned CHECK (((pruned_rows >= 0) AND (pruned_rows <= row_count) AND ((pruned_before IS NULL) = (pruned_rows = 0)))),
    CONSTRAINT ck_cost_rollup_days_pruned_in_day CHECK (((pruned_before IS NULL) OR ((pruned_before > ((day)::timestamp without time zone AT TIME ZONE 'UTC'::text)) AND (pruned_before <= (((day + 1))::timestamp without time zone AT TIME ZONE 'UTC'::text))))),
    CONSTRAINT ck_cost_rollup_days_source CHECK (((row_count >= 0) AND ((source_max_id IS NULL) = (source_max_created_at IS NULL)) AND ((row_count = 0) = (source_max_id IS NULL))))
);

CREATE TABLE IF NOT EXISTS cost_rollup_pruned_daily (
    id bigint GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    day date,
    cost_kind character varying(16),
    provider character varying(100),
    model_name character varying(200),
    target_id character varying(255),
    target_name character varying(255),
    capability_name character varying(1024),
    group_id character varying(255),
    user_id character varying(255),
    list_currency character varying(3),
    list_unit_price numeric(24,8),
    fx_rate numeric(30,18),
    calls bigint,
    failed_calls bigint,
    unpriced_calls bigint,
    cost_usd numeric(18,8),
    total_tokens bigint,
    CONSTRAINT ck_cost_rollup_pruned_daily_cost_kind CHECK (((cost_kind)::text = ANY ((ARRAY['model'::character varying, 'tool'::character varying, 'resource'::character varying, 'prompt'::character varying, 'skill'::character varying, 'a2a_task'::character varying])::text[]))),
    CONSTRAINT ck_cost_rollup_pruned_daily_counts CHECK (((calls >= 0) AND (failed_calls >= 0) AND (failed_calls <= calls) AND (unpriced_calls >= 0) AND (unpriced_calls <= calls) AND (cost_usd >= (0)::numeric) AND (total_tokens >= 0))),
    CONSTRAINT ck_cost_rollup_pruned_daily_kind_measures CHECK (((((cost_kind)::text = 'model'::text) AND (unpriced_calls = 0)) OR (((cost_kind)::text <> 'model'::text) AND (total_tokens = 0)))),
    CONSTRAINT ck_cost_rollup_pruned_daily_list_price CHECK ((((list_currency IS NULL) = (list_unit_price IS NULL)) AND ((list_currency IS NULL) = (fx_rate IS NULL)) AND ((list_currency IS NULL) OR ((cost_kind)::text <> 'model'::text)) AND ((list_currency IS NULL) OR ((length((list_currency)::text) = 3) AND (upper((list_currency)::text) = (list_currency)::text) AND (list_unit_price >= (0)::numeric) AND (fx_rate > (0)::numeric) AND (((list_currency)::text <> 'USD'::text) OR (fx_rate = (1)::numeric))))))
);

CREATE TABLE IF NOT EXISTS credential_client_sightings (
    tenant_id character varying(255),
    credential_ref character varying(512),
    client_label character varying(64),
    first_seen timestamp with time zone,
    last_seen timestamp with time zone,
    calls bigint,
    noticed_at timestamp with time zone DEFAULT now(),
    expected_at timestamp with time zone,
    expected_by character varying(255),
    CONSTRAINT ck_ccs_counts CHECK (((calls >= 1) AND (last_seen >= first_seen)))
);

CREATE TABLE IF NOT EXISTS credential_network_sightings (
    tenant_id character varying(255),
    credential_ref character varying(512),
    source_network character varying(64),
    network_class character varying(16),
    network_label character varying(64),
    first_seen timestamp with time zone,
    last_seen timestamp with time zone,
    calls bigint,
    noticed_at timestamp with time zone DEFAULT now(),
    returned_at timestamp with time zone,
    expected_at timestamp with time zone,
    expected_by character varying(255),
    CONSTRAINT ck_cns_class CHECK (((network_class)::text = ANY ((ARRAY['loopback'::character varying, 'private'::character varying, 'cgnat'::character varying, 'link_local'::character varying, 'cloud'::character varying, 'other'::character varying])::text[]))),
    CONSTRAINT ck_cns_counts CHECK (((calls >= 1) AND (last_seen >= first_seen)))
);

CREATE TABLE IF NOT EXISTS currency_rates (
    id character varying(36),
    tenant_id character varying(255),
    currency character varying(3),
    usd_per_unit numeric(30,18),
    effective_at timestamp with time zone,
    created_by character varying(255),
    source character varying(500),
    CONSTRAINT ck_currency_rates_currency CHECK (((length((currency)::text) = 3) AND (upper((currency)::text) = (currency)::text) AND ((currency)::text <> 'USD'::text))),
    CONSTRAINT ck_currency_rates_positive CHECK ((usd_per_unit > (0)::numeric)),
    CONSTRAINT ck_currency_rates_source CHECK (((source IS NULL) OR ((length((source)::text) >= 1) AND (length((source)::text) <= 500))))
);

CREATE TABLE IF NOT EXISTS data_erasure_events (
    id character varying(64),
    tenant_id character varying(255),
    subject_fingerprint character varying(64),
    subject_kinds jsonb,
    requested_by character varying(255),
    requested_at timestamp with time zone DEFAULT now(),
    dry_run boolean DEFAULT false,
    counts jsonb
);

CREATE TABLE IF NOT EXISTS dcr_initial_access_tokens (
    id character varying(36),
    tenant_id character varying(255),
    idp_id character varying(255),
    label character varying(255),
    token_sha256 character varying(64),
    max_uses integer,
    uses integer DEFAULT 0,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    last_used_at timestamp with time zone,
    CONSTRAINT ck_dcr_initial_access_tokens_expiry CHECK ((expires_at > created_at)),
    CONSTRAINT ck_dcr_initial_access_tokens_uses CHECK (((max_uses >= 1) AND (uses >= 0) AND (uses <= max_uses)))
);

CREATE TABLE IF NOT EXISTS disclosure_records (
    id character varying(64),
    tenant_id character varying(255),
    log_id character varying(64),
    seq bigint,
    audience character varying(255),
    selector jsonb DEFAULT '{}'::jsonb,
    completeness character varying(24),
    disclosed_record_ids jsonb DEFAULT '[]'::jsonb,
    suppressed_fields jsonb DEFAULT '[]'::jsonb,
    bundle_digest character varying(64),
    statement bytea,
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS discovered_assets (
    id character varying(255),
    tenant_id character varying(255),
    asset_key character varying(512),
    asset_type character varying(32),
    provider character varying(64),
    display_name character varying(512),
    model_hint character varying(255),
    endpoint_scheme character varying(16),
    endpoint_host character varying(255),
    endpoint_port integer,
    endpoint_path character varying(512),
    computed_confidence double precision DEFAULT '0'::double precision,
    governance_status character varying(32) DEFAULT 'unknown'::character varying,
    governed_kind character varying(32),
    governed_ref character varying(255),
    device_id character varying(128),
    device_name character varying(255),
    status character varying(16) DEFAULT 'active'::character varying,
    evidence_count integer DEFAULT 0,
    first_seen timestamp with time zone DEFAULT now(),
    last_seen timestamp with time zone DEFAULT now(),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    gateway_observed_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS discovery_events (
    event_id character varying(255),
    tenant_id character varying(255),
    collector_id character varying(255),
    collector_type character varying(64),
    collector_version character varying(64),
    trust_tier character varying(16),
    asset_key character varying(512),
    emitted_at timestamp with time zone,
    received_at timestamp with time zone DEFAULT now(),
    accepted boolean DEFAULT true,
    reject_reason character varying(255),
    payload jsonb,
    content_sha256 character varying(64),
    CONSTRAINT ck_discovery_events_content_sha256 CHECK (((content_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);

CREATE TABLE IF NOT EXISTS discovery_evidence (
    id character varying(255),
    tenant_id character varying(255),
    discovered_asset_id character varying(255),
    evidence_type character varying(32),
    observed_at timestamp with time zone,
    observation text,
    passive boolean DEFAULT false,
    host_derived boolean DEFAULT false,
    collector_id character varying(255),
    trust_tier character varying(16),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS docker_deployments (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    deployment_name character varying(255),
    mcp_server_id character varying(255),
    mcp_server_name character varying(255),
    image_id integer,
    image_name character varying(600),
    container_id character varying(64),
    container_name character varying(255),
    github_repo character varying(500),
    network character varying(255),
    host_port integer,
    internal_port integer,
    environment json,
    volumes json,
    memory_limit character varying(50),
    cpu_limit double precision,
    restart_policy character varying(50),
    deployed_by character varying(50),
    deployed_at timestamp without time zone DEFAULT now(),
    status character varying(50),
    last_status_check timestamp without time zone,
    last_started_at timestamp without time zone,
    last_stopped_at timestamp without time zone,
    health_status character varying(50),
    consecutive_failures integer,
    cpu_usage_percent double precision,
    memory_usage_mb double precision,
    network_rx_mb double precision,
    network_tx_mb double precision,
    stats_updated_at timestamp without time zone
);

CREATE TABLE IF NOT EXISTS docker_images (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    image_id character varying(64),
    repository character varying(500),
    tag character varying(100),
    full_name character varying(600),
    size_bytes integer,
    created_at timestamp without time zone,
    build_method character varying(50),
    dockerfile_content text,
    build_args json,
    build_logs text,
    github_repo character varying(500),
    github_branch character varying(100),
    build_path character varying(500),
    managed_by character varying(50),
    imported_at timestamp without time zone DEFAULT now(),
    last_used timestamp without time zone,
    is_active boolean
);

CREATE TABLE IF NOT EXISTS ecs_deployments (
    id character varying(255),
    tenant_id character varying(255),
    deployment_name character varying(255),
    mcp_server_id character varying(255),
    mcp_server_name character varying(255),
    region character varying(50),
    cluster_name character varying(255),
    service_name character varying(255),
    service_arn character varying(512),
    task_definition_arn character varying(512),
    discovery_namespace_id character varying(64),
    discovery_service_arn character varying(512),
    endpoint_url character varying(512),
    image_name character varying(512),
    container_port integer DEFAULT 8000,
    health_check_path character varying(255),
    command jsonb,
    cpu character varying(10),
    memory character varying(10),
    desired_count integer DEFAULT 1,
    running_count integer DEFAULT 0,
    pending_count integer DEFAULT 0,
    environment jsonb,
    secret_store character varying(20),
    secret_names jsonb,
    log_group character varying(512),
    log_stream_prefix character varying(255),
    resources jsonb DEFAULT '{}'::jsonb,
    status character varying(50) DEFAULT 'creating'::character varying,
    rollout_state character varying(50),
    health_status character varying(50),
    last_error text,
    deployed_by character varying(255),
    deployed_at timestamp with time zone,
    updated_at timestamp with time zone,
    stopped_at timestamp with time zone,
    last_status_check timestamp with time zone
);

CREATE TABLE IF NOT EXISTS edition_marker (
    id integer,
    enterprise_first_started_at timestamp with time zone,
    enterprise_last_started_at timestamp with time zone,
    enterprise_first_version character varying(50),
    enterprise_last_version character varying(50),
    cloud_mode_at timestamp with time zone,
    CONSTRAINT ck_edition_marker_single_row CHECK ((id = 1))
);

CREATE TABLE IF NOT EXISTS end_user_group_members (
    end_user_group_id character varying(64),
    end_user_id integer,
    created_at timestamp with time zone DEFAULT now(),
    source character varying(16) DEFAULT 'manual'::character varying
);

CREATE TABLE IF NOT EXISTS end_user_groups (
    id character varying(64),
    tenant_id character varying(255),
    name character varying(255),
    display_name character varying(255),
    description text,
    source character varying(16) DEFAULT 'manual'::character varying,
    source_external_id character varying(255),
    idp_server_id character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS end_user_idp_links (
    id character varying(36),
    tenant_id character varying(255),
    end_user_id integer,
    idp_server_id character varying(255),
    idp_subject character varying(500),
    linked_at timestamp with time zone DEFAULT now(),
    linked_by character varying(16),
    linked_by_admin character varying(255),
    CONSTRAINT ck_end_user_idp_links_admin CHECK ((((linked_by)::text = 'administrator'::text) = (linked_by_admin IS NOT NULL))),
    CONSTRAINT ck_end_user_idp_links_linked_by CHECK (((linked_by)::text = ANY ((ARRAY['person'::character varying, 'administrator'::character varying])::text[]))),
    CONSTRAINT ck_end_user_idp_links_subject CHECK ((TRIM(BOTH FROM idp_subject) <> ''::text))
);

CREATE TABLE IF NOT EXISTS end_user_mfa_resets (
    id character varying(36),
    tenant_id character varying(255),
    end_user_id integer,
    target_username character varying(255),
    reason text,
    status character varying(16),
    requested_by_principal character varying(32),
    requested_by_id character varying(50),
    requested_by_name character varying(255),
    requested_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    approved_by_principal character varying(32),
    approved_by_id character varying(50),
    approved_by_name character varying(255),
    completed_at timestamp with time zone,
    cancelled_by_name character varying(255),
    cancelled_at timestamp with time zone,
    CONSTRAINT ck_end_user_mfa_resets_cancelled CHECK ((((status)::text = 'cancelled'::text) = (cancelled_at IS NOT NULL))),
    CONSTRAINT ck_end_user_mfa_resets_completed CHECK ((((status)::text = 'completed'::text) = (completed_at IS NOT NULL))),
    CONSTRAINT ck_end_user_mfa_resets_reason CHECK ((length(btrim(reason)) >= 10)),
    CONSTRAINT ck_end_user_mfa_resets_status CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'completed'::character varying, 'cancelled'::character varying, 'expired'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS end_user_recovery_codes (
    id character varying(36),
    tenant_id character varying(255),
    end_user_id integer,
    code_sha256 character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    used_at timestamp with time zone,
    CONSTRAINT ck_end_user_recovery_codes_sha256 CHECK (((code_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);

CREATE TABLE IF NOT EXISTS end_user_revoked_tokens (
    jti character varying(64),
    tenant_id character varying(255),
    end_user_id integer,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone DEFAULT now(),
    reason character varying(32) DEFAULT 'logout'::character varying
);

CREATE TABLE IF NOT EXISTS end_users (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    role_id character varying(50),
    primary_group_id character varying(255),
    username character varying(100),
    email character varying(255),
    display_name character varying(255),
    password_hash character varying(255),
    is_verified boolean,
    is_active boolean,
    created_at timestamp with time zone DEFAULT now(),
    last_login timestamp with time zone,
    user_metadata json,
    avatar_url character varying(500),
    photo_data bytea,
    photo_mime_type character varying(100),
    photo_size integer,
    photo_hash character varying(64),
    totp_secret text,
    totp_enabled boolean,
    totp_verified_at timestamp with time zone,
    sessions_valid_after timestamp with time zone,
    source character varying(16) DEFAULT 'manual'::character varying,
    source_external_id character varying(255),
    totp_last_step bigint
);

CREATE TABLE IF NOT EXISTS evidence_bundles (
    id character varying(64),
    tenant_id character varying(255),
    log_id character varying(64),
    selector jsonb,
    audience character varying(255),
    payloads_mode character varying(16),
    selection character varying(24),
    framework_id character varying(64),
    catalog_version character varying(32),
    obligation_key character varying(128),
    root_record_id character varying(64),
    record_count integer,
    bundle_digest character varying(64),
    record_id character varying(64),
    disclosure_record_id character varying(64),
    bundle jsonb,
    size_bytes integer,
    requested_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS evidence_log_entries (
    log_id character varying(64),
    seq bigint,
    kind character varying(24),
    leaf_hash character varying(64),
    ref_id character varying(64),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS evidence_log_nodes (
    log_id character varying(64),
    level integer,
    index bigint,
    hash character varying(64)
);

CREATE TABLE IF NOT EXISTS evidence_logs (
    log_id character varying(64),
    tenant_id character varying(255),
    next_seq bigint DEFAULT '0'::bigint,
    tree_size bigint DEFAULT '0'::bigint,
    root character varying(64),
    kid character varying(182),
    last_tree_head_id character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS evidence_receipts (
    id character varying(64),
    tree_head_id character varying(64),
    witness_id character varying(64),
    kind character varying(16),
    receipt bytea,
    leaf_index bigint,
    tree_size bigint,
    witness_iat bigint,
    verdict character varying(16) DEFAULT 'unverified'::character varying,
    verified_at timestamp with time zone,
    vendor_ext jsonb,
    error text,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS evidence_settings (
    tenant_id character varying(255),
    per_tenant_key boolean DEFAULT false,
    salt_digests_default boolean DEFAULT false,
    updated_at timestamp with time zone DEFAULT now(),
    updated_by character varying(255)
);

CREATE TABLE IF NOT EXISTS evidence_signing_keys (
    kid character varying(182),
    tenant_id character varying(255),
    encrypted_seed text,
    status character varying(16) DEFAULT 'active'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    retired_at timestamp with time zone,
    rotation_record_id character varying(64),
    custody character varying(16) DEFAULT 'sealed'::character varying,
    key_ref text,
    backend character varying(32),
    disabled_at timestamp with time zone,
    CONSTRAINT ck_evidence_signing_keys_custody CHECK (((custody)::text = ANY ((ARRAY['sealed'::character varying, 'created'::character varying, 'referenced'::character varying])::text[]))),
    CONSTRAINT ck_evidence_signing_keys_custody_shape CHECK ( CASE WHEN ((custody)::text = 'sealed'::text) THEN ((encrypted_seed IS NOT NULL) AND (key_ref IS NULL) AND (backend IS NULL)) ELSE ((encrypted_seed IS NULL) AND (key_ref IS NOT NULL) AND (backend IS NOT NULL)) END),
    CONSTRAINT ck_evidence_signing_keys_disabled CHECK (((disabled_at IS NULL) OR (((custody)::text = 'created'::text) AND ((status)::text = 'retired'::text))))
);

CREATE TABLE IF NOT EXISTS evidence_tree_heads (
    id character varying(64),
    log_id character varying(64),
    tenant_id character varying(255),
    tree_size bigint,
    root character varying(64),
    prev_size bigint DEFAULT '0'::bigint,
    prev_root character varying(64),
    statement bytea,
    transparent_statement bytea,
    issued_at timestamp with time zone,
    stamp_seq bigint,
    grade character varying(16) DEFAULT 'standalone'::character varying,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS external_findings (
    id character varying(64),
    tenant_id character varying(255),
    credential_id character varying(64),
    source character varying(64),
    external_id character varying(128),
    ai_system_id character varying(255),
    credential_ref character varying(512),
    api_key_id character varying(255),
    kind character varying(32),
    severity_reported character varying(16),
    severity character varying(16),
    confidence numeric(4,3),
    title character varying(200),
    evidence jsonb,
    observed_at timestamp with time zone,
    received_count integer DEFAULT 1,
    first_received_at timestamp with time zone,
    last_received_at timestamp with time zone,
    inbox_item_id character varying(64),
    CONSTRAINT ck_external_findings_confidence CHECK (((confidence IS NULL) OR ((confidence >= (0)::numeric) AND (confidence <= (1)::numeric)))),
    CONSTRAINT ck_external_findings_received CHECK (((received_count >= 1) AND (last_received_at >= first_received_at))),
    CONSTRAINT ck_external_findings_severity CHECK ((((severity_reported)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[])) AND ((severity)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[])))),
    CONSTRAINT ck_external_findings_source CHECK (((source)::text ~ '^external:[a-z0-9][a-z0-9-]{1,31}$'::text))
);

CREATE TABLE IF NOT EXISTS guardrail_break_glass (
    id character varying(255),
    tenant_id character varying(255),
    reason text,
    activated_by character varying(255),
    activated_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    deactivated_at timestamp with time zone,
    deactivated_by character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS guardrail_configs (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description character varying(1024),
    is_default boolean DEFAULT false,
    priority integer,
    scope_mcp_server_id character varying(255),
    scope_tool_name character varying(255),
    enabled boolean DEFAULT false,
    chat_input_enabled boolean DEFAULT true,
    chat_output_enabled boolean DEFAULT false,
    streaming_output_mode character varying(10) DEFAULT 'auto'::character varying,
    embeddings_input_enabled boolean DEFAULT true,
    image_gen_input_enabled boolean DEFAULT true,
    image_gen_output_enabled boolean DEFAULT false,
    audio_tts_input_enabled boolean DEFAULT true,
    audio_tts_output_enabled boolean DEFAULT false,
    audio_stt_input_enabled boolean DEFAULT true,
    audio_stt_output_enabled boolean DEFAULT true,
    video_gen_input_enabled boolean DEFAULT true,
    video_gen_output_enabled boolean DEFAULT false,
    batch_input_enabled boolean DEFAULT true,
    batch_output_enabled boolean DEFAULT false,
    moderation_input_enabled boolean DEFAULT true,
    mcp_input_enabled boolean DEFAULT true,
    mcp_output_enabled boolean DEFAULT true,
    skill_input_enabled boolean DEFAULT true,
    skill_output_enabled boolean DEFAULT true,
    a2a_inbound_enabled boolean DEFAULT false,
    a2a_outbound_enabled boolean DEFAULT false,
    pii_detection_enabled boolean DEFAULT true,
    pii_action character varying(20),
    pii_provider character varying(32),
    pii_categories json,
    pii_threshold double precision,
    prompt_injection_enabled boolean DEFAULT true,
    prompt_injection_action character varying(20),
    prompt_injection_sensitivity double precision,
    prompt_injection_provider character varying(32),
    jailbreak_detection_enabled boolean DEFAULT true,
    jailbreak_action character varying(20),
    jailbreak_provider character varying(32),
    toxic_content_enabled boolean DEFAULT false,
    toxic_content_action character varying(20),
    toxic_content_threshold double precision,
    toxic_content_provider character varying(32),
    toxic_content_category_thresholds json,
    banned_words json,
    banned_patterns json,
    banned_words_match_mode character varying(16),
    pii_surfaces jsonb,
    prompt_injection_surfaces jsonb,
    jailbreak_surfaces jsonb,
    toxic_content_surfaces jsonb,
    banned_patterns_surfaces jsonb,
    banned_words_surfaces jsonb,
    secrets_detection_enabled boolean DEFAULT false,
    secrets_action character varying(20) DEFAULT 'redact'::character varying,
    secrets_categories jsonb DEFAULT '["aws_access_key", "aws_secret_key", "github_token", "openai_key", "gcp_service_account", "private_key_pem", "jwt"]'::jsonb,
    secrets_surfaces jsonb,
    secrets_threshold double precision DEFAULT 0.8,
    pii_per_surface jsonb,
    prompt_injection_per_surface jsonb,
    jailbreak_per_surface jsonb,
    toxic_content_per_surface jsonb,
    secrets_per_surface jsonb,
    banned_words_per_surface jsonb,
    banned_patterns_per_surface jsonb,
    providers json,
    max_check_timeout_ms double precision,
    fail_open boolean DEFAULT false,
    log_all_checks boolean,
    fail_open_overrides json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    revision integer DEFAULT 1,
    CONSTRAINT ck_guardrail_configs_revision CHECK ((revision >= 1))
);

CREATE TABLE IF NOT EXISTS health_check_configs (
    id character varying(255),
    tenant_id character varying(255),
    dashboard_enabled boolean,
    dashboard_interval_seconds integer,
    dashboard_show_ai_models boolean,
    dashboard_show_mcp_servers boolean,
    mcp_enabled boolean,
    mcp_interval_seconds integer,
    mcp_timeout_seconds integer,
    mcp_retry_attempts integer,
    mcp_failure_threshold integer,
    mcp_pause_when_inactive boolean,
    mcp_recovery_check_interval integer,
    ai_enabled boolean,
    ai_interval_seconds integer,
    ai_timeout_seconds integer,
    ai_retry_attempts integer,
    ai_failure_threshold integer,
    ai_pause_when_inactive boolean,
    ai_recovery_check_interval integer,
    ai_test_prompt character varying(500),
    ai_max_tokens integer,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone,
    created_by character varying(50),
    updated_by character varying(50),
    CONSTRAINT ck_ai_interval_positive CHECK ((ai_interval_seconds > 0)),
    CONSTRAINT ck_ai_max_tokens_positive CHECK ((ai_max_tokens > 0)),
    CONSTRAINT ck_ai_recovery_positive CHECK ((ai_recovery_check_interval > 0)),
    CONSTRAINT ck_ai_retry_non_negative CHECK ((ai_retry_attempts >= 0)),
    CONSTRAINT ck_ai_threshold_positive CHECK ((ai_failure_threshold > 0)),
    CONSTRAINT ck_ai_timeout_positive CHECK ((ai_timeout_seconds > 0)),
    CONSTRAINT ck_dashboard_interval_positive CHECK ((dashboard_interval_seconds > 0)),
    CONSTRAINT ck_mcp_interval_positive CHECK ((mcp_interval_seconds > 0)),
    CONSTRAINT ck_mcp_recovery_positive CHECK ((mcp_recovery_check_interval > 0)),
    CONSTRAINT ck_mcp_retry_non_negative CHECK ((mcp_retry_attempts >= 0)),
    CONSTRAINT ck_mcp_threshold_positive CHECK ((mcp_failure_threshold > 0)),
    CONSTRAINT ck_mcp_timeout_positive CHECK ((mcp_timeout_seconds > 0))
);

CREATE TABLE IF NOT EXISTS hook_decisions (
    id character varying(64),
    tenant_id character varying(255),
    principal_ref character varying(512),
    session_id character varying(255),
    sequence bigint,
    request_hash character varying(64),
    root_task_id character varying(255),
    point character varying(32),
    verdict jsonb,
    args_hash character varying(64),
    proxy_log_id character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    warnings jsonb DEFAULT '[]'::jsonb,
    critical boolean DEFAULT false,
    principal_held jsonb,
    content_hash character varying(71),
    CONSTRAINT ck_hook_decisions_content_hash CHECK (((content_hash IS NULL) OR ((content_hash)::text ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT ck_hook_decisions_hashes CHECK ((((request_hash)::text ~ '^[0-9a-f]{64}$'::text) AND ((args_hash IS NULL) OR ((args_hash)::text ~ '^[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_hook_decisions_point CHECK (((point)::text = ANY ((ARRAY['agent_startup'::character varying, 'input'::character varying, 'pre_model_call'::character varying, 'post_model_call'::character varying, 'pre_tool_call'::character varying, 'post_tool_call'::character varying, 'output'::character varying, 'agent_shutdown'::character varying])::text[]))),
    CONSTRAINT ck_hook_decisions_principal_held CHECK (((principal_held IS NULL) OR ((jsonb_typeof(principal_held) = 'object'::text) AND (principal_held ? 'principal_ref'::text) AND (principal_held ? 'held_at'::text)))),
    CONSTRAINT ck_hook_decisions_sequence CHECK ((sequence >= 0)),
    CONSTRAINT ck_hook_decisions_warnings CHECK (((jsonb_typeof(warnings) = 'array'::text) AND (warnings <@ '["observe_only", "would_deny", "undeclared_host_tool", "implementation_mismatch", "pre_tool_call_missing", "executed_after_deny", "args_mismatch", "policy_audit", "policy_warn", "acs_escalation_plain_deny", "acs_evaluate_only_deny", "guardrail_redacted"]'::jsonb)))
);

CREATE TABLE IF NOT EXISTS hook_run_coverage (
    id character varying(64),
    tenant_id character varying(255),
    ai_system_id character varying(255),
    root_task_id character varying(255),
    mode character varying(16),
    status character varying(16),
    run_ended_at timestamp with time zone,
    checked_at timestamp with time zone,
    facts jsonb,
    gaps jsonb,
    inputs_hash character varying(64),
    algorithm character varying(32),
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_hook_run_coverage_algorithm CHECK (((algorithm)::text ~ '^coverage/[1-9][0-9]*$'::text)),
    CONSTRAINT ck_hook_run_coverage_facts CHECK (((facts IS NULL) OR (jsonb_typeof(facts) = 'object'::text))),
    CONSTRAINT ck_hook_run_coverage_gaps CHECK (((gaps IS NULL) OR ((jsonb_typeof(gaps) = 'object'::text) AND ((gaps - ARRAY['sequence_gap'::text, 'pre_without_post'::text, 'post_without_pre'::text, 'args_mismatch'::text, 'executed_after_deny'::text, 'unhooked_run'::text, 'no_shutdown'::text, 'unhooked_tool_call'::text, 'routed_claim_unmatched'::text, 'undeclared_host_tool'::text, 'local_verdict_disagreement'::text, 'delegate_not_hooked'::text]) = '{}'::jsonb)))),
    CONSTRAINT ck_hook_run_coverage_hash CHECK (((inputs_hash IS NULL) OR ((inputs_hash)::text ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT ck_hook_run_coverage_mode CHECK (((mode)::text = ANY ((ARRAY['off'::character varying, 'observe'::character varying, 'enforce'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_hook_run_coverage_result CHECK (((((status)::text = 'checking'::text) AND (checked_at IS NULL) AND (facts IS NULL) AND (gaps IS NULL) AND (inputs_hash IS NULL)) OR (((status)::text = 'checked'::text) AND (checked_at IS NOT NULL) AND (facts IS NOT NULL) AND (gaps IS NOT NULL) AND (inputs_hash IS NOT NULL)))),
    CONSTRAINT ck_hook_run_coverage_status CHECK (((status)::text = ANY ((ARRAY['checking'::character varying, 'checked'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS identity_detection_cursors (
    tenant_id character varying(255),
    sightings_cursor timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now(),
    logs_cursor timestamp with time zone,
    rescanned_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS idp_servers (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    issuer character varying(500),
    type character varying(50),
    well_known_url character varying(500),
    authorization_endpoint character varying(500),
    token_endpoint character varying(500),
    revocation_endpoint character varying(500),
    introspection_endpoint character varying(500),
    jwks_uri character varying(500),
    userinfo_endpoint character varying(500),
    registration_endpoint character varying(500),
    supports_pkce boolean,
    supports_refresh_tokens boolean,
    supports_client_credentials boolean,
    token_endpoint_auth_methods json,
    scopes_supported json,
    response_types_supported json,
    grant_types_supported json,
    cached_config json,
    last_discovered timestamp with time zone,
    discovery_cache_ttl integer,
    enabled boolean,
    verified boolean,
    description text,
    logo_url character varying(500),
    protocol character varying(20) DEFAULT 'oidc'::character varying,
    workload_audiences json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    workload_kind character varying(32),
    spiffe_trust_domain character varying(255),
    max_token_lifetime_s integer,
    aws_server_id character varying(255),
    dcr_mode character varying(32) DEFAULT 'disabled'::character varying,
    trust_bundle_grace_s integer DEFAULT 14400,
    trust_bundle_quorum smallint DEFAULT 1,
    certificate_revocation_mode character varying(16) DEFAULT 'if_published'::character varying,
    trust_bundle_distrusted_at timestamp with time zone,
    trust_bundle_distrusted_by character varying(255),
    trust_bundle_distrust_reason character varying(500),
    trust_bundle_retrusted_at timestamp with time zone,
    CONSTRAINT ck_idp_servers_aws_server_id CHECK (((COALESCE(((workload_kind)::text = 'aws_iam'::text), false) = (aws_server_id IS NOT NULL)) AND (COALESCE(((workload_kind)::text = 'aws_iam'::text), false) = COALESCE(((protocol)::text = 'aws_iam'::text), false)) AND ((aws_server_id IS NULL) OR ((aws_server_id)::text ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,254}$'::text)))),
    CONSTRAINT ck_idp_servers_certificate_revocation_mode CHECK (((certificate_revocation_mode)::text = ANY ((ARRAY['if_published'::character varying, 'require'::character varying])::text[]))),
    CONSTRAINT ck_idp_servers_dcr_mode CHECK (((dcr_mode)::text = ANY ((ARRAY['disabled'::character varying, 'initial_access_token'::character varying, 'open'::character varying])::text[]))),
    CONSTRAINT ck_idp_servers_max_token_lifetime CHECK (((max_token_lifetime_s IS NULL) OR (((workload_kind)::text IS DISTINCT FROM 'aws_iam'::text) AND (((max_token_lifetime_s >= 60) AND (max_token_lifetime_s <= 3600)) OR (((workload_kind)::text = 'entra'::text) AND ((max_token_lifetime_s >= 60) AND (max_token_lifetime_s <= 86400))))))),
    CONSTRAINT ck_idp_servers_protocol CHECK (((protocol)::text = ANY ((ARRAY['oidc'::character varying, 'aws_iam'::character varying])::text[]))),
    CONSTRAINT ck_idp_servers_spiffe_trust_domain CHECK (((COALESCE(((workload_kind)::text = 'spiffe'::text), false) = (spiffe_trust_domain IS NOT NULL)) AND ((spiffe_trust_domain IS NULL) OR ((spiffe_trust_domain)::text ~ '^[a-z0-9._-]{1,255}$'::text)))),
    CONSTRAINT ck_idp_servers_trust_bundle_distrust CHECK ((((trust_bundle_distrusted_at IS NULL) AND (trust_bundle_distrusted_by IS NULL) AND (trust_bundle_distrust_reason IS NULL)) OR ((trust_bundle_distrusted_at IS NOT NULL) AND (trust_bundle_distrusted_by IS NOT NULL) AND (trust_bundle_distrust_reason IS NOT NULL) AND ((char_length((trust_bundle_distrust_reason)::text) >= 1) AND (char_length((trust_bundle_distrust_reason)::text) <= 500))))),
    CONSTRAINT ck_idp_servers_trust_bundle_grace CHECK (((trust_bundle_grace_s >= 0) AND (trust_bundle_grace_s <= 86400))),
    CONSTRAINT ck_idp_servers_trust_bundle_quorum CHECK (((trust_bundle_quorum >= 1) AND (trust_bundle_quorum <= 8))),
    CONSTRAINT ck_idp_servers_workload_kind CHECK (((workload_kind IS NULL) OR ((workload_kind)::text = ANY ((ARRAY['spiffe'::character varying, 'kubernetes'::character varying, 'github_actions'::character varying, 'gcp'::character varying, 'entra'::character varying, 'aws_iam'::character varying, 'generic_oidc'::character varying])::text[]))))
);

CREATE TABLE IF NOT EXISTS idp_trust_bundle_snapshots (
    source_id character varying(64),
    tenant_id character varying(255),
    bundle_document text,
    sequence bigint,
    fetched_at timestamp with time zone,
    instance_id character varying(255),
    CONSTRAINT ck_idp_trust_bundle_snapshots_document CHECK (((char_length(bundle_document) >= 2) AND (char_length(bundle_document) <= 1048576))),
    CONSTRAINT ck_idp_trust_bundle_snapshots_sequence CHECK (((sequence IS NULL) OR (sequence >= 0)))
);

CREATE TABLE IF NOT EXISTS idp_trust_bundle_sources (
    id character varying(64),
    tenant_id character varying(255),
    idp_server_id character varying(255),
    kind character varying(16),
    label character varying(100),
    url text,
    endpoint_spiffe_id character varying(2048),
    bootstrap_pem text,
    pem text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_idp_trust_bundle_sources_bootstrap_pem CHECK (((bootstrap_pem IS NULL) OR (((char_length(bootstrap_pem) >= 1) AND (char_length(bootstrap_pem) <= 262144)) AND (POSITION(('-----BEGIN CERTIFICATE-----'::text) IN (bootstrap_pem)) > 0) AND (POSITION(('PRIVATE KEY'::text) IN (bootstrap_pem)) = 0)))),
    CONSTRAINT ck_idp_trust_bundle_sources_endpoint_id CHECK (((endpoint_spiffe_id IS NULL) OR ((endpoint_spiffe_id)::text ~ '^spiffe://[a-z0-9._-]{1,255}/[^\s?#]+$'::text))),
    CONSTRAINT ck_idp_trust_bundle_sources_kind CHECK (((kind)::text = ANY ((ARRAY['https_web'::character varying, 'https_spiffe'::character varying, 'pem'::character varying])::text[]))),
    CONSTRAINT ck_idp_trust_bundle_sources_label CHECK (((char_length((label)::text) >= 1) AND (char_length((label)::text) <= 100))),
    CONSTRAINT ck_idp_trust_bundle_sources_pem CHECK (((pem IS NULL) OR (((char_length(pem) >= 1) AND (char_length(pem) <= 262144)) AND (POSITION(('-----BEGIN CERTIFICATE-----'::text) IN (pem)) > 0) AND (POSITION(('PRIVATE KEY'::text) IN (pem)) = 0)))),
    CONSTRAINT ck_idp_trust_bundle_sources_shape CHECK (((((kind)::text = 'https_web'::text) AND (url IS NOT NULL) AND (endpoint_spiffe_id IS NULL) AND (bootstrap_pem IS NULL) AND (pem IS NULL)) OR (((kind)::text = 'https_spiffe'::text) AND (url IS NOT NULL) AND (endpoint_spiffe_id IS NOT NULL) AND (pem IS NULL)) OR (((kind)::text = 'pem'::text) AND (pem IS NOT NULL) AND (url IS NULL) AND (endpoint_spiffe_id IS NULL) AND (bootstrap_pem IS NULL)))),
    CONSTRAINT ck_idp_trust_bundle_sources_url CHECK (((url IS NULL) OR ((char_length(url) <= 2048) AND (url ~ '^https://[^\s?#@]+$'::text))))
);

CREATE TABLE IF NOT EXISTS integration_credentials (
    id character varying(64),
    tenant_id character varying(255),
    name character varying(255),
    source_name character varying(32),
    auth_method character varying(16),
    key_hash character varying(64),
    key_prefix character varying(24),
    previous_key_hash character varying(64),
    previous_key_expires_at timestamp with time zone,
    oidc_idp_server_id character varying(255),
    oidc_subject character varying(512),
    oidc_audience character varying(255),
    mtls_idp_server_id character varying(255),
    mtls_spiffe_id character varying(2048),
    scope character varying(32),
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    rotated_at timestamp with time zone,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    suspended_at timestamp with time zone,
    suspended_reason character varying(64),
    last_used_at timestamp with time zone,
    CONSTRAINT ck_integration_credentials_method CHECK (((auth_method)::text = ANY ((ARRAY['oidc'::character varying, 'mtls'::character varying, 'secret'::character varying])::text[]))),
    CONSTRAINT ck_integration_credentials_method_fields CHECK (((((auth_method)::text = 'secret'::text) AND (key_hash IS NOT NULL) AND (key_prefix IS NOT NULL) AND (oidc_idp_server_id IS NULL) AND (oidc_subject IS NULL) AND (oidc_audience IS NULL) AND (mtls_idp_server_id IS NULL) AND (mtls_spiffe_id IS NULL)) OR (((auth_method)::text = 'oidc'::text) AND (oidc_idp_server_id IS NOT NULL) AND (oidc_subject IS NOT NULL) AND (oidc_audience IS NOT NULL) AND (key_hash IS NULL) AND (key_prefix IS NULL) AND (previous_key_hash IS NULL) AND (previous_key_expires_at IS NULL) AND (mtls_idp_server_id IS NULL) AND (mtls_spiffe_id IS NULL)) OR (((auth_method)::text = 'mtls'::text) AND (mtls_idp_server_id IS NOT NULL) AND (mtls_spiffe_id IS NOT NULL) AND (key_hash IS NULL) AND (key_prefix IS NULL) AND (previous_key_hash IS NULL) AND (previous_key_expires_at IS NULL) AND (oidc_idp_server_id IS NULL) AND (oidc_subject IS NULL) AND (oidc_audience IS NULL)))),
    CONSTRAINT ck_integration_credentials_overlap CHECK (((previous_key_hash IS NULL) = (previous_key_expires_at IS NULL))),
    CONSTRAINT ck_integration_credentials_revocation CHECK (((revoked_at IS NULL) = (revoked_by IS NULL))),
    CONSTRAINT ck_integration_credentials_source_name CHECK (((source_name)::text ~ '^[a-z0-9][a-z0-9-]{1,31}$'::text)),
    CONSTRAINT ck_integration_credentials_suspension CHECK ((((suspended_reason IS NULL) OR ((suspended_reason)::text = ANY ((ARRAY['rate_abuse'::character varying, 'rejected_abuse'::character varying, 'administrator'::character varying])::text[]))) AND ((suspended_at IS NULL) = (suspended_reason IS NULL)))),
    CONSTRAINT ck_integration_credentials_window CHECK (((expires_at > created_at) AND (expires_at <= (COALESCE(rotated_at, created_at) + CASE auth_method WHEN 'secret'::text THEN '90 days'::interval ELSE '365 days'::interval END))))
);

CREATE TABLE IF NOT EXISTS integration_sources (
    tenant_id character varying(255),
    source_name character varying(32),
    display_name character varying(255),
    max_severity character varying(16) DEFAULT 'warning'::character varying,
    affects_health boolean DEFAULT false,
    allowed_kinds jsonb DEFAULT '["anomalous_usage", "bot_activity", "credential_compromise", "credential_leak", "other", "policy_violation"]'::jsonb,
    max_findings_per_hour_per_credential integer DEFAULT 300,
    max_findings_per_hour_per_system integer DEFAULT 100,
    burst_per_minute integer DEFAULT 60,
    max_open_items integer DEFAULT 500,
    suspend_on_abuse boolean DEFAULT true,
    updated_by character varying(255),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_integration_sources_kinds CHECK (((jsonb_typeof(allowed_kinds) = 'array'::text) AND (jsonb_array_length(allowed_kinds) >= 1))),
    CONSTRAINT ck_integration_sources_limits CHECK ((((max_findings_per_hour_per_credential >= 1) AND (max_findings_per_hour_per_credential <= 10000)) AND ((max_findings_per_hour_per_system >= 1) AND (max_findings_per_hour_per_system <= 10000)) AND ((burst_per_minute >= 1) AND (burst_per_minute <= 600)) AND ((max_open_items >= 1) AND (max_open_items <= 5000)))),
    CONSTRAINT ck_integration_sources_severity CHECK (((max_severity)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[]))),
    CONSTRAINT ck_integration_sources_source_name CHECK (((source_name)::text ~ '^[a-z0-9][a-z0-9-]{1,31}$'::text))
);

CREATE TABLE IF NOT EXISTS integration_token_uses (
    tenant_id character varying(255),
    credential_id character varying(64),
    jti character varying(255),
    expires_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS iso42001_control_coverage (
    id character varying(255),
    tenant_id character varying(255),
    control_id character varying(16),
    status character varying(32) DEFAULT 'not_implemented'::character varying,
    owner character varying(255),
    evidence jsonb,
    notes text,
    last_reviewed timestamp with time zone,
    next_review timestamp with time zone,
    updated_by character varying(255),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS iso42001_controls (
    control_id character varying(16),
    clause character varying(16),
    category character varying(255),
    title character varying(255),
    summary text,
    brutor_note text,
    brutor_capability character varying(16) DEFAULT 'org'::character varying,
    sort_order integer DEFAULT 0
);

CREATE TABLE IF NOT EXISTS issuer_signing_keys (
    id character varying(64),
    issuer character varying(32),
    jose_typ character varying(32),
    session_typ character varying(16),
    max_token_lifetime_secs integer,
    kid character varying(64),
    algorithm character varying(8),
    public_jwk jsonb,
    private_key_encrypted text,
    status character varying(16),
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    activate_at timestamp with time zone,
    retire_after timestamp with time zone,
    retired_at timestamp with time zone,
    CONSTRAINT ck_issuer_signing_keys_algorithm CHECK (((algorithm)::text = 'ES256'::text)),
    CONSTRAINT ck_issuer_signing_keys_binding CHECK (((((issuer)::text = 'admin-session'::text) AND ((jose_typ)::text = 'brutor-admin+jwt'::text) AND ((session_typ)::text = 'admin'::text) AND (max_token_lifetime_secs = 28800)) OR (((issuer)::text = 'sign-in'::text) AND ((jose_typ)::text = 'brutor-sign-in+jwt'::text) AND (session_typ IS NULL) AND (max_token_lifetime_secs = 600)) OR (((issuer)::text = 'portal-session'::text) AND ((jose_typ)::text = 'brutor-portal+jwt'::text) AND ((session_typ)::text = 'portal'::text) AND (max_token_lifetime_secs = 86400)))),
    CONSTRAINT ck_issuer_signing_keys_status CHECK (((((status)::text = 'staged'::text) AND (activate_at IS NOT NULL) AND (retire_after IS NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'active'::text) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retiring'::text) AND (retire_after IS NOT NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retired'::text) AND (retired_at IS NOT NULL) AND (private_key_encrypted IS NULL))))
);

CREATE TABLE IF NOT EXISTS kb_acl_resync_requests (
    id bigint GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    connector_id character varying(255),
    source_doc_key character varying(512) DEFAULT ''::character varying,
    reason character varying(32),
    requested_at timestamp with time zone DEFAULT now(),
    attempts integer DEFAULT 0,
    last_error text,
    lease_token uuid,
    lease_expires_at timestamp with time zone,
    CONSTRAINT ck_kb_acl_resync_requests_reason CHECK (((reason)::text = ANY ((ARRAY['event'::character varying, 'admin'::character varying, 'query_check'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_change_events (
    seq bigint GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    collection_id character varying(255),
    document_id character varying(255),
    kind character varying(16),
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_kb_change_events_kind CHECK (((kind)::text = ANY ((ARRAY['content'::character varying, 'acl'::character varying, 'removed'::character varying, 'deleted'::character varying, 'collection'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_chunks (
    id character varying(255),
    document_id character varying(255),
    tenant_id character varying(255),
    chunk_index integer,
    content text,
    token_count integer,
    qdrant_point_id character varying(255),
    metadata_json json,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS kb_collections (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description character varying(1024),
    enabled boolean,
    top_k integer,
    similarity_threshold double precision,
    max_context_tokens integer,
    chunk_size_tokens integer DEFAULT 500,
    chunk_overlap_tokens integer DEFAULT 50,
    system_prompt_template text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying,
    acl_enforcement character varying(16) DEFAULT 'index'::character varying,
    CONSTRAINT ck_kb_collections_acl_enforcement CHECK (((acl_enforcement)::text = ANY ((ARRAY['index'::character varying, 'source'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_connector_checkpoints (
    connector_id character varying(255),
    cursor json DEFAULT '{}'::json,
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS kb_connector_credentials (
    id character varying(255),
    connector_id character varying(255),
    credential_kind character varying(32),
    encrypted_payload text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    status character varying(32) DEFAULT 'active'::character varying,
    access_expires_at timestamp with time zone,
    next_refresh_at timestamp with time zone,
    refresh_failures integer DEFAULT 0,
    last_refreshed_at timestamp with time zone,
    last_refresh_error text,
    token_version integer DEFAULT 0,
    connected_account character varying(512),
    granted_scopes text,
    refresh_lease_token uuid,
    refresh_lease_expires_at timestamp with time zone,
    CONSTRAINT ck_kb_connector_credentials_kind CHECK (((credential_kind)::text = ANY ((ARRAY['api_key'::character varying, 'oauth'::character varying, 'service_account'::character varying, 'client_credentials'::character varying, 'github_app'::character varying])::text[]))),
    CONSTRAINT ck_kb_connector_credentials_status CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'authorization_required'::character varying, 'reauthorization_required'::character varying, 'refresh_failing'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_connector_identity_mappings (
    id character varying(255),
    tenant_id character varying(255),
    end_user_id integer,
    connector_type character varying(64),
    source_principal character varying(512),
    mapping_source character varying(32) DEFAULT 'manual'::character varying,
    verified_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    CONSTRAINT ck_kb_identity_connector_type CHECK (((connector_type)::text = ANY ((ARRAY['confluence'::character varying, 'notion'::character varying, 'google_drive'::character varying, 'slack'::character varying, 'github'::character varying, 'web_crawler'::character varying, 'jira'::character varying, 'sharepoint'::character varying])::text[]))),
    CONSTRAINT ck_kb_identity_mapping_source CHECK (((mapping_source)::text = ANY ((ARRAY['manual'::character varying, 'self_link'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_connector_run_logs (
    id character varying(255),
    connector_id character varying(255),
    started_at timestamp with time zone DEFAULT now(),
    finished_at timestamp with time zone,
    status character varying(32),
    trigger character varying(32) DEFAULT 'schedule'::character varying,
    docs_seen integer DEFAULT 0,
    docs_indexed integer DEFAULT 0,
    docs_failed integer DEFAULT 0,
    error_message text,
    CONSTRAINT ck_kb_connector_run_logs_status CHECK (((status)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'running'::character varying, 'cancelled'::character varying])::text[]))),
    CONSTRAINT ck_kb_connector_run_logs_trigger CHECK (((trigger)::text = ANY ((ARRAY['schedule'::character varying, 'manual'::character varying, 'initial'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_connectors (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description character varying(1024),
    connector_type character varying(64),
    config jsonb DEFAULT '{}'::jsonb,
    collection_id character varying(255),
    schedule_cron character varying(128),
    enabled boolean DEFAULT true,
    next_run_at timestamp with time zone,
    last_run_started_at timestamp with time zone,
    last_run_finished_at timestamp with time zone,
    last_run_status character varying(32),
    last_run_error text,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    sync_lease_token uuid,
    sync_lease_expires_at timestamp with time zone,
    acl_sync_interval_seconds integer DEFAULT 3600,
    next_acl_sync_at timestamp with time zone,
    acl_lease_token uuid,
    acl_lease_expires_at timestamp with time zone,
    last_acl_sync_started_at timestamp with time zone,
    last_acl_sync_finished_at timestamp with time zone,
    last_acl_sync_status character varying(32),
    last_acl_sync_error text,
    last_acl_sync_docs_checked integer,
    last_acl_sync_docs_changed integer,
    memberships_observed_at timestamp with time zone,
    acl_access_gaps jsonb DEFAULT '[]'::jsonb,
    sealed_event_secret text,
    CONSTRAINT ck_kb_connectors_acl_sync_interval CHECK (((acl_sync_interval_seconds >= 300) AND (acl_sync_interval_seconds <= 86400))),
    CONSTRAINT ck_kb_connectors_acl_sync_status CHECK (((last_acl_sync_status IS NULL) OR ((last_acl_sync_status)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'running'::character varying, 'incomplete'::character varying])::text[])))),
    CONSTRAINT ck_kb_connectors_status CHECK (((last_run_status IS NULL) OR ((last_run_status)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'running'::character varying])::text[])))),
    CONSTRAINT ck_kb_connectors_type CHECK (((connector_type)::text = ANY ((ARRAY['confluence'::character varying, 'notion'::character varying, 'google_drive'::character varying, 'slack'::character varying, 'github'::character varying, 'web_crawler'::character varying, 'jira'::character varying, 'sharepoint'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_documents (
    id character varying(255),
    collection_id character varying(255),
    tenant_id character varying(255),
    name character varying(512),
    filename character varying(512),
    version character varying(50),
    author character varying(255),
    content_type character varying(100),
    file_size_bytes integer,
    raw_content bytea,
    original_content text,
    status character varying(20),
    error_message text,
    chunk_count integer DEFAULT 0,
    embedding_model character varying(255),
    source character varying(32) DEFAULT 'upload'::character varying,
    source_url character varying(2048),
    source_updated_at timestamp with time zone,
    connector_doc_key character varying(512),
    acl jsonb,
    metadata_json jsonb,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    acl_version bigint DEFAULT '0'::bigint,
    acl_indexed_version bigint DEFAULT '0'::bigint,
    acl_observed_at timestamp with time zone,
    processing_lease_expires_at timestamp with time zone,
    CONSTRAINT ck_kb_documents_source CHECK (((source)::text = ANY ((ARRAY['upload'::character varying, 'connector'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_embedding_spaces (
    id character varying(64),
    tenant_id character varying(255),
    generation integer,
    qdrant_collection character varying(255),
    embedding_model_id character varying(255),
    model_name character varying(255),
    dimension integer,
    distance character varying(16) DEFAULT 'cosine'::character varying,
    state character varying(16),
    documents_total integer DEFAULT 0,
    failure_reason text,
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    activated_at timestamp with time zone,
    retired_at timestamp with time zone,
    vectors_dropped_at timestamp with time zone,
    CONSTRAINT ck_kb_embedding_spaces_collection CHECK (((qdrant_collection)::text = ((('brutor_kb_'::text || (tenant_id)::text) || '_g'::text) || generation))),
    CONSTRAINT ck_kb_embedding_spaces_generation CHECK ((generation >= 1)),
    CONSTRAINT ck_kb_embedding_spaces_state CHECK (((state)::text = ANY ((ARRAY['building'::character varying, 'active'::character varying, 'retired'::character varying, 'cancelled'::character varying, 'failed'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_oauth_states (
    id character varying(64),
    purpose character varying(32),
    tenant_id character varying(255),
    connector_id character varying(255),
    admin_id character varying(255),
    admin_type character varying(32),
    end_user_id integer,
    redirect_uri character varying(2048),
    sealed_code_verifier text,
    nonce character varying(128),
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    CONSTRAINT ck_kb_oauth_states_actor CHECK (((((purpose)::text = 'connector_authorization'::text) AND (admin_id IS NOT NULL) AND (admin_type IS NOT NULL) AND (end_user_id IS NULL)) OR (((purpose)::text = 'identity_link'::text) AND (end_user_id IS NOT NULL) AND (admin_id IS NULL) AND (admin_type IS NULL)))),
    CONSTRAINT ck_kb_oauth_states_purpose CHECK (((purpose)::text = ANY ((ARRAY['connector_authorization'::character varying, 'identity_link'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_reembed_items (
    space_id character varying(64),
    document_id character varying(255),
    tenant_id character varying(255),
    status character varying(16) DEFAULT 'pending'::character varying,
    attempts integer DEFAULT 0,
    last_error text,
    document_updated_at timestamp with time zone,
    lease_token uuid,
    lease_expires_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_kb_reembed_items_status CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'done'::character varying, 'skipped'::character varying, 'failed'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kb_source_memberships (
    tenant_id character varying(255),
    connector_id character varying(255),
    principal character varying(512),
    member character varying(512),
    observed_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS keyring_reencryption_status (
    store character varying(255),
    encrypting_kid character varying(48),
    finished_at timestamp with time zone DEFAULT now(),
    scanned integer,
    rewrapped integer,
    conflicts integer,
    failed integer,
    remaining jsonb,
    CONSTRAINT ck_keyring_reencryption_status_counts CHECK (((scanned >= 0) AND (rewrapped >= 0) AND (conflicts >= 0) AND (failed >= 0)))
);

CREATE TABLE IF NOT EXISTS keyring_versions (
    kid character varying(48),
    state character varying(16),
    origin character varying(16),
    backend character varying(32),
    key_ref character varying(512),
    wrapped_root bytea,
    salt bytea,
    check_value bytea,
    created_at bigint,
    activate_at bigint,
    deactivated_at bigint,
    retired_at bigint,
    created_by character varying(255),
    CONSTRAINT ck_keyring_versions_activate_at CHECK ((((state)::text = 'staged'::text) = (activate_at IS NOT NULL))),
    CONSTRAINT ck_keyring_versions_deactivated_at CHECK ((((state)::text = ANY ((ARRAY['decrypt_only'::character varying, 'retired'::character varying])::text[])) = (deactivated_at IS NOT NULL))),
    CONSTRAINT ck_keyring_versions_kid CHECK (((kid)::text ~ '^[a-z][a-z0-9-]{2,47}$'::text)),
    CONSTRAINT ck_keyring_versions_lengths CHECK (((length(salt) = 32) AND (length(check_value) = 16))),
    CONSTRAINT ck_keyring_versions_retired_at CHECK ((((state)::text = 'retired'::text) = (retired_at IS NOT NULL))),
    CONSTRAINT ck_keyring_versions_root CHECK (((((origin)::text = 'wrapped'::text) AND (backend IS NOT NULL) AND (wrapped_root IS NOT NULL)) OR (((origin)::text = 'bootstrap'::text) AND (backend IS NULL) AND (wrapped_root IS NULL) AND ((kid)::text ~~ 'boot-%'::text)) OR (((origin)::text = 'destroyed'::text) AND (backend IS NULL) AND (wrapped_root IS NULL) AND ((state)::text = 'retired'::text)))),
    CONSTRAINT ck_keyring_versions_state CHECK (((state)::text = ANY ((ARRAY['staged'::character varying, 'active'::character varying, 'decrypt_only'::character varying, 'retired'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS kubernetes_clusters (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    context_name character varying(255),
    api_server character varying(512),
    is_default boolean,
    created_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS kubernetes_deployments (
    id character varying(255),
    tenant_id character varying(255),
    deployment_name character varying(255),
    namespace character varying(255),
    mcp_server_id character varying(255),
    mcp_server_name character varying(255),
    image_id integer,
    image_name character varying(512),
    deployment_uid character varying(255),
    pod_selector character varying(255),
    service_name character varying(255),
    replicas integer,
    container_port integer,
    service_port integer,
    service_type character varying(50),
    cpu_request character varying(50),
    cpu_limit character varying(50),
    memory_request character varying(50),
    memory_limit character varying(50),
    github_repo character varying(512),
    deployed_by character varying(255),
    deployed_at timestamp with time zone,
    status character varying(50),
    last_status_check timestamp with time zone,
    health_status character varying(50),
    ready_replicas integer,
    available_replicas integer,
    restart_count integer,
    last_restart_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS llm_catalog (
    id character varying(255),
    provider_key character varying(64),
    model_name character varying(200),
    display_name character varying(255),
    description text,
    mode character varying(32),
    capabilities jsonb,
    context_window integer,
    max_output_tokens integer,
    default_cost_per_input_token double precision,
    default_cost_per_output_token double precision,
    cost_per_image double precision,
    supported_image_sizes jsonb,
    supported_image_qualities jsonb,
    max_images_per_request integer,
    cost_per_audio_char double precision,
    supported_voices jsonb,
    supported_audio_formats jsonb,
    cost_per_audio_minute double precision,
    max_audio_duration_seconds integer,
    supported_input_formats jsonb,
    supported_response_formats jsonb,
    cost_per_video_second double precision,
    supported_video_resolutions jsonb,
    supported_video_durations jsonb,
    max_video_duration_seconds integer,
    thinking_enabled boolean,
    additional_drop_params jsonb,
    parameters double precision,
    tags jsonb,
    retire_date date,
    icon_url character varying(1024),
    recommended boolean DEFAULT false,
    deprecated boolean DEFAULT false,
    source character varying(16) DEFAULT 'builtin'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    batch_cost_per_input_token double precision,
    batch_cost_per_output_token double precision
);

CREATE TABLE IF NOT EXISTS llm_model (
    id character varying(100),
    tenant_id character varying(255),
    name character varying(200),
    description text,
    usage text,
    provider_id character varying(64),
    model_name character varying(200),
    mode character varying(20),
    parameters double precision,
    tags json,
    api_url_auto_discovered boolean,
    api_url character varying(500),
    auth_type character varying(50),
    api_key text,
    provider_config text,
    default_temperature double precision,
    default_max_tokens integer,
    system_prompt text,
    top_p double precision,
    n integer,
    stop_sequences json,
    seed integer,
    presence_penalty double precision,
    frequency_penalty double precision,
    logit_bias json,
    response_format json,
    logprobs boolean,
    top_logprobs integer,
    stream_options json,
    supports_streaming boolean,
    supports_function_calling boolean,
    supports_vision boolean,
    supports_batch boolean,
    tools json,
    tool_choice character varying(50),
    parallel_tool_calls boolean,
    user_identifier character varying(255),
    api_version character varying(50),
    extra_headers json,
    fallback_models jsonb,
    model_metadata json,
    drop_params boolean DEFAULT true,
    additional_drop_params json,
    thinking_enabled boolean DEFAULT false,
    routing_weight integer,
    rate_limit_rpm integer,
    rate_limit_tpm integer,
    routing_group_id character varying(100),
    cost_per_input_token double precision,
    cost_per_output_token double precision,
    cost_per_image double precision,
    supported_image_sizes jsonb,
    supported_image_qualities jsonb,
    max_images_per_request integer DEFAULT 1,
    cost_per_audio_char double precision,
    supported_voices json,
    supported_audio_formats json,
    cost_per_audio_minute double precision,
    max_audio_duration_seconds integer,
    supported_input_formats json,
    supported_response_formats jsonb,
    cost_per_video_second double precision,
    supported_video_resolutions json,
    supported_video_durations json,
    max_video_duration_seconds integer,
    timeout double precision,
    max_concurrent_requests integer,
    allowed_fails integer,
    cooldown_time integer,
    enabled boolean,
    tenant_limits json,
    tenant_governance json,
    retire_date date,
    retirement_announced_at date,
    retirement_reminder_date date,
    retirement_replacement_model_name character varying(255),
    retirement_replacement_provider_key character varying(100),
    retirement_notes text,
    capabilities json,
    catalog_id character varying(255),
    source character varying(16) DEFAULT 'manual'::character varying,
    source_external_id character varying(255),
    health_status character varying(50),
    last_health_check timestamp with time zone,
    last_health_success timestamp with time zone,
    consecutive_health_failures integer,
    health_check_error text,
    last_probe_type character varying(20),
    total_requests integer,
    failed_requests integer,
    total_tokens_consumed integer,
    avg_latency_ms double precision,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying,
    batch_cost_per_input_token double precision,
    batch_cost_per_output_token double precision
);

CREATE TABLE IF NOT EXISTS llm_provider_catalog (
    id character varying(64),
    key character varying(64),
    display_name character varying(255),
    category character varying(32),
    developer_url character varying(1024),
    api_key_url character varying(1024),
    pricing_url character varying(1024),
    model_catalog_url character varying(1024),
    icon_url character varying(1024),
    models_api_url character varying(1024),
    default_api_url character varying(1024),
    default_auth_type character varying(32),
    additional_drop_params json,
    region character varying(32),
    notes text,
    icon_data bytea,
    icon_mime_type character varying(100),
    icon_size integer,
    icon_hash character varying(64),
    source character varying(16) DEFAULT 'builtin'::character varying,
    supports_usage_import boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_providers (
    id character varying(64),
    tenant_id character varying(255),
    key character varying(64),
    display_name character varying(255),
    category character varying(32),
    developer_url character varying(1024),
    api_key_url character varying(1024),
    pricing_url character varying(1024),
    model_catalog_url character varying(1024),
    icon_url character varying(1024),
    models_api_url character varying(1024),
    default_api_url character varying(1024),
    default_auth_type character varying(32),
    additional_drop_params json,
    notes text,
    metadata json,
    icon_data bytea,
    icon_mime_type character varying(100),
    icon_size integer,
    icon_hash character varying(64),
    icon_uploaded_at timestamp with time zone,
    enabled boolean DEFAULT true,
    is_system boolean DEFAULT false,
    region character varying(32),
    catalog_id character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying
);

CREATE TABLE IF NOT EXISTS llm_routing_group (
    id character varying(100),
    tenant_id character varying(255),
    name character varying(200),
    description text,
    routing_strategy character varying(50),
    complexity_config json,
    complexity_floor_tier character varying(20),
    mode character varying(20) DEFAULT 'chat'::character varying,
    cooldown_time integer,
    disable_cooldowns boolean,
    fallback_models json,
    context_window_fallbacks json,
    default_fallbacks json,
    required_capabilities json,
    num_retries integer,
    retry_after integer,
    stream_timeout double precision,
    max_fallbacks integer,
    routing_strategy_args json,
    max_parallel_requests integer,
    rpm_limit integer,
    tpm_limit integer,
    enabled boolean,
    custom_metadata json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying
);

CREATE TABLE IF NOT EXISTS llm_routing_group_tier (
    id character varying(36),
    tenant_id character varying(255),
    routing_group_id character varying(36),
    tier character varying(20),
    llm_model_id character varying(36),
    "position" integer DEFAULT 0,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_runner_machines (
    id character varying(100),
    tenant_id character varying(255),
    name character varying(200),
    description text,
    host character varying(255),
    port integer,
    adapter_type character varying(50),
    kube_context character varying(255),
    kube_namespace character varying(255),
    hf_token_secret character varying(255),
    default_prefill_accelerator_type character varying(50),
    default_decode_accelerator_type character varying(50),
    prefill_nodepool_labels json,
    decode_nodepool_labels json,
    kv_cache_pool_config json,
    default_tensor_parallel integer,
    status character varying(20),
    last_seen timestamp with time zone,
    last_error text,
    system_info json,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mcp_capability_snapshots (
    id character varying(64),
    tenant_id character varying(255),
    mcp_server_id character varying(255),
    snapshot_at timestamp with time zone DEFAULT now(),
    capabilities json,
    trigger character varying(32),
    content_hash character varying(64),
    is_change boolean DEFAULT false
);

CREATE TABLE IF NOT EXISTS mcp_catalog_entries (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(200),
    slug character varying(200),
    short_description text,
    description text,
    icon_url character varying(500),
    icon_data bytea,
    icon_mime_type character varying(100),
    icon_size integer,
    icon_hash character varying(64),
    repo_url character varying(500),
    runtime character varying(20),
    remote_config json,
    containerized_config json,
    env_vars json,
    tool_preview json,
    categories json,
    metadata_extra json,
    auth_pattern character varying(50),
    source character varying(20),
    enabled boolean,
    signature text,
    signature_algorithm character varying(50),
    signed_by character varying(50),
    signed_at timestamp with time zone,
    trust_tier character varying(20) DEFAULT 'unsigned'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mcp_registry_configs (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    url character varying(500),
    auth_type character varying(50),
    auth_token text,
    description text,
    enabled boolean,
    verified boolean,
    timeout integer,
    is_default boolean,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    last_sync timestamp with time zone
);

CREATE TABLE IF NOT EXISTS mcp_server_tool_fact_trust (
    tenant_id character varying(255),
    mcp_server_id character varying(255),
    tool_name character varying(255),
    trusted boolean,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    CONSTRAINT ck_mcp_server_tool_fact_trust_tool CHECK (((length((tool_name)::text) >= 1) AND (length((tool_name)::text) <= 255)))
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(200),
    description text,
    base_url character varying(500),
    mcp_endpoint_path character varying(200),
    auth_type character varying(50),
    auth_token text,
    timeout double precision,
    max_concurrent_requests integer,
    retry_attempts integer,
    retry_after_ms integer,
    failure_threshold integer,
    recovery_timeout_secs integer,
    enabled boolean,
    mcp_apps_enabled boolean DEFAULT true,
    tenant_limits json,
    tenant_governance json,
    capabilities json,
    discovered_at timestamp with time zone,
    server_info json,
    protocol_version character varying(16),
    dialect character varying(16),
    wants_listener boolean DEFAULT true,
    health_status character varying(20),
    last_health_check timestamp with time zone,
    last_health_success timestamp with time zone,
    consecutive_health_failures integer,
    health_check_error text,
    icon_data bytea,
    icon_mime_type character varying(100),
    icon_size integer,
    icon_hash character varying(64),
    icon_uploaded_at timestamp with time zone,
    idp_id character varying(255),
    region character varying(32),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying,
    service_oauth_client_id character varying(255),
    tool_pricing jsonb,
    trusted_fact_source boolean DEFAULT false,
    CONSTRAINT ck_mcp_servers_max_concurrent_requests_positive CHECK (((max_concurrent_requests IS NULL) OR (max_concurrent_requests > 0))),
    CONSTRAINT ck_mcp_servers_service_oauth_client CHECK ((((COALESCE(auth_type, 'none'::character varying))::text = 'oauth_client_credentials'::text) = (service_oauth_client_id IS NOT NULL))),
    CONSTRAINT ck_mcp_servers_tool_pricing CHECK (((tool_pricing IS NULL) OR (jsonb_typeof(tool_pricing) = 'object'::text)))
);

CREATE TABLE IF NOT EXISTS mcp_service_tokens (
    mcp_server_id character varying(255),
    tenant_id character varying(255),
    oauth_client_id character varying(255),
    client_fingerprint character varying(64),
    encrypted_access_token text,
    token_type character varying(32) DEFAULT 'Bearer'::character varying,
    scope text,
    expires_at timestamp with time zone,
    obtained_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS media_files (
    id character varying(64),
    tenant_id character varying(255),
    kind character varying(40),
    mime_type character varying(120),
    size_bytes bigint,
    content_hash character varying(64),
    object_key character varying(1024),
    storage_bucket_override character varying(255),
    chat_id character varying(64),
    model_id character varying(100),
    actor_id character varying(255),
    display_name character varying(500),
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    deleted_at timestamp with time zone,
    access_count integer DEFAULT 0,
    last_accessed_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS network_bridge_enrolments (
    tenant_id character varying(255),
    id character varying(32),
    network_id character varying(32),
    public_key character varying(43),
    spiffe_id character varying(2048),
    uses_left integer,
    expires_at timestamp with time zone,
    created_at timestamp with time zone,
    created_by character varying(255),
    CONSTRAINT ck_network_bridge_enrolments_proof CHECK (((public_key IS NULL) <> (spiffe_id IS NULL))),
    CONSTRAINT ck_network_bridge_enrolments_uses CHECK (((uses_left >= 0) AND (uses_left <= 5)))
);

CREATE TABLE IF NOT EXISTS network_bridge_root_changes (
    new_root character varying(43),
    until timestamp with time zone,
    old_root character varying(43),
    statement character varying(1024),
    stored_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS network_bridges (
    tenant_id character varying(255),
    id character varying(32),
    network_id character varying(32),
    name character varying(63),
    public_key text,
    key_fingerprint character varying(64),
    serial_newest character varying(40),
    serial_newest_used boolean DEFAULT false,
    serial_before character varying(40),
    certificate_until timestamp with time zone,
    spiffe_id character varying(2048),
    state character varying(20),
    token_by character varying(255),
    confirmed_by character varying(255),
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    version character varying(50),
    last_address character varying(45),
    last_seen_at timestamp with time zone,
    seen_by jsonb,
    enrolled_at timestamp with time zone,
    serials_replaced jsonb,
    too_old_at timestamp with time zone,
    figures jsonb,
    CONSTRAINT ck_network_bridges_revoked CHECK ((((state)::text = 'revoked'::text) = (revoked_at IS NOT NULL))),
    CONSTRAINT ck_network_bridges_state CHECK (((state)::text = ANY ((ARRAY['waiting'::character varying, 'active'::character varying, 'revoked'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS notification_channels (
    id character varying(64),
    tenant_id character varying(255),
    name character varying(255),
    kind character varying(32),
    config_encrypted text,
    enabled boolean DEFAULT true,
    consecutive_failures integer DEFAULT 0,
    last_success_at timestamp with time zone,
    last_failure_at timestamp with time zone,
    last_error text,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_nchan_kind CHECK (((kind)::text = ANY ((ARRAY['slack_webhook'::character varying, 'webhook'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id character varying(64),
    tenant_id character varying(255),
    subscription_id character varying(64),
    channel_id character varying(64),
    inbox_event_id character varying(64),
    inbox_item_id character varying(64),
    fingerprint character varying(512),
    status character varying(16),
    attempts integer DEFAULT 0,
    next_attempt_at timestamp with time zone,
    last_error text,
    sent_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_ndel_status CHECK (((status)::text = ANY ((ARRAY['sent'::character varying, 'failed'::character varying, 'coalesced'::character varying, 'skipped'::character varying, 'pending'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS notification_subscriptions (
    id character varying(64),
    tenant_id character varying(255),
    channel_id character varying(64),
    event_class character varying(32),
    severity_floor character varying(16) DEFAULT 'warning'::character varying,
    categories jsonb,
    ai_system_id character varying(255),
    coalesce_seconds integer DEFAULT 900,
    enabled boolean DEFAULT true,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_nsub_event_class CHECK (((event_class)::text = ANY ((ARRAY['inbox_item_created'::character varying, 'inbox_item_reoccurred'::character varying, 'digest_weekly'::character varying])::text[]))),
    CONSTRAINT ck_nsub_severity_floor CHECK (((severity_floor)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS notifications (
    id character varying(64),
    tenant_id character varying(255),
    user_id integer,
    notification_type character varying(50),
    title character varying(500),
    body text,
    metadata json,
    is_read boolean DEFAULT false,
    read_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS oauth_app_clients (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    app_type character varying(50),
    idp_id character varying(255),
    client_id character varying(500),
    encrypted_client_secret text,
    redirect_uri text,
    scopes json,
    client_type character varying(50),
    supports_pkce boolean,
    allowed_grant_types json,
    description text,
    registered_at timestamp with time zone DEFAULT now(),
    registered_by character varying(50),
    last_used timestamp with time zone,
    is_active boolean DEFAULT true,
    auto_registered boolean DEFAULT false,
    registration_client_uri character varying(500),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    registration_access_token_sha256 character varying(64),
    registration_metadata json,
    token_audience text,
    CONSTRAINT ck_oauth_app_clients_redirect_uri CHECK (((redirect_uri !~ '[#[:space:]]'::text) AND ((redirect_uri ~ '^https?://[^/?]+'::text) OR (redirect_uri ~ '^[a-z][a-z0-9+-]*(\.[a-z0-9][a-z0-9+-]*)+:/([^/]|$)'::text))))
);

CREATE TABLE IF NOT EXISTS oauth_cimd_clients (
    id character varying(255),
    tenant_id character varying(255),
    idp_id character varying(255),
    cimd_url character varying(2048),
    idp_client_id character varying(512),
    idp_client_secret_encrypted text,
    doc json,
    doc_fetched_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS oauth_facade_clients (
    id character varying(255),
    tenant_id character varying(255),
    idp_id character varying(255),
    client_id character varying(512),
    redirect_uris json,
    token_endpoint_auth_method character varying(64),
    client_name character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    gateway_user_id character varying(255),
    idp_user_id character varying(255),
    mcp_server_id character varying(255),
    idp_id character varying(255),
    client_id character varying(500),
    encrypted_client_secret text,
    encrypted_access_token text,
    encrypted_refresh_token text,
    token_type character varying(50),
    expires_at timestamp without time zone,
    scopes text,
    issuer character varying(500),
    revoked boolean,
    revoked_at timestamp with time zone,
    created_at timestamp without time zone DEFAULT now(),
    last_refreshed_at timestamp without time zone,
    refresh_count integer,
    last_actor_agent_id character varying(255),
    last_used_by_agent_at timestamp with time zone,
    updated_at timestamp without time zone DEFAULT now(),
    credential_generation uuid DEFAULT gen_random_uuid()
);

CREATE TABLE IF NOT EXISTS observed_agent_events (
    id character varying(255),
    tenant_id character varying(255),
    event_id character varying(255),
    collector_id character varying(255),
    device_id character varying(128),
    device_name character varying(255),
    client character varying(64),
    session_id character varying(255),
    tool_name character varying(255),
    tool_kind character varying(16) DEFAULT 'builtin'::character varying,
    mcp_server character varying(255),
    phase character varying(8),
    decision character varying(16),
    occurred_at timestamp with time zone,
    duration_ms integer,
    exit_status integer,
    project character varying(255),
    source character varying(32) DEFAULT 'endpoint'::character varying,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS outbound_allowed_addresses (
    id character varying(36),
    address character varying(255),
    reason character varying(500),
    added_by character varying(255),
    added_at timestamp with time zone,
    expires_at timestamp with time zone,
    CONSTRAINT ck_outbound_allowed_addresses_said CHECK (((length((address)::text) > 0) AND (length((reason)::text) > 0)))
);

CREATE TABLE IF NOT EXISTS platform_measurement_changes (
    id character varying(64),
    metric_keys jsonb,
    bases jsonb,
    reason text,
    introduced_in_version character varying(32),
    platform_version character varying(64),
    applied_at timestamp with time zone DEFAULT now(),
    epochs_written integer DEFAULT 0
);

CREATE TABLE IF NOT EXISTS platform_settings (
    id character varying(32),
    global_key_allowed_target_tenants json,
    updated_at timestamp with time zone DEFAULT now(),
    updated_by character varying(255),
    system_admin_second_factor_required boolean
);

CREATE TABLE IF NOT EXISTS policy_bundle_versions (
    id character varying(255),
    tenant_id character varying(255),
    bundle_id character varying(255),
    version integer,
    documents json,
    documents_digest character varying(80),
    plan_digest character varying(80),
    action character varying(16),
    rollback_of integer,
    summary json,
    message text,
    source character varying(16),
    source_ref character varying(500),
    applied_at timestamp with time zone,
    applied_by character varying(255),
    channel character varying(32),
    CONSTRAINT ck_policy_bundle_versions_action CHECK (((action)::text = ANY ((ARRAY['apply'::character varying, 'rollback'::character varying])::text[]))),
    CONSTRAINT ck_policy_bundle_versions_rollback_of CHECK ((((action)::text = 'rollback'::text) = (rollback_of IS NOT NULL))),
    CONSTRAINT ck_policy_bundle_versions_source CHECK (((source)::text = ANY ((ARRAY['api'::character varying, 'ci_cd'::character varying, 'admin_ui'::character varying, 'cli'::character varying])::text[]))),
    CONSTRAINT ck_policy_bundle_versions_version CHECK ((version >= 1))
);

CREATE TABLE IF NOT EXISTS policy_bundles (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(63),
    description text,
    labels json,
    scope_group_id character varying(255),
    active_version integer,
    latest_version integer,
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_policy_bundles_active_version CHECK (((active_version IS NULL) OR ((active_version >= 1) AND (active_version <= latest_version)))),
    CONSTRAINT ck_policy_bundles_latest_version CHECK ((latest_version >= 0))
);

CREATE TABLE IF NOT EXISTS policy_templates (
    id character varying(255),
    name character varying(255),
    description text,
    category character varying(100),
    tags json,
    is_system boolean,
    tenant_id character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    documents json,
    CONSTRAINT ck_policy_templates_category CHECK (((category)::text = ANY ((ARRAY['compliance'::character varying, 'security'::character varying, 'cost'::character varying, 'development'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS portal_email_outbox (
    id character varying(64),
    tenant_id character varying(255),
    kind character varying(32),
    to_email character varying(255),
    sealed_token text,
    token_expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    attempts integer DEFAULT 0,
    sent_at timestamp with time zone,
    failed_at timestamp with time zone,
    last_error text,
    CONSTRAINT ck_portal_email_outbox_kind CHECK (((kind)::text = ANY ((ARRAY['verify_email'::character varying, 'account_exists'::character varying])::text[]))),
    CONSTRAINT ck_portal_email_outbox_link_expiry CHECK ((((kind)::text = 'verify_email'::text) = (token_expires_at IS NOT NULL))),
    CONSTRAINT ck_portal_email_outbox_token_cleared CHECK (((sealed_token IS NULL) OR ((sent_at IS NULL) AND (failed_at IS NULL)))),
    CONSTRAINT ck_portal_email_outbox_token_only_for_links CHECK ((((kind)::text = 'verify_email'::text) OR (sealed_token IS NULL)))
);

CREATE TABLE IF NOT EXISTS portal_signup_tokens (
    id character varying(64),
    tenant_id character varying(255),
    purpose character varying(16),
    token_sha256 character varying(64),
    email character varying(255),
    invited_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    consumed_at timestamp with time zone,
    revoked_at timestamp with time zone,
    end_user_id integer,
    grants jsonb DEFAULT '[]'::jsonb,
    CONSTRAINT ck_portal_signup_tokens_expiry CHECK ((expires_at > created_at)),
    CONSTRAINT ck_portal_signup_tokens_grants CHECK (((jsonb_typeof(grants) = 'array'::text) AND (((purpose)::text = 'invite'::text) OR (jsonb_array_length(grants) = 0)))),
    CONSTRAINT ck_portal_signup_tokens_invited_by CHECK ((((purpose)::text = 'invite'::text) = (invited_by IS NOT NULL))),
    CONSTRAINT ck_portal_signup_tokens_purpose CHECK (((purpose)::text = ANY ((ARRAY['verify_email'::character varying, 'invite'::character varying])::text[]))),
    CONSTRAINT ck_portal_signup_tokens_sha256 CHECK (((token_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);

CREATE TABLE IF NOT EXISTS private_network_addresses (
    tenant_id character varying(255),
    id character varying(32),
    network_id character varying(32),
    address character varying(255),
    ports integer[],
    state character varying(20) DEFAULT 'open'::character varying,
    note character varying(500),
    changed_at timestamp with time zone,
    changed_by character varying(255),
    CONSTRAINT ck_private_network_addresses_network CHECK (((network_id IS NOT NULL) OR ((state)::text = 'closed'::text))),
    CONSTRAINT ck_private_network_addresses_state CHECK (((state)::text = ANY ((ARRAY['open'::character varying, 'closed'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS private_networks (
    tenant_id character varying(255),
    id character varying(32),
    name character varying(100),
    way character varying(20) DEFAULT 'bridge'::character varying,
    state character varying(20) DEFAULT 'active'::character varying,
    ca_certificates text,
    second_person boolean DEFAULT false,
    renew_within_days integer DEFAULT 30,
    created_at timestamp with time zone,
    created_by character varying(255),
    CONSTRAINT ck_private_networks_name CHECK ((length((name)::text) > 0)),
    CONSTRAINT ck_private_networks_renew CHECK (((renew_within_days >= 1) AND (renew_within_days <= 90))),
    CONSTRAINT ck_private_networks_state CHECK (((state)::text = ANY ((ARRAY['active'::character varying, 'deleting'::character varying])::text[]))),
    CONSTRAINT ck_private_networks_way CHECK (((way)::text = ANY ((ARRAY['bridge'::character varying, 'private_link'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS prompt_cache_policies (
    id character varying(50),
    tenant_id character varying(255),
    name character varying(255),
    description text,
    enabled boolean DEFAULT true,
    strategy character varying(40) DEFAULT 'tools_and_system'::character varying,
    ttl_seconds integer DEFAULT 300,
    min_request_tokens integer DEFAULT 1024,
    sticky_routing boolean DEFAULT true,
    volatile_patterns json DEFAULT '[]'::json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS proxy_logs (
    id character varying(255),
    tenant_id character varying(255),
    "timestamp" timestamp with time zone DEFAULT now(),
    proxy_type character varying(20),
    proxy_subtype character varying(50),
    skill_id character varying(255),
    skill_execution_id character varying(255),
    correlation_id character varying(255),
    parent_request_id character varying(255),
    request_id character varying(255),
    trace_root_kind character varying(32),
    trace_continuity character varying(32),
    source character varying(16) DEFAULT 'gateway'::character varying,
    record_id character varying(64),
    run_end_state character varying(24),
    outcome_id character varying(128),
    region_routed_to character varying(32),
    residency_class character varying(32),
    compliance_tags jsonb,
    guardrail_blocked boolean DEFAULT false,
    argument_policy_denied boolean DEFAULT false,
    pii_detected boolean DEFAULT false,
    is_auth_event boolean DEFAULT false,
    gateway_user_id character varying(255),
    gateway_user_username character varying(255),
    idp_user_id character varying(255),
    idp_user_username character varying(255),
    idp_user_email character varying(255),
    end_user_session_id character varying(255),
    resource_group_id character varying(255),
    api_key_id character varying(255),
    api_key_name character varying(255),
    client_ip character varying(45),
    user_agent text,
    server_id character varying(255),
    idp_server_id character varying(255),
    http_method character varying(10),
    endpoint text,
    target_url text,
    request_size_bytes integer,
    request_headers text,
    request_body_preview text,
    http_status_code integer,
    response_size_bytes integer,
    response_headers text,
    response_body_preview text,
    success boolean,
    error_message text,
    error_type character varying(100),
    duration_ms double precision,
    mcp_method character varying(100),
    mcp_request_id character varying(255),
    mcp_capability_name character varying(255),
    llm_model_requested character varying(200),
    llm_model_used character varying(200),
    llm_provider character varying(100),
    llm_prompt_tokens integer,
    llm_completion_tokens integer,
    llm_total_tokens integer,
    llm_streaming boolean,
    llm_temperature double precision,
    llm_max_tokens integer,
    llm_function_calling boolean,
    llm_used_fallback boolean,
    llm_fallback_reason character varying(100),
    llm_estimated_cost_usd double precision,
    media_images_generated integer,
    media_audio_chars bigint,
    media_audio_seconds_input double precision,
    media_video_seconds_output double precision,
    llm_cache_hit boolean,
    llm_cache_layer character varying(20),
    llm_tokens_saved integer,
    llm_cache_similarity_score double precision,
    prompt_cache_write_tokens integer,
    prompt_cache_read_tokens integer,
    prompt_cache_savings_usd numeric(12,6),
    llm_context_tokens integer,
    rag_enabled boolean,
    rag_chunks_retrieved integer,
    rag_context_tokens integer,
    rag_collection_ids character varying(1024),
    prompt_fingerprint character varying(64),
    rag_top_similarity_score double precision,
    rag_retrieval_duration_ms double precision,
    oauth_flow_type character varying(50),
    oauth_scope text,
    root_task_id character varying(64),
    delegation_depth integer,
    current_task_id character varying(64),
    parent_task_id character varying(64),
    a2a_protocol_version character varying(8),
    a2a_task_state character varying(32),
    agent_impl_name character varying(64),
    agent_impl_version character varying(64),
    agent_impl_build character varying(128),
    agent_impl_source character varying(16),
    client_label character varying(64),
    actor_agent_id character varying(255),
    subject_id character varying(255),
    subject_kind character varying(16),
    agent_authz_decision character varying(20),
    agent_grant_id character varying(255),
    semantic_policy_id character varying(255),
    step_id character varying(64),
    step_name character varying(128),
    turn_id character varying(64),
    turn_seq integer,
    argument_policy_id character varying(64),
    guardrail_config_id character varying(64),
    guardrail_check character varying(48),
    guardrail_action character varying(16),
    guardrails_degraded jsonb,
    guardrails_skipped jsonb,
    autonomy_level character varying(24),
    autonomy_provenance character varying(24),
    consumed_approval_request_id character varying(64),
    pre_action_state jsonb,
    chain_id character varying(64),
    chain_seq bigint,
    prev_hash character varying(64),
    row_hash character varying(64),
    chain_version character varying(8),
    bodies_pruned_at timestamp with time zone,
    erased_at timestamp with time zone,
    upstream_request_id character varying(128),
    request_content_hash character varying(64),
    response_content_hash character varying(64),
    trace_id character varying(32),
    span_id character varying(16),
    server_version character varying(64),
    tool_definition_hash character varying(64),
    deciding_model character varying(255),
    custom_metadata json,
    tags json,
    created_at timestamp with time zone DEFAULT now(),
    credential_kind character varying(16),
    credential_assurance character varying(16),
    credential_ref character varying(512),
    credential_policy_outcome character varying(16),
    pii_placeholder_kids jsonb,
    tool_cost_usd numeric(18,8),
    tool_unpriced boolean,
    priced_kind character varying(16),
    tool_charge_waived boolean,
    tool_list_currency character varying(3),
    tool_list_price numeric(24,8),
    tool_fx_rate numeric(30,18),
    source_network character varying(64),
    network_class character varying(16),
    network_label character varying(64),
    outcome_basis jsonb,
    outcome_basis_clear jsonb,
    outcome_basis_conformance character varying(16),
    run_policy_decisions jsonb,
    plan_count integer,
    plan_counted_at timestamp with time zone,
    CONSTRAINT ck_proxy_logs_agent_impl_source CHECK (((agent_impl_source)::text = ANY ((ARRAY['token'::character varying, 'mcp_client_info'::character varying, 'baggage'::character varying, 'header'::character varying])::text[]))),
    CONSTRAINT ck_proxy_logs_chain_version CHECK (((chain_version)::text = 'v6'::text)),
    CONSTRAINT ck_proxy_logs_credential_assurance CHECK (((credential_assurance IS NULL) OR ((credential_assurance)::text = ANY ((ARRAY['key'::character varying, 'bound_key'::character varying, 'workload'::character varying, 'workload_pop'::character varying])::text[])))),
    CONSTRAINT ck_proxy_logs_credential_kind CHECK (((credential_kind IS NULL) OR ((credential_kind)::text = ANY ((ARRAY['api_key'::character varying, 'workload_token'::character varying, 'x509_svid'::character varying, 'brutor_token'::character varying, 'human_session'::character varying, 'mcp_oauth_token'::character varying, 'platform_service'::character varying, 'anonymous'::character varying])::text[])))),
    CONSTRAINT ck_proxy_logs_credential_outcome CHECK (((credential_policy_outcome IS NULL) OR ((credential_policy_outcome)::text = ANY ((ARRAY['met'::character varying, 'below_policy'::character varying, 'refused'::character varying, 'exempt'::character varying])::text[])))),
    CONSTRAINT ck_proxy_logs_network_class CHECK (((network_class IS NULL) OR ((network_class)::text = ANY ((ARRAY['loopback'::character varying, 'private'::character varying, 'cgnat'::character varying, 'link_local'::character varying, 'cloud'::character varying, 'other'::character varying])::text[])))),
    CONSTRAINT ck_proxy_logs_network_pair CHECK ((((source_network IS NULL) = (network_class IS NULL)) OR (erased_at IS NOT NULL))),
    CONSTRAINT ck_proxy_logs_outcome_basis_clear_object CHECK (((outcome_basis_clear IS NULL) OR ((jsonb_typeof(outcome_basis_clear) = 'object'::text) AND (outcome_basis IS NOT NULL)))),
    CONSTRAINT ck_proxy_logs_outcome_basis_conformance CHECK (((outcome_basis_conformance IS NULL) OR ((outcome_basis_conformance)::text = ANY ((ARRAY['none'::character varying, 'ok'::character varying, 'capped'::character varying, 'missing'::character varying, 'invalid'::character varying])::text[])))),
    CONSTRAINT ck_proxy_logs_outcome_basis_needs_outcome CHECK ((((outcome_basis IS NULL) AND (outcome_basis_conformance IS NULL)) OR (outcome_id IS NOT NULL))),
    CONSTRAINT ck_proxy_logs_outcome_basis_object CHECK (((outcome_basis IS NULL) OR (jsonb_typeof(outcome_basis) = 'object'::text))),
    CONSTRAINT ck_proxy_logs_outcome_basis_sealed_form CHECK (((outcome_basis IS NULL) OR ((NOT (outcome_basis ? 'raw'::text)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]."id"'::jsonpath)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]?((!(exists (@."id_hmac")) || @."id_hmac".type() != "string") || !(@."id_hmac" like_regex "^rid1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$"))'::jsonpath)) AND ((NOT (outcome_basis ? 'raw_hmac'::text)) OR ((outcome_basis ->> 'raw_hmac'::text) ~ '^rraw1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$'::text)) AND ((NOT (outcome_basis ? 'basis_signature'::text)) OR ((jsonb_typeof((outcome_basis -> 'basis_signature'::text)) = 'object'::text) AND (NOT jsonb_path_exists(outcome_basis, '$."basis_signature"?(((((exists (@.keyvalue()?(!(@."key" == "verdict" || @."key" == "kid"))) || !(exists (@."verdict"))) || @."verdict".type() != "string") || !((@."verdict" == "verified" || @."verdict" == "invalid") || @."verdict" == "absent")) || exists (@."kid") && ((@."kid".type() != "string" || !(@."kid" like_regex "^[A-Za-z0-9._-]{1,64}$")) || @."verdict" == "absent")) || @."verdict" == "verified" && !(exists (@."kid")))'::jsonpath)))) AND (NOT jsonb_path_exists(outcome_basis, '$.keyvalue()?(!((((((((((@."key" == "carrier" || @."key" == "received_at") || @."key" == "basis_signature") || @."key" == "raw_hmac") || @."key" == "problem") || @."key" == "records") || @."key" == "as_of") || @."key" == "ruleset") || @."key" == "expires") || @."key" == "expires_effective") || @."key" == "missing"))'::jsonpath)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]?(@.type() != "object" || exists (@.keyvalue()?(!((@."key" == "kind" || @."key" == "id_hmac") || @."key" == "version"))))'::jsonpath))))),
    CONSTRAINT ck_proxy_logs_priced_kind CHECK (((priced_kind IS NULL) OR ((priced_kind)::text = ANY ((ARRAY['tool'::character varying, 'resource'::character varying, 'prompt'::character varying, 'skill'::character varying, 'a2a_task'::character varying])::text[])))),
    CONSTRAINT ck_proxy_logs_priced_kind_state CHECK (((priced_kind IS NULL) = ((tool_cost_usd IS NULL) AND (tool_unpriced IS NULL) AND (tool_charge_waived IS NULL)))),
    CONSTRAINT ck_proxy_logs_run_policy_decisions_sealed_form CHECK (((run_policy_decisions IS NULL) OR ((jsonb_typeof(run_policy_decisions) = 'array'::text) AND (jsonb_array_length(run_policy_decisions) >= 1) AND (NOT jsonb_path_exists(run_policy_decisions, '$[*]?(((((((((((((((((((((((((((((((((((@.type() != "object" || exists (@.keyvalue()?(!((((((((((@."key" == "seq" || @."key" == "policy_id") || @."key" == "policy_version") || @."key" == "ai_system_id") || @."key" == "kind") || @."key" == "mode") || @."key" == "verdict") || @."key" == "reason") || @."key" == "relied_on_seqs") || @."key" == "correlation_ref") || @."key" == "decided_at")))) || !(exists (@."seq"))) || @."seq".type() != "number") || @."seq" < 1) || @."seq" > 100000) || @."seq" != @."seq".floor()) || !(exists (@."policy_id"))) || @."policy_id".type() != "string") || !(@."policy_id" like_regex "^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")) || !(exists (@."policy_version"))) || @."policy_version".type() != "number") || @."policy_version" < 1) || @."policy_version" > 2147483647) || @."policy_version" != @."policy_version".floor()) || !(exists (@."ai_system_id"))) || @."ai_system_id".type() != "string") || !(@."ai_system_id" like_regex "^.{1,255}$" flag "s")) || !(exists (@."kind"))) || @."kind".type() != "string") || !(((((((@."kind" == "requires" || @."kind" == "forbids_after") || @."kind" == "at_most") || @."kind" == "sum_at_most") || @."kind" == "exclusive") || @."kind" == "once_per") || @."kind" == "consumes") || @."kind" == "confines")) || !(exists (@."mode"))) || @."mode".type() != "string") || !(@."mode" == "audit" || @."mode" == "enforce")) || !(exists (@."verdict"))) || @."verdict".type() != "string") || !(((@."verdict" == "pass" || @."verdict" == "deny") || @."verdict" == "approval_required") || @."verdict" == "warn")) || exists (@."reason") && (@."reason".type() != "string" || !(@."reason" like_regex "^[a-z_]{1,32}$"))) || !(exists (@."relied_on_seqs"))) || @."relied_on_seqs".type() != "array") || @."relied_on_seqs".size() > 64) || exists (@."relied_on_seqs"[*]?(((@.type() != "number" || @ < 1) || @ > 100000) || @ != @.floor()))) || exists (@."correlation_ref") && (@."correlation_ref".type() != "string" || !(@."correlation_ref" like_regex "^(.{1,128}){1,4}$" flag "s"))) || !(exists (@."decided_at"))) || @."decided_at".type() != "string") || !(@."decided_at" like_regex "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{6}Z$"))'::jsonpath))))),
    CONSTRAINT ck_proxy_logs_tool_charge_waived CHECK (((tool_charge_waived IS NULL) OR (tool_charge_waived AND (tool_cost_usd IS NULL) AND (tool_unpriced IS NULL)))),
    CONSTRAINT ck_proxy_logs_tool_cost_nonneg CHECK (((tool_cost_usd IS NULL) OR (tool_cost_usd >= (0)::numeric))),
    CONSTRAINT ck_proxy_logs_tool_list_state CHECK ((((tool_list_currency IS NULL) = (tool_list_price IS NULL)) AND ((tool_list_currency IS NULL) = (tool_fx_rate IS NULL)) AND ((tool_list_currency IS NULL) = ((tool_cost_usd IS NULL) AND (tool_charge_waived IS NULL))))),
    CONSTRAINT ck_proxy_logs_tool_list_values CHECK (((tool_list_currency IS NULL) OR ((length((tool_list_currency)::text) = 3) AND (upper((tool_list_currency)::text) = (tool_list_currency)::text) AND (tool_list_price >= (0)::numeric) AND (tool_fx_rate > (0)::numeric) AND (((tool_list_currency)::text <> 'USD'::text) OR (tool_fx_rate = (1)::numeric))))),
    CONSTRAINT ck_proxy_logs_tool_price_state CHECK ((((tool_unpriced IS NULL) OR tool_unpriced) AND (NOT ((tool_cost_usd IS NOT NULL) AND (tool_unpriced IS NOT NULL)))))
);

CREATE TABLE IF NOT EXISTS proxy_metrics (
    id character varying(255),
    tenant_id character varying(255),
    "timestamp" timestamp with time zone,
    proxy_type character varying(20),
    source character varying(40) DEFAULT 'gateway'::character varying,
    request_id character varying(255),
    correlation_id character varying(255),
    end_user_type character varying(20),
    end_user_username character varying(255),
    gateway_user_id character varying(255),
    gateway_username character varying(255),
    client_ip character varying(45),
    user_agent_hash character varying(64),
    server_id character varying(255),
    virtual_server_id character varying(255),
    server_url text,
    http_method character varying(10),
    endpoint text,
    endpoint_category character varying(50),
    total_duration_ms double precision,
    connect_time_ms double precision,
    handshake_time_ms double precision,
    processing_time_ms double precision,
    response_time_ms double precision,
    request_size_bytes integer,
    response_size_bytes integer,
    request_headers_count integer,
    response_headers_count integer,
    http_status_code integer,
    success boolean,
    error_type character varying(100),
    error_category character varying(50),
    retry_count integer,
    mcp_data json,
    llm_data json,
    oauth_data json,
    virtual_mcp_data json,
    skill_data json,
    dns_resolution_time_ms double precision,
    ssl_handshake_time_ms double precision,
    tcp_connect_time_ms double precision,
    server_response_headers text,
    cache_hit boolean,
    rate_limited boolean,
    authentication_time_ms double precision,
    memory_usage_mb double precision,
    cpu_usage_percent double precision,
    request_hour integer,
    request_day_of_week integer,
    timezone_offset integer
);

CREATE TABLE IF NOT EXISTS resource_group_agent_cards (
    id character varying(255),
    resource_group_id character varying(255),
    agent_card_id character varying(255),
    limits json,
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_agent_members (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    agent_id character varying(255),
    group_id character varying(255),
    role character varying(50),
    added_by character varying(255),
    joined_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS resource_group_agent_skills (
    id character varying(255),
    resource_group_id character varying(255),
    agent_skill_id character varying(255),
    created_at timestamp with time zone,
    created_by character varying(255),
    limits json,
    governance json,
    version_pinned boolean DEFAULT false,
    pinned_skill_name character varying(255),
    CONSTRAINT ck_rgas_pinned_name CHECK ((version_pinned = (pinned_skill_name IS NOT NULL)))
);

CREATE TABLE IF NOT EXISTS resource_group_argument_policies (
    resource_group_id character varying(255),
    argument_policy_id character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS resource_group_cache_configs (
    resource_group_id character varying(255),
    cache_config_id character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_deployment_machines (
    id character varying(255),
    resource_group_id character varying(255),
    machine_id character varying(100),
    created_at timestamp with time zone,
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_end_user_groups (
    resource_group_id character varying(255),
    end_user_group_id character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_guardrails (
    resource_group_id character varying(255),
    guardrail_config_id character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_kb_collections (
    resource_group_id character varying(255),
    kb_collection_id character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_kb_connectors (
    resource_group_id character varying(255),
    kb_connector_id character varying(255),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS resource_group_llm_governance (
    id character varying(255),
    tenant_id character varying(255),
    resource_group_id character varying(255),
    llm_model_id character varying(255),
    governance json,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_llm_models (
    id character varying(255),
    resource_group_id character varying(255),
    llm_model_id character varying(255),
    created_at timestamp with time zone,
    created_by character varying(255),
    limits json,
    portal_visible boolean DEFAULT true,
    auto_bound boolean DEFAULT false,
    bound_via_routing_group_id character varying(100),
    CONSTRAINT ck_rg_llm_models_derived CHECK (((bound_via_routing_group_id IS NULL) OR ((auto_bound = false) AND (portal_visible = false))))
);

CREATE TABLE IF NOT EXISTS resource_group_mcp_capabilities (
    id character varying(255),
    tenant_id character varying(255),
    resource_group_id character varying(255),
    server_config_id character varying(255),
    capability_type character varying(50),
    capability_name character varying(500),
    access character varying(20),
    approval_timeout_seconds integer,
    created_at timestamp with time zone,
    updated_at timestamp with time zone,
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_memberships (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    user_id integer,
    group_id character varying(255),
    role character varying(50),
    added_by character varying(50),
    joined_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS resource_group_prompt_cache_policies (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    resource_group_id character varying(50),
    prompt_cache_policy_id character varying(50),
    model_id character varying(50)
);

CREATE TABLE IF NOT EXISTS resource_group_semantic_policies (
    resource_group_id character varying(255),
    semantic_policy_id character varying(255)
);

CREATE TABLE IF NOT EXISTS resource_group_server_configs (
    id character varying(255),
    resource_group_id character varying(255),
    server_config_id character varying(255),
    created_at timestamp with time zone,
    created_by character varying(255),
    limits json
);

CREATE TABLE IF NOT EXISTS resource_groups (
    id character varying(255),
    tenant_id character varying(255),
    parent_group_id character varying(255),
    hierarchy_level integer,
    hierarchy_path character varying(1000),
    inherit_from_parent boolean,
    name character varying(255),
    display_name character varying(255),
    description text,
    icon character varying(100),
    color character varying(50),
    group_type grouptype,
    system_kind character varying(24),
    baseline_opt_out boolean DEFAULT false,
    autonomy_level character varying(24),
    replay_suite_id character varying(64),
    operating_envelope json,
    declared_outcomes jsonb,
    run_idle_timeout_seconds integer,
    approval_window_seconds integer,
    owner character varying(255),
    intended_use text,
    intended_client_labels json,
    intended_client_systems json,
    enforce_accepted_callers boolean DEFAULT false,
    lifecycle_stage character varying(32),
    rollup_exclusion jsonb,
    successor_system_id character varying(255),
    no_successor_declared boolean,
    is_active boolean,
    is_system boolean,
    llm_global_limits json,
    mcp_global_limits json,
    llm_global_governance json,
    mcp_global_governance json,
    skill_global_governance json,
    skill_global_limits json,
    a2a_global_limits json,
    media_global_limits json,
    media_global_governance json,
    a2a_global_governance json,
    eu_ai_act_risk_tier character varying(32),
    eu_ai_act_role character varying(40),
    phi_resource boolean DEFAULT false,
    sensitive_data boolean DEFAULT false,
    source character varying(16) DEFAULT 'manual'::character varying,
    source_external_id character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying,
    identity_policy jsonb,
    run_continuity character varying(32) DEFAULT 'optional'::character varying,
    approval_reminder_percent smallint,
    approval_escalation_percent smallint,
    delegate_basis_health boolean DEFAULT false,
    a2a_pending_timeout_seconds integer,
    enforce_declared_skills boolean DEFAULT false,
    skill_activation character varying(16) DEFAULT 'optional'::character varying,
    skill_activation_ttl_secs integer DEFAULT 1800,
    paused_by_plan boolean,
    plan_keep_order integer,
    CONSTRAINT ck_resource_groups_a2a_pending_timeout CHECK (((a2a_pending_timeout_seconds IS NULL) OR ((a2a_pending_timeout_seconds >= 60) AND (a2a_pending_timeout_seconds <= 86400)))),
    CONSTRAINT ck_resource_groups_ai_system_lifecycle_stage CHECK (((group_type IS NULL) OR (group_type <> 'AI_SYSTEM'::grouptype) OR (lifecycle_stage IS NOT NULL))),
    CONSTRAINT ck_resource_groups_approval_escalation CHECK (((approval_escalation_percent IS NULL) OR ((approval_escalation_percent >= 0) AND (approval_escalation_percent <= 99)))),
    CONSTRAINT ck_resource_groups_approval_escalation_after_reminder CHECK (((approval_reminder_percent IS NULL) OR (approval_escalation_percent IS NULL) OR (approval_reminder_percent = 0) OR (approval_escalation_percent = 0) OR (approval_escalation_percent > approval_reminder_percent))),
    CONSTRAINT ck_resource_groups_approval_reminder CHECK (((approval_reminder_percent IS NULL) OR ((approval_reminder_percent >= 0) AND (approval_reminder_percent <= 99)))),
    CONSTRAINT ck_resource_groups_approval_window CHECK (((approval_window_seconds IS NULL) OR ((approval_window_seconds >= 60) AND (approval_window_seconds <= 604800)))),
    CONSTRAINT ck_resource_groups_run_continuity CHECK (((run_continuity)::text = ANY ((ARRAY['optional'::character varying, 'required_for_protected'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_resource_groups_skill_activation CHECK (((skill_activation)::text = ANY ((ARRAY['optional'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_resource_groups_skill_activation_needs_continuity CHECK ((((skill_activation)::text <> 'required'::text) OR ((run_continuity)::text = 'required'::text))),
    CONSTRAINT ck_resource_groups_skill_activation_ttl_secs CHECK (((skill_activation_ttl_secs >= 60) AND (skill_activation_ttl_secs <= 86400)))
);

CREATE TABLE IF NOT EXISTS router_cache_configs (
    tenant_id character varying(64),
    enabled boolean DEFAULT true,
    ttl_secs integer DEFAULT 300,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT router_cache_configs_ttl_range CHECK (((ttl_secs >= 0) AND (ttl_secs <= 86400)))
);

CREATE TABLE IF NOT EXISTS run_event_facts (
    tenant_id character varying(255),
    root_task_id character varying(255),
    seq integer,
    proxy_log_id character varying(255),
    decided_at timestamp with time zone,
    durability character varying(8),
    ai_system_id character varying(255),
    action character varying(512),
    decision character varying(16),
    phase character varying(16),
    provenance character varying(24),
    occurred_at timestamp with time zone,
    inputs jsonb,
    facts jsonb,
    facts_state character varying(16),
    inputs_hmac_kid character varying(48),
    facts_hmac_kid character varying(48),
    final_reason character varying(32),
    activation_ids text[] DEFAULT '{}'::text[],
    CONSTRAINT ck_run_event_facts_decision CHECK (((decision)::text = ANY ((ARRAY['allowed'::character varying, 'refused'::character varying, 'held'::character varying])::text[]))),
    CONSTRAINT ck_run_event_facts_delegate CHECK ((((provenance)::text <> 'delegate_reported'::text) OR COALESCE((((action)::text ~ '^a2a:.+$'::text) AND ((decision)::text = 'allowed'::text) AND (inputs IS NULL) AND (inputs_hmac_kid IS NULL) AND (facts_hmac_kid IS NULL) AND ((facts IS NULL) OR ((jsonb_typeof((facts -> 'dependency_id'::text)) = 'string'::text) AND ((length((facts ->> 'dependency_id'::text)) >= 1) AND (length((facts ->> 'dependency_id'::text)) <= 255)) AND (jsonb_typeof((facts -> 'delegate_system_id'::text)) = 'string'::text) AND ((length((facts ->> 'delegate_system_id'::text)) >= 1) AND (length((facts ->> 'delegate_system_id'::text)) <= 255)) AND ((facts - ARRAY['dependency_id'::text, 'delegate_system_id'::text, 'outcome_id'::text, 'outcome_conformance'::text, 'basis_conformance'::text, 'records'::text, 'as_of'::text, 'ruleset'::text, 'expires'::text]) = '{}'::jsonb) AND CASE WHEN ((facts_state)::text = 'none'::text) THEN ((facts - ARRAY['dependency_id'::text, 'delegate_system_id'::text]) = '{}'::jsonb) ELSE ((jsonb_typeof((facts -> 'outcome_id'::text)) = 'string'::text) AND ((length((facts ->> 'outcome_id'::text)) >= 1) AND (length((facts ->> 'outcome_id'::text)) <= 128)) AND (jsonb_typeof((facts -> 'outcome_conformance'::text)) = 'string'::text) AND ((facts ->> 'outcome_conformance'::text) = ANY (ARRAY['declared'::text, 'undeclared'::text])) AND ((facts ? 'basis_conformance'::text) = ((facts ->> 'outcome_conformance'::text) = 'declared'::text)) AND ((NOT (facts ? 'basis_conformance'::text)) OR ((jsonb_typeof((facts -> 'basis_conformance'::text)) = 'string'::text) AND ((facts ->> 'basis_conformance'::text) = ANY (ARRAY['none'::text, 'ok'::text, 'capped'::text, 'missing'::text, 'invalid'::text])))) AND ((NOT (facts ? 'records'::text)) OR ((jsonb_typeof((facts -> 'records'::text)) = 'array'::text) AND ((facts ->> 'basis_conformance'::text) IS DISTINCT FROM 'invalid'::text))) AND ((NOT (facts ? 'ruleset'::text)) OR ((jsonb_typeof((facts -> 'ruleset'::text)) = 'string'::text) AND ((facts ->> 'ruleset'::text) ~ '^[A-Za-z0-9._:-]{1,64}@[A-Za-z0-9._:+-]{1,64}$'::text))) AND ((NOT (facts ? 'as_of'::text)) OR (jsonb_typeof((facts -> 'as_of'::text)) = 'object'::text)) AND ((NOT (facts ? 'expires'::text)) OR (jsonb_typeof((facts -> 'expires'::text)) = 'object'::text))) END))), false))),
    CONSTRAINT ck_run_event_facts_durability CHECK (((durability)::text = ANY ((ARRAY['sync'::character varying, 'async'::character varying])::text[]))),
    CONSTRAINT ck_run_event_facts_facts CHECK (((facts IS NULL) OR ((jsonb_typeof(facts) = 'object'::text) AND (facts <> '{}'::jsonb) AND (jsonb_array_length(jsonb_path_query_array(facts, '$.keyvalue()'::jsonpath)) <= 16) AND (NOT jsonb_path_exists(facts, '$.keyvalue()?((!(@."key" like_regex "^[a-z][a-z0-9_]{0,63}$" flag "s") || (@."key" == "records" && @."value".type() == "array") && ((@."value".size() < 1 || @."value".size() > 8) || exists (@."value"[*]?((((((((((@.type() != "object" || exists (@.keyvalue()?((@."key" != "kind" && @."key" != "id_hmac") && @."key" != "version"))) || !(exists (@."kind"))) || !(exists (@."id_hmac"))) || !(exists (@."version"))) || @."kind".type() != "string") || !(@."kind" like_regex "^[A-Za-z0-9._-]{1,64}$")) || @."id_hmac".type() != "string") || !(@."id_hmac" like_regex "^rid1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$")) || @."version".type() != "string") || !(@."version" like_regex "^[A-Za-z0-9._:+-]{1,64}$"))))) || (@."key" != "records" || @."value".type() != "array") && ((@."value".type() == "null" || @."value".type() == "array") || @."value".type() == "object" && ((((exists (@."value".keyvalue()?(@."key" != "t" && @."key" != "h")) || exists (@."value"."t") && exists (@."value"."h")) || !(exists (@."value"."t")) && !(exists (@."value"."h"))) || exists (@."value"."t") && (@."value"."t".type() != "number" || @."value"."t" != @."value"."t".floor())) || exists (@."value"."h") && (@."value"."h".type() != "string" || !(@."value"."h" like_regex "^[0-9a-f]{64}$")))))'::jsonpath))))),
    CONSTRAINT ck_run_event_facts_facts_extracted CHECK (((facts IS NULL) OR ((facts_state)::text = 'extracted'::text) OR (((provenance)::text = 'delegate_reported'::text) AND ((facts_state)::text = 'none'::text)))),
    CONSTRAINT ck_run_event_facts_facts_kid CHECK ((((facts_hmac_kid IS NOT NULL) = ((facts IS NOT NULL) AND jsonb_path_exists(facts, '$.*?(exists (@."h"))'::jsonpath))) AND ((facts_hmac_kid IS NULL) OR ((facts_hmac_kid)::text ~ '^[a-z][a-z0-9-]{2,47}$'::text)))),
    CONSTRAINT ck_run_event_facts_facts_state CHECK (((facts_state)::text = ANY ((ARRAY['none'::character varying, 'extracted'::character varying, 'untrusted'::character varying, 'unparseable'::character varying, 'oversize'::character varying])::text[]))),
    CONSTRAINT ck_run_event_facts_final_reason CHECK (((final_reason IS NULL) OR (((final_reason)::text = ANY ((ARRAY['a2a_pending_timeout'::character varying, 'batch_expired'::character varying])::text[])) AND ((phase)::text = 'error'::text) AND ((decision)::text = 'allowed'::text)))),
    CONSTRAINT ck_run_event_facts_inputs CHECK (((inputs IS NULL) OR ((jsonb_typeof(inputs) = 'object'::text) AND (inputs <> '{}'::jsonb) AND (jsonb_array_length(jsonb_path_query_array(inputs, '$.keyvalue()'::jsonpath)) <= 8) AND (NOT jsonb_path_exists(inputs, '$.keyvalue()?(((!(@."key" like_regex "^/.{0,255}$" flag "s") || @."value".type() == "null") || @."value".type() == "array") || @."value".type() == "object" && ((((exists (@."value".keyvalue()?(@."key" != "t" && @."key" != "h")) || exists (@."value"."t") && exists (@."value"."h")) || !(exists (@."value"."t")) && !(exists (@."value"."h"))) || exists (@."value"."t") && (@."value"."t".type() != "number" || @."value"."t" != @."value"."t".floor())) || exists (@."value"."h") && (@."value"."h".type() != "string" || !(@."value"."h" like_regex "^[0-9a-f]{64}$"))))'::jsonpath))))),
    CONSTRAINT ck_run_event_facts_inputs_kid CHECK ((((inputs_hmac_kid IS NOT NULL) = ((inputs IS NOT NULL) AND jsonb_path_exists(inputs, '$.*?(exists (@."h"))'::jsonpath))) AND ((inputs_hmac_kid IS NULL) OR ((inputs_hmac_kid)::text ~ '^[a-z][a-z0-9-]{2,47}$'::text)))),
    CONSTRAINT ck_run_event_facts_phase CHECK (((phase)::text = ANY ((ARRAY['request'::character varying, 'response'::character varying, 'error'::character varying])::text[]))),
    CONSTRAINT ck_run_event_facts_provenance CHECK (((provenance)::text = ANY ((ARRAY['gateway_observed'::character varying, 'delegate_reported'::character varying, 'host_reported'::character varying])::text[]))),
    CONSTRAINT ck_run_event_facts_records CHECK (((facts IS NULL) OR (jsonb_typeof((facts -> 'records'::text)) IS DISTINCT FROM 'array'::text) OR ((provenance)::text = 'delegate_reported'::text))),
    CONSTRAINT ck_run_event_facts_seq CHECK (((seq >= 1) AND (seq <= 100000)))
);

CREATE TABLE IF NOT EXISTS run_fact_extractors (
    id character varying(64),
    tenant_id character varying(255),
    group_id character varying(255),
    action character varying(512),
    phase character varying(16),
    facts jsonb,
    version integer DEFAULT 1,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    name character varying(64),
    CONSTRAINT ck_run_fact_extractors_action CHECK (((action)::text ~ '^(mcp:[^/]+/.+|skill:.+|a2a:.+|host:.+)$'::text)),
    CONSTRAINT ck_run_fact_extractors_facts CHECK (((jsonb_typeof(facts) = 'array'::text) AND ((jsonb_array_length(facts) >= 1) AND (jsonb_array_length(facts) <= 16)))),
    CONSTRAINT ck_run_fact_extractors_name CHECK (((name)::text ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'::text)),
    CONSTRAINT ck_run_fact_extractors_phase CHECK (((phase)::text = ANY ((ARRAY['response'::character varying, 'error'::character varying])::text[]))),
    CONSTRAINT ck_run_fact_extractors_version CHECK ((version >= 1))
);

CREATE TABLE IF NOT EXISTS run_interventions (
    id character varying(255),
    tenant_id character varying(255),
    root_task_id character varying(255),
    action character varying(16) DEFAULT 'abort'::character varying,
    reason text,
    requested_at timestamp with time zone DEFAULT now(),
    first_blocked_at timestamp with time zone,
    steps_blocked integer DEFAULT 0,
    status character varying(16) DEFAULT 'requested'::character varying,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    hold_principal boolean DEFAULT false,
    held_principal_ref character varying(512),
    principal_restored_at timestamp with time zone,
    principal_restored_by character varying(255),
    CONSTRAINT ck_run_interventions_hold_principal CHECK (((hold_principal = (held_principal_ref IS NOT NULL)) AND ((principal_restored_at IS NULL) OR hold_principal) AND ((principal_restored_at IS NULL) = (principal_restored_by IS NULL))))
);

CREATE TABLE IF NOT EXISTS run_policies (
    tenant_id character varying(255),
    group_id character varying(255),
    id character varying(64),
    kind character varying(24),
    definition jsonb,
    effect character varying(24),
    mode character varying(8) DEFAULT 'audit'::character varying,
    version integer DEFAULT 1,
    enabled boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    CONSTRAINT ck_run_policies_definition CHECK ((jsonb_typeof(definition) = 'object'::text)),
    CONSTRAINT ck_run_policies_effect CHECK (((effect)::text = ANY ((ARRAY['deny'::character varying, 'approval_required'::character varying, 'warn'::character varying])::text[]))),
    CONSTRAINT ck_run_policies_id CHECK (((id)::text ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'::text)),
    CONSTRAINT ck_run_policies_kind CHECK (((kind)::text = ANY ((ARRAY['requires'::character varying, 'forbids_after'::character varying, 'at_most'::character varying, 'sum_at_most'::character varying, 'exclusive'::character varying, 'once_per'::character varying, 'consumes'::character varying, 'confines'::character varying])::text[]))),
    CONSTRAINT ck_run_policies_mode CHECK (((mode)::text = ANY ((ARRAY['audit'::character varying, 'enforce'::character varying])::text[]))),
    CONSTRAINT ck_run_policies_version CHECK ((version >= 1))
);

CREATE TABLE IF NOT EXISTS run_policy_decisions (
    tenant_id character varying(255),
    root_task_id character varying(255),
    seq integer,
    proxy_log_id character varying(255),
    ai_system_id character varying(255),
    policy_id character varying(64),
    policy_version integer,
    kind character varying(24),
    verdict character varying(24),
    mode character varying(8),
    reason character varying(32),
    relied_on_seqs integer[],
    correlation_ref character varying(512),
    decided_at timestamp with time zone,
    CONSTRAINT ck_run_policy_decisions_kind CHECK (((kind)::text = ANY ((ARRAY['requires'::character varying, 'forbids_after'::character varying, 'at_most'::character varying, 'sum_at_most'::character varying, 'exclusive'::character varying, 'once_per'::character varying, 'consumes'::character varying, 'confines'::character varying])::text[]))),
    CONSTRAINT ck_run_policy_decisions_mode CHECK (((mode)::text = ANY ((ARRAY['audit'::character varying, 'enforce'::character varying])::text[]))),
    CONSTRAINT ck_run_policy_decisions_policy_id CHECK (((policy_id)::text ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'::text)),
    CONSTRAINT ck_run_policy_decisions_policy_version CHECK ((policy_version >= 1)),
    CONSTRAINT ck_run_policy_decisions_reason CHECK (((reason IS NULL) OR ((reason)::text ~ '^[a-z_]{1,32}$'::text))),
    CONSTRAINT ck_run_policy_decisions_relied CHECK (((cardinality(relied_on_seqs) <= 64) AND (1 <= ALL (relied_on_seqs)) AND (100000 >= ALL (relied_on_seqs)))),
    CONSTRAINT ck_run_policy_decisions_seq CHECK (((seq >= 1) AND (seq <= 100000))),
    CONSTRAINT ck_run_policy_decisions_verdict CHECK (((verdict)::text = ANY ((ARRAY['pass'::character varying, 'deny'::character varying, 'approval_required'::character varying, 'warn'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS run_policy_named_actions (
    tenant_id character varying(255),
    group_id character varying(255),
    pattern character varying(512),
    named_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_run_policy_named_actions_pattern CHECK (((length((pattern)::text) >= 1) AND (length((pattern)::text) <= 512)))
);

CREATE TABLE IF NOT EXISTS runtime_log_levels (
    module character varying(255),
    level character varying(16),
    set_by character varying(255),
    set_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_runtime_log_levels_level CHECK (((level)::text = ANY ((ARRAY['trace'::character varying, 'debug'::character varying, 'info'::character varying, 'warn'::character varying, 'error'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS saved_log_views (
    id character varying(64),
    tenant_id character varying(255),
    scope character varying(32),
    owner_admin_id character varying(255),
    name character varying(255),
    description text,
    filters jsonb,
    is_shared boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_saved_log_views_scope CHECK (((scope)::text = ANY ((ARRAY['proxy_logs'::character varying, 'admin_audit_logs'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS scheduler_runtime_state (
    scheduler_name character varying(64),
    paused boolean DEFAULT false,
    paused_at timestamp with time zone,
    paused_by character varying(255),
    pause_reason text,
    resumed_at timestamp with time zone,
    resumed_by character varying(255),
    last_beacon_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS schema_version (
    id integer,
    schema_version character varying(50),
    app_version character varying(50),
    schema_created_at timestamp with time zone DEFAULT now(),
    app_started_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS search_provider_configs (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    provider character varying(50),
    enabled boolean,
    api_key_encrypted text,
    google_cx_id character varying(255),
    searxng_base_url character varying(500),
    max_results_per_query integer,
    safe_search boolean,
    daily_query_limit integer,
    allowed_domains json,
    blocked_domains json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS semantic_cache_configs (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description character varying(1024),
    enabled boolean,
    exact_match_enabled boolean,
    cache_key_mode character varying(20) DEFAULT 'last_user_turn'::character varying,
    exact_match_ttl_seconds integer,
    semantic_match_enabled boolean,
    similarity_threshold double precision,
    semantic_match_ttl_seconds integer,
    max_entries integer,
    time_bucketing character varying(10),
    exclude_tool_calls boolean,
    exclude_temperature_above double precision,
    exclude_guardrail_flagged boolean,
    shared_pool_enabled boolean,
    shared_pool_contribute boolean,
    shared_pool_consume boolean,
    shared_pool_model_filter json,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255)
);

CREATE TABLE IF NOT EXISTS semantic_cache_tool_rules (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    cache_config_id character varying(255),
    tenant_id character varying(255),
    server_config_id character varying(255),
    capability_type character varying(20),
    capability_name character varying(500),
    cacheable boolean,
    priority integer,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS semantic_policies (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description text,
    constraint_text text,
    action character varying(16) DEFAULT 'block'::character varying,
    mode character varying(16) DEFAULT 'shadow'::character varying,
    surfaces jsonb,
    judge_model_id character varying(255),
    fail_open boolean DEFAULT false,
    enabled boolean DEFAULT true,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS server_configs (
    id character varying(255),
    tenant_id character varying(255),
    mcp_server_id character varying(255),
    virtual_server_id character varying(255),
    oauth_client_id character varying(255),
    name character varying(255),
    description text,
    priority integer,
    is_default boolean,
    enabled boolean,
    display_name character varying(255),
    display_description text,
    icon_url character varying(512),
    usage_count integer,
    last_used timestamp without time zone,
    created_at timestamp without time zone DEFAULT now(),
    updated_at timestamp without time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255)
);

CREATE TABLE IF NOT EXISTS service_account_tokens (
    id character varying(36),
    service_account_id character varying(50),
    tenant_id character varying(255),
    name character varying(100),
    token_prefix character varying(16),
    token_sha256 character varying(64),
    permissions json,
    expires_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    last_used_at timestamp with time zone,
    last_used_ip character varying(45),
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    CONSTRAINT ck_service_account_tokens_expiry CHECK ((expires_at > created_at))
);

CREATE TABLE IF NOT EXISTS service_accounts (
    id character varying(50),
    tenant_id character varying(255),
    name character varying(100),
    description text,
    permissions json,
    is_active boolean DEFAULT true,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    last_used_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS session_budget_resets (
    tenant_id character varying(255),
    session_id character varying(255),
    reset_at timestamp with time zone DEFAULT now(),
    reset_by character varying(255),
    reason text
);

CREATE TABLE IF NOT EXISTS sighting_gaps (
    id character varying(64),
    tenant_id character varying(255),
    reason character varying(16),
    window_from timestamp with time zone,
    window_to timestamp with time zone,
    dropped bigint DEFAULT 0,
    recorded_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    rescanned_at timestamp with time zone,
    CONSTRAINT ck_sighting_gaps_reason CHECK (((reason)::text = ANY ((ARRAY['channel_full'::character varying, 'pending_full'::character varying, 'writer'::character varying, 'writer_exit'::character varying])::text[]))),
    CONSTRAINT ck_sighting_gaps_tenant CHECK (((tenant_id IS NULL) = ((reason)::text = 'writer'::text))),
    CONSTRAINT ck_sighting_gaps_window CHECK (((window_to >= window_from) AND (dropped >= 0)))
);

CREATE TABLE IF NOT EXISTS skill_sources (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    repo_url character varying(1024),
    git_ref character varying(255) DEFAULT 'main'::character varying,
    subpath character varying(512),
    enabled boolean DEFAULT true,
    sync_interval_seconds integer DEFAULT 3600,
    auto_publish boolean DEFAULT false,
    status character varying(50) DEFAULT 'idle'::character varying,
    last_synced_at timestamp with time zone,
    last_attempted_at timestamp with time zone,
    last_commit_sha character varying(64),
    sync_error text,
    discovered_skill_count integer DEFAULT 0,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    credential_ciphertext text,
    credential_ref character varying(64),
    credential_status character varying(16),
    credential_scope json,
    credential_checked_at timestamp with time zone,
    credential_error text,
    last_sync_credential_ref character varying(64),
    CONSTRAINT ck_skill_sources_credential_ref CHECK (((credential_ciphertext IS NULL) = (credential_ref IS NULL))),
    CONSTRAINT ck_skill_sources_credential_status CHECK (((credential_status IS NULL) OR ((credential_status)::text = ANY ((ARRAY['valid'::character varying, 'invalid'::character varying])::text[]))))
);

CREATE TABLE IF NOT EXISTS support_grants (
    id character varying(40),
    tenant_id character varying(255),
    mode character varying(20),
    area character varying(20),
    note character varying(500),
    given_by character varying(50),
    given_by_name character varying(255),
    starts_at timestamp with time zone,
    ends_at timestamp with time zone,
    ended_at timestamp with time zone,
    ended_by character varying(20),
    ended_by_name character varying(255),
    notices jsonb,
    try_at timestamp with time zone,
    claimed_until timestamp with time zone,
    CONSTRAINT ck_support_grants_area CHECK (((area)::text = ANY ((ARRAY['all'::character varying, 'logs'::character varying, 'configuration'::character varying])::text[]))),
    CONSTRAINT ck_support_grants_ended CHECK (((ended_at IS NULL) = (ended_by IS NULL))),
    CONSTRAINT ck_support_grants_ended_by CHECK (((ended_by IS NULL) OR ((ended_by)::text = ANY ((ARRAY['time'::character varying, 'customer'::character varying, 'brutor'::character varying, 'state'::character varying])::text[])))),
    CONSTRAINT ck_support_grants_mode CHECK (((mode)::text = ANY ((ARRAY['read'::character varying, 'read_and_change'::character varying])::text[]))),
    CONSTRAINT ck_support_grants_time CHECK ((ends_at > starts_at))
);

CREATE TABLE IF NOT EXISTS system_admin_audit_logs (
    id character varying(50),
    admin_id character varying(50),
    action character varying(100),
    resource_type character varying(50),
    resource_id character varying(100),
    affected_tenant_id character varying(255),
    ip_address character varying(45),
    user_agent text,
    request_method character varying(10),
    request_path character varying(500),
    success boolean,
    details json,
    "timestamp" timestamp with time zone DEFAULT now(),
    channel character varying(20),
    client character varying(128),
    CONSTRAINT ck_system_admin_audit_logs_channel CHECK (((channel)::text = ANY ((ARRAY['api_token'::character varying, 'cli'::character varying, 'console'::character varying, 'service_account'::character varying, 'system'::character varying, 'unrecorded'::character varying])::text[]))),
    CONSTRAINT ck_system_admin_audit_logs_client CHECK (((client)::text ~ '^[A-Za-z0-9._:/;=()+,-]+( [A-Za-z0-9._:/;=()+,-]+)*$'::text))
);

CREATE TABLE IF NOT EXISTS system_admin_sessions (
    id character varying(50),
    admin_id character varying(50),
    token_hash character varying(255),
    ip_address character varying(45),
    user_agent text,
    risk_score double precision,
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    last_activity timestamp with time zone DEFAULT now(),
    is_active boolean,
    deactivated_at timestamp with time zone,
    deactivation_reason character varying(100),
    kind character varying(16) DEFAULT 'console'::character varying,
    scope json,
    client character varying(128),
    host_label character varying(128),
    second_factor character varying(16),
    CONSTRAINT ck_system_admin_sessions_kind CHECK (((kind)::text = ANY ((ARRAY['cli'::character varying, 'console'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS system_admins (
    id character varying(50),
    username character varying(100),
    email character varying(255),
    password_hash character varying(255),
    full_name character varying(200),
    is_active boolean,
    failed_login_attempts integer,
    permissions json,
    last_login timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(50),
    totp_secret text,
    totp_enabled boolean DEFAULT false,
    totp_verified_at timestamp with time zone,
    totp_last_step bigint
);

CREATE TABLE IF NOT EXISTS system_alerts (
    id character varying(64),
    tenant_id character varying(255),
    severity character varying(16),
    category character varying(32),
    source character varying(255),
    resource_type character varying(32),
    resource_id character varying(255),
    resource_name character varying(255),
    error_code character varying(64),
    title character varying(255),
    message text,
    context jsonb,
    status character varying(20) DEFAULT 'active'::character varying,
    first_seen_at timestamp with time zone DEFAULT now(),
    last_seen_at timestamp with time zone DEFAULT now(),
    occurrence_count integer DEFAULT 1,
    acknowledged_at timestamp with time zone,
    acknowledged_by character varying(255),
    resolved_at timestamp with time zone,
    resolved_by character varying(255),
    resolution_note text,
    dedup_key character varying(512),
    CONSTRAINT ck_system_alerts_category CHECK (((category)::text = ANY ((ARRAY['downstream_provider'::character varying, 'downstream_idp'::character varying, 'downstream_cache'::character varying, 'downstream_vector_db'::character varying, 'resource_health'::character varying, 'infrastructure_threshold'::character varying, 'internal_error'::character varying, 'ai_system_liveness'::character varying, 'ai_system_behaviour'::character varying, 'ai_system_cost'::character varying, 'ai_system_dependency'::character varying])::text[]))),
    CONSTRAINT ck_system_alerts_severity CHECK (((severity)::text = ANY ((ARRAY['critical'::character varying, 'high'::character varying, 'medium'::character varying, 'low'::character varying])::text[]))),
    CONSTRAINT ck_system_alerts_status CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'acknowledged'::character varying, 'resolved'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS system_operation_log (
    id character varying(64),
    tenant_id character varying(255),
    actor_admin_id character varying(255),
    actor_type character varying(32),
    action character varying(64),
    scope_kind character varying(32),
    scope_id character varying(255),
    payload jsonb,
    before_state jsonb,
    after_state jsonb,
    ip inet,
    user_agent text,
    created_at timestamp with time zone DEFAULT now(),
    CONSTRAINT ck_system_operation_log_actor_type CHECK (((actor_type)::text = ANY ((ARRAY['system_admin'::character varying, 'tenant_admin'::character varying, 'system'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS tenant_a2a_settings (
    tenant_id character varying(255),
    require_signed_cards boolean DEFAULT false,
    updated_at timestamp with time zone DEFAULT now(),
    updated_by character varying(255)
);

CREATE TABLE IF NOT EXISTS tenant_addresses (
    name character varying(40),
    customer_id character varying(40),
    tenant_id character varying(255),
    role character varying(20),
    fold character varying(40),
    fold_version integer,
    similar_allowed boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    retired_at timestamp with time zone,
    CONSTRAINT ck_tenant_addresses_retired_at CHECK ((((role)::text = 'retired'::text) = (retired_at IS NOT NULL))),
    CONSTRAINT ck_tenant_addresses_role CHECK (((role)::text = ANY ((ARRAY['main'::character varying, 'kept'::character varying, 'retired'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS tenant_admin_audit_logs (
    id character varying(50),
    tenant_id character varying(255),
    admin_id character varying(50),
    action character varying(100),
    resource_type character varying(50),
    resource_id character varying(100),
    ip_address character varying(45),
    user_agent text,
    request_method character varying(10),
    request_path character varying(500),
    success boolean,
    details json,
    "timestamp" timestamp with time zone DEFAULT now(),
    channel character varying(20),
    client character varying(128),
    CONSTRAINT ck_tenant_admin_audit_logs_channel CHECK (((channel)::text = ANY ((ARRAY['api_token'::character varying, 'cli'::character varying, 'console'::character varying, 'service_account'::character varying, 'system'::character varying, 'unrecorded'::character varying])::text[]))),
    CONSTRAINT ck_tenant_admin_audit_logs_client CHECK (((client)::text ~ '^[A-Za-z0-9._:/;=()+,-]+( [A-Za-z0-9._:/;=()+,-]+)*$'::text))
);

CREATE TABLE IF NOT EXISTS tenant_admin_sessions (
    id character varying(50),
    tenant_id character varying(255),
    admin_id character varying(50),
    token_hash character varying(255),
    ip_address character varying(45),
    user_agent text,
    risk_score double precision,
    created_at timestamp with time zone DEFAULT now(),
    expires_at timestamp with time zone,
    last_activity timestamp with time zone DEFAULT now(),
    is_active boolean,
    deactivated_at timestamp with time zone,
    deactivation_reason character varying(100),
    kind character varying(16) DEFAULT 'console'::character varying,
    scope json,
    client character varying(128),
    host_label character varying(128),
    second_factor character varying(16),
    second_factor_at timestamp with time zone,
    CONSTRAINT ck_tenant_admin_sessions_kind CHECK (((kind)::text = ANY ((ARRAY['cli'::character varying, 'console'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS tenant_admins (
    id character varying(50),
    tenant_id character varying(255),
    role_id character varying(50),
    username character varying(100),
    email character varying(255),
    password_hash character varying(255),
    full_name character varying(200),
    is_active boolean,
    failed_login_attempts integer,
    last_login timestamp with time zone,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(50),
    avatar_url character varying(500),
    photo_data bytea,
    photo_mime_type character varying(100),
    photo_size integer,
    photo_hash character varying(64),
    totp_secret text,
    totp_enabled boolean,
    totp_verified_at timestamp with time zone,
    password_change_required boolean DEFAULT false,
    idp_server_id character varying(255),
    idp_subject character varying(512),
    totp_last_step bigint
);

CREATE TABLE IF NOT EXISTS tenant_call_counts (
    tenant_id character varying(255),
    kind character varying(20),
    period_start date,
    calls bigint,
    counted_at timestamp with time zone,
    CONSTRAINT ck_tenant_call_counts_calls CHECK ((calls >= 0)),
    CONSTRAINT ck_tenant_call_counts_kind CHECK (((kind)::text = ANY ((ARRAY['governed'::character varying, 'test'::character varying, 'refused'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS tenant_role_permissions (
    id character varying(50),
    role_id character varying(50),
    permission character varying(100),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tenant_roles (
    id character varying(50),
    tenant_id character varying(255),
    name character varying(100),
    description text,
    is_system boolean,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(50)
);

CREATE TABLE IF NOT EXISTS tenants (
    id character varying(255),
    name character varying(255),
    display_name character varying(255),
    organization_name character varying(500),
    domain character varying(255),
    primary_contact_email character varying(255),
    primary_contact_name character varying(255),
    is_active boolean,
    is_default boolean,
    is_trial boolean,
    trial_ends_at timestamp with time zone,
    suspended boolean,
    suspended_at timestamp with time zone,
    suspension_reason text,
    max_admin_users integer,
    max_end_users integer,
    max_end_user_groups integer,
    max_llm_models integer,
    max_mcp_servers integer,
    max_mcp_registries integer,
    max_kb_collections integer,
    max_agent_skills integer,
    max_agent_cards integer,
    max_agent_identities integer,
    media_storage_quota_bytes bigint,
    default_embedding_model_id character varying(255),
    default_judge_model_id character varying(255),
    portal_google_drive_client_id character varying(255),
    portal_google_drive_api_key character varying(255),
    features json,
    settings json,
    ai_system_gate_policy json,
    assurance_capture_interval_hours integer,
    default_approval_window_seconds integer,
    mfa_policy character varying(20) DEFAULT 'optional'::character varying,
    billing_plan character varying(50),
    billing_email character varying(255),
    billing_metadata json,
    theme_primary_color character varying(7),
    theme_secondary_color character varying(7),
    theme_background_color character varying(7),
    theme_surface_color character varying(7),
    theme_text_primary character varying(7),
    theme_text_secondary character varying(7),
    theme_border_color character varying(7),
    theme_logo_url character varying(500),
    theme_favicon_url character varying(500),
    theme_company_name character varying(255),
    theme_variants jsonb,
    maintenance_mode character varying(16) DEFAULT 'off'::character varying,
    maintenance_mode_at timestamp with time zone,
    maintenance_mode_by character varying(255),
    drain_grace_secs integer,
    data_residency jsonb,
    data_retention jsonb,
    compliance_profile jsonb DEFAULT '{"frameworks": []}'::jsonb,
    created_by character varying(50),
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    last_active_at timestamp with time zone,
    identity_policy_default jsonb,
    network_bound_keys_in_production jsonb,
    portal_self_registration character varying(20) DEFAULT 'off'::character varying,
    portal_registration_domains jsonb DEFAULT '[]'::jsonb,
    default_approval_reminder_percent smallint,
    default_approval_escalation_percent smallint,
    max_price_per_call_micros bigint DEFAULT 1000000000,
    acs_response_hold_tenant_bytes bigint,
    skills_mcp_extension boolean DEFAULT false,
    plan_features jsonb,
    plan_features_seeded jsonb,
    plan_limits jsonb,
    cloud_state character varying(20),
    max_registry_connections integer,
    max_registry_servers integer,
    max_registry_mirrored_servers integer,
    outbound_hosts jsonb,
    passkeys_only_app_until timestamp with time zone,
    bridge_rules jsonb,
    CONSTRAINT ck_tenants_acs_response_hold_tenant_bytes CHECK (((acs_response_hold_tenant_bytes IS NULL) OR ((acs_response_hold_tenant_bytes >= 16777216) AND (acs_response_hold_tenant_bytes <= 268435456)))),
    CONSTRAINT ck_tenants_cloud_state CHECK (((cloud_state IS NULL) OR ((cloud_state)::text = ANY ((ARRAY['active'::character varying, 'read_only'::character varying, 'suspended'::character varying, 'closing'::character varying])::text[])))),
    CONSTRAINT ck_tenants_default_approval_escalation CHECK (((default_approval_escalation_percent IS NULL) OR ((default_approval_escalation_percent >= 0) AND (default_approval_escalation_percent <= 99)))),
    CONSTRAINT ck_tenants_default_approval_escalation_after_reminder CHECK (((default_approval_reminder_percent IS NULL) OR (default_approval_escalation_percent IS NULL) OR (default_approval_reminder_percent = 0) OR (default_approval_escalation_percent = 0) OR (default_approval_escalation_percent > default_approval_reminder_percent))),
    CONSTRAINT ck_tenants_default_approval_reminder CHECK (((default_approval_reminder_percent IS NULL) OR ((default_approval_reminder_percent >= 0) AND (default_approval_reminder_percent <= 99)))),
    CONSTRAINT ck_tenants_default_approval_window CHECK (((default_approval_window_seconds IS NULL) OR ((default_approval_window_seconds >= 60) AND (default_approval_window_seconds <= 604800)))),
    CONSTRAINT ck_tenants_max_price_per_call CHECK ((max_price_per_call_micros >= 0)),
    CONSTRAINT ck_tenants_network_bound_keys CHECK (((network_bound_keys_in_production IS NULL) OR (jsonb_typeof(network_bound_keys_in_production) = 'object'::text))),
    CONSTRAINT ck_tenants_portal_registration_domains CHECK (((jsonb_typeof(portal_registration_domains) = 'array'::text) AND (((portal_self_registration)::text <> 'verified_domain'::text) OR (jsonb_array_length(portal_registration_domains) > 0)))),
    CONSTRAINT ck_tenants_portal_self_registration CHECK (((portal_self_registration)::text = ANY ((ARRAY['off'::character varying, 'invite'::character varying, 'verified_domain'::character varying, 'open'::character varying])::text[])))
);

CREATE TABLE IF NOT EXISTS tool_approval_requests (
    id character varying(64),
    tenant_id character varying(255),
    server_config_id character varying(255),
    server_name character varying(500),
    capability_type character varying(50),
    capability_name character varying(500),
    requester_type character varying(20),
    requester_user_id character varying(255),
    requester_api_key_id character varying(255),
    requester_group_id character varying(255),
    requester_display character varying(500),
    call_arguments json,
    request_metadata json,
    status character varying(20),
    approval_token character varying(128),
    token_used character varying(1) DEFAULT 'N'::character varying,
    timeout_seconds integer,
    expires_at timestamp with time zone,
    resolved_by character varying(255),
    resolved_at timestamp with time zone,
    resolution_note text,
    originating_trace_root_id character varying(64),
    originating_parent_task_id character varying(64),
    originating_trace_root_kind character varying(64),
    created_at timestamp with time zone DEFAULT now(),
    originating_delegation_depth integer,
    reminded_at timestamp with time zone,
    escalated_at timestamp with time zone,
    CONSTRAINT ck_tool_approval_requests_delegation_depth CHECK ((originating_delegation_depth >= 0))
);

CREATE TABLE IF NOT EXISTS tool_metadata_reviews (
    id character varying(255),
    tenant_id character varying(255),
    resource_type character varying(32),
    resource_id character varying(255),
    metadata_hash character varying(64),
    findings json,
    reason text,
    reviewed_by character varying(255),
    reviewed_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS usage_alerts (
    id character varying(64),
    tenant_id character varying(255),
    resource_type character varying(20),
    group_id character varying(255),
    group_name character varying(255),
    alert_type character varying(20),
    metric character varying(50),
    threshold_pct integer,
    current_value bigint,
    current_value_float double precision,
    limit_value bigint,
    limit_value_float double precision,
    utilization_pct double precision,
    period character varying(20),
    period_start timestamp with time zone,
    status character varying(20),
    notified_at timestamp with time zone,
    acknowledged_by character varying(255),
    acknowledged_at timestamp with time zone,
    resolved_at timestamp with time zone,
    resolution_note text,
    triggered_by_request_id character varying(255),
    message text,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS usage_import_checkpoints (
    connector_id character varying(64),
    tenant_id character varying(255),
    last_imported_through timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS usage_import_connectors (
    id character varying(64),
    tenant_id character varying(255),
    provider_id character varying(64),
    import_api character varying(64),
    enabled boolean DEFAULT false,
    credentials_encrypted text,
    endpoint_override character varying(512),
    scope json,
    mapping_policy json,
    schedule_cron character varying(128),
    next_run_at timestamp with time zone,
    backfill_through date,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS usage_import_run_logs (
    id character varying(64),
    tenant_id character varying(255),
    provider_id character varying(64),
    import_api character varying(64),
    trigger character varying(16),
    status character varying(16),
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    rows_ingested integer DEFAULT 0,
    users_created integer DEFAULT 0,
    groups_created integer DEFAULT 0,
    models_created integer DEFAULT 0,
    memberships_created integer DEFAULT 0,
    model_links_created integer DEFAULT 0,
    cost_imported double precision DEFAULT '0'::double precision,
    currency character varying(10) DEFAULT 'USD'::character varying,
    error_message text,
    started_at timestamp with time zone DEFAULT now(),
    finished_at timestamp with time zone,
    connector_id character varying(64),
    rows_superseded integer DEFAULT 0
);

CREATE TABLE IF NOT EXISTS usage_import_supersessions (
    id character varying(64),
    tenant_id character varying(255),
    connector_id character varying(64),
    run_id character varying(64),
    superseded_run_id character varying(64),
    request_id character varying(255),
    period_start timestamp with time zone,
    period_end timestamp with time zone,
    before json,
    after json,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS usage_log_dead_letters (
    id character varying(64),
    tenant_id character varying(255),
    request_id character varying(255),
    usage_row jsonb,
    error text,
    attempts integer,
    first_failed_at timestamp with time zone,
    recorded_at timestamp with time zone DEFAULT now(),
    resolution character varying(32),
    resolved_at timestamp with time zone,
    resolved_by character varying(255),
    resolved_row jsonb,
    last_reinsert_error text,
    last_reinsert_at timestamp with time zone,
    CONSTRAINT ck_usage_log_dead_letters_resolution CHECK (((resolution IS NULL) OR ((resolution)::text = ANY ((ARRAY['reinserted'::character varying, 'already_in_ledger'::character varying])::text[]))))
);

CREATE TABLE IF NOT EXISTS usage_logs (
    id integer GENERATED BY DEFAULT AS IDENTITY,
    tenant_id character varying(255),
    user_id integer,
    group_id character varying(255),
    ancestry_path character varying(1000),
    group_name character varying(255),
    resource_type character varying(50),
    resource_id character varying(255),
    resource_name character varying(255),
    is_inherited boolean,
    inherited_from_group_id character varying(255),
    skill_id character varying(255),
    skill_execution_id character varying(255),
    prompt_tokens integer,
    completion_tokens integer,
    total_tokens integer,
    model_name character varying(255),
    provider character varying(50),
    mcp_tool_name character varying(255),
    mcp_execution_time_ms integer,
    mcp_call_count integer,
    mcp_data_size_bytes integer,
    estimated_cost double precision,
    currency character varying(10),
    prompt_cost double precision,
    completion_cost double precision,
    request_id character varying(255),
    status_code integer,
    error_message text,
    response_time_ms integer,
    http_method character varying(10),
    endpoint character varying(255),
    client_ip character varying(45),
    user_agent character varying(255),
    source character varying(40) DEFAULT 'gateway'::character varying,
    ingest_grain character varying(16),
    import_run_id character varying(64),
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS video_generation_jobs (
    id character varying(64),
    tenant_id character varying(255),
    model_id character varying(100),
    actor_id character varying(255),
    prompt text,
    resolution character varying(40),
    duration_seconds integer,
    chat_id character varying(64),
    status character varying(20) DEFAULT 'pending'::character varying,
    provider_request_id character varying(255),
    output_file_id character varying(64),
    error text,
    cost_usd double precision,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    completed_at timestamp with time zone,
    claimed_by character varying(64),
    claim_expires_at timestamp with time zone,
    submit_started_at timestamp with time zone,
    submit_input jsonb,
    resource_group_id character varying(255)
);

CREATE TABLE IF NOT EXISTS virtual_servers (
    id character varying(255),
    tenant_id character varying(255),
    name character varying(255),
    description text,
    capabilities json,
    owner character varying(50),
    enabled boolean,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);

CREATE TABLE IF NOT EXISTS whole_exports (
    id character varying(40),
    tenant_id character varying(255),
    asked_at timestamp with time zone,
    asked_by character varying(50),
    asked_by_name character varying(255),
    progress jsonb,
    contents jsonb,
    archive_bytes bigint,
    archive_sha256 character varying(64),
    ready_at timestamp with time zone,
    available_until timestamp with time zone,
    sealed_key text,
    ended_at timestamp with time zone,
    ended_by character varying(20),
    removed_at timestamp with time zone,
    permits jsonb DEFAULT '[]'::jsonb,
    downloads integer DEFAULT 0,
    notices jsonb DEFAULT '[]'::jsonb,
    try_at timestamp with time zone,
    claimed_until timestamp with time zone,
    CONSTRAINT ck_whole_exports_ended CHECK (((ended_at IS NULL) = (ended_by IS NULL))),
    CONSTRAINT ck_whole_exports_ended_by CHECK (((ended_by IS NULL) OR ((ended_by)::text = ANY ((ARRAY['expired'::character varying, 'replaced'::character varying, 'customer'::character varying, 'failed'::character varying, 'stopped'::character varying])::text[])))),
    CONSTRAINT ck_whole_exports_key CHECK (((ended_at IS NULL) OR (sealed_key IS NULL))),
    CONSTRAINT ck_whole_exports_ready CHECK (((ready_at IS NULL) OR ((archive_bytes IS NOT NULL) AND (archive_sha256 IS NOT NULL) AND (available_until IS NOT NULL))))
);

CREATE TABLE IF NOT EXISTS witnesses (
    id character varying(64),
    scope character varying(16),
    tenant_id character varying(255),
    kind character varying(16),
    url text,
    operator_label character varying(255),
    pinned_key text,
    enabled boolean DEFAULT true,
    same_operator boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255)
);


-- Primary keys, unique constraints and unique indexes (including
-- partial ones). ON CONFLICT infers its arbiter from these.

CREATE UNIQUE INDEX IF NOT EXISTS a2a_card_signing_keys_pk_ix ON a2a_card_signing_keys (id);

CREATE UNIQUE INDEX IF NOT EXISTS a2a_push_notification_configs_pk_ix ON a2a_push_notification_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS a2a_tasks_pk_ix ON a2a_tasks (id);

CREATE UNIQUE INDEX IF NOT EXISTS acs_policy_attachments_pk_ix ON acs_policy_attachments (id);

CREATE UNIQUE INDEX IF NOT EXISTS action_records_pk_ix ON action_records (record_id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_device_authorizations_pk_ix ON admin_device_authorizations (id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_invitations_pk_ix ON admin_invitations (id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_mfa_resets_pk_ix ON admin_mfa_resets (id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_passkey_challenges_pk_ix ON admin_passkey_challenges (sha256);

CREATE UNIQUE INDEX IF NOT EXISTS admin_passkeys_pk_ix ON admin_passkeys (id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_recovery_codes_pk_ix ON admin_recovery_codes (id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_stream_tickets_pk_ix ON admin_stream_tickets (ticket_hash);

CREATE UNIQUE INDEX IF NOT EXISTS agent_card_capabilities_pk_ix ON agent_card_capabilities (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_cards_pk_ix ON agent_cards (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_certificate_denials_pk_ix ON agent_certificate_denials (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_grants_pk_ix ON agent_grants (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_identities_pk_ix ON agent_identities (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_identity_approval_history_pk_ix ON agent_identity_approval_history (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_implementation_releases_pk_ix ON agent_implementation_releases (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_activations_pk_ix ON agent_skill_activations (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_active_versions_pk_ix ON agent_skill_active_versions (tenant_id, skill_name);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_admission_exceptions_pk_ix ON agent_skill_admission_exceptions (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_admission_policies_pk_ix ON agent_skill_admission_policies (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_assets_pk_ix ON agent_skill_assets (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_blocks_pk_ix ON agent_skill_blocks (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_dependencies_pk_ix ON agent_skill_dependencies (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_dependency_inventories_pk_ix ON agent_skill_dependency_inventories (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_distribution_clearances_pk_ix ON agent_skill_distribution_clearances (skill_id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_executions_pk_ix ON agent_skill_executions (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_inventory_dependencies_pk_ix ON agent_skill_inventory_dependencies (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_rescan_results_pk_ix ON agent_skill_rescan_results (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_resources_pk_ix ON agent_skill_resources (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_scan_evidence_pk_ix ON agent_skill_scan_evidence (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_scan_requests_pk_ix ON agent_skill_scan_requests (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skill_scripts_pk_ix ON agent_skill_scripts (id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_skills_pk_ix ON agent_skills (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_asset_factsheets_pk_ix ON ai_asset_factsheets (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_assets_pk_ix ON ai_assets (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_assurance_reports_pk_ix ON ai_system_assurance_reports (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_baseline_epochs_pk_ix ON ai_system_baseline_epochs (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_baselines_pk_ix ON ai_system_baselines (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_change_previews_pk_ix ON ai_system_change_previews (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_compliance_profiles_pk_ix ON ai_system_compliance_profiles (ai_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_contracts_pk_ix ON ai_system_contracts (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_data_scopes_pk_ix ON ai_system_data_scopes (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_dependencies_pk_ix ON ai_system_dependencies (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_drift_events_pk_ix ON ai_system_drift_events (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_evidence_pk_ix ON ai_system_evidence (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_gate_exceptions_pk_ix ON ai_system_gate_exceptions (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_health_pk_ix ON ai_system_health (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_incident_window_findings_pk_ix ON ai_system_incident_window_findings (incident_window_id, drift_event_id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_incident_windows_pk_ix ON ai_system_incident_windows (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_lifecycle_events_pk_ix ON ai_system_lifecycle_events (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_liveness_expectations_pk_ix ON ai_system_liveness_expectations (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_reach_rules_pk_ix ON ai_system_reach_rules (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_record_access_pk_ix ON ai_system_record_access (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_replay_cases_pk_ix ON ai_system_replay_cases (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_replay_runs_pk_ix ON ai_system_replay_runs (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_replay_suites_pk_ix ON ai_system_replay_suites (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_response_policies_pk_ix ON ai_system_response_policies (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_run_feedback_pk_ix ON ai_system_run_feedback (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_run_scopes_pk_ix ON ai_system_run_scopes (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_run_segments_pk_ix ON ai_system_run_segments (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_runs_pk_ix ON ai_system_runs (id);

CREATE UNIQUE INDEX IF NOT EXISTS ai_system_runtime_hooks_pk_ix ON ai_system_runtime_hooks (id);

CREATE UNIQUE INDEX IF NOT EXISTS api_keys_pk_ix ON api_keys (id);

CREATE UNIQUE INDEX IF NOT EXISTS argument_policies_pk_ix ON argument_policies (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_check_results_pk_ix ON assurance_check_results (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_check_reviews_pk_ix ON assurance_check_reviews (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_check_rubrics_pk_ix ON assurance_check_rubrics (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_check_versions_pk_ix ON assurance_check_versions (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_checks_pk_ix ON assurance_checks (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_digests_pk_ix ON assurance_digests (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_inbox_events_pk_ix ON assurance_inbox_events (id);

CREATE UNIQUE INDEX IF NOT EXISTS assurance_inbox_items_pk_ix ON assurance_inbox_items (id);

CREATE UNIQUE INDEX IF NOT EXISTS audit_chain_checkpoints_pk_ix ON audit_chain_checkpoints (id);

CREATE UNIQUE INDEX IF NOT EXISTS audit_chain_prunes_pk_ix ON audit_chain_prunes (id);

CREATE UNIQUE INDEX IF NOT EXISTS audit_export_destinations_pk_ix ON audit_export_destinations (id);

CREATE UNIQUE INDEX IF NOT EXISTS batch_jobs_pk_ix ON batch_jobs (id);

CREATE UNIQUE INDEX IF NOT EXISTS batch_requests_pk_ix ON batch_requests (id);

CREATE UNIQUE INDEX IF NOT EXISTS brutor_token_keys_pk_ix ON brutor_token_keys (id);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_entra_applications_pk_ix ON cloud_entra_applications (application);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_idempotency_keys_pk_ix ON cloud_idempotency_keys (key);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_jobs_pk_ix ON cloud_jobs (id);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_tenants_pk_ix ON cloud_tenants (customer_id);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_token_uses_pk_ix ON cloud_token_uses (jti);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_usage_days_pk_ix ON cloud_usage_days (customer_id, day);

CREATE UNIQUE INDEX IF NOT EXISTS collector_keys_pk_ix ON collector_keys (tenant_id, key_id);

CREATE UNIQUE INDEX IF NOT EXISTS compliance_documentation_exports_pk_ix ON compliance_documentation_exports (id);

CREATE UNIQUE INDEX IF NOT EXISTS compliance_frameworks_pk_ix ON compliance_frameworks (id);

CREATE UNIQUE INDEX IF NOT EXISTS compliance_incident_events_pk_ix ON compliance_incident_events (id);

CREATE UNIQUE INDEX IF NOT EXISTS compliance_incidents_pk_ix ON compliance_incidents (id);

CREATE UNIQUE INDEX IF NOT EXISTS compliance_notice_configs_pk_ix ON compliance_notice_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS compliance_reports_pk_ix ON compliance_reports (id);

CREATE UNIQUE INDEX IF NOT EXISTS config_ownership_pk_ix ON config_ownership (id);

CREATE UNIQUE INDEX IF NOT EXISTS config_stacks_pk_ix ON config_stacks (id);

CREATE UNIQUE INDEX IF NOT EXISTS cost_rollup_daily_pk_ix ON cost_rollup_daily (id);

CREATE UNIQUE INDEX IF NOT EXISTS cost_rollup_pruned_daily_pk_ix ON cost_rollup_pruned_daily (id);

CREATE UNIQUE INDEX IF NOT EXISTS currency_rates_pk_ix ON currency_rates (id);

CREATE UNIQUE INDEX IF NOT EXISTS data_erasure_events_pk_ix ON data_erasure_events (id);

CREATE UNIQUE INDEX IF NOT EXISTS dcr_initial_access_tokens_pk_ix ON dcr_initial_access_tokens (id);

CREATE UNIQUE INDEX IF NOT EXISTS disclosure_records_pk_ix ON disclosure_records (id);

CREATE UNIQUE INDEX IF NOT EXISTS discovered_assets_pk_ix ON discovered_assets (id);

CREATE UNIQUE INDEX IF NOT EXISTS discovery_events_pk_ix ON discovery_events (event_id, tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS discovery_evidence_pk_ix ON discovery_evidence (id);

CREATE UNIQUE INDEX IF NOT EXISTS docker_deployments_pk_ix ON docker_deployments (id);

CREATE UNIQUE INDEX IF NOT EXISTS docker_images_pk_ix ON docker_images (id);

CREATE UNIQUE INDEX IF NOT EXISTS ecs_deployments_pk_ix ON ecs_deployments (id);

CREATE UNIQUE INDEX IF NOT EXISTS edition_marker_pk_ix ON edition_marker (id);

CREATE UNIQUE INDEX IF NOT EXISTS end_user_group_members_pk_ix ON end_user_group_members (end_user_group_id, end_user_id);

CREATE UNIQUE INDEX IF NOT EXISTS end_user_groups_pk_ix ON end_user_groups (id);

CREATE UNIQUE INDEX IF NOT EXISTS end_user_idp_links_pk_ix ON end_user_idp_links (id);

CREATE UNIQUE INDEX IF NOT EXISTS end_user_mfa_resets_pk_ix ON end_user_mfa_resets (id);

CREATE UNIQUE INDEX IF NOT EXISTS end_user_recovery_codes_pk_ix ON end_user_recovery_codes (id);

CREATE UNIQUE INDEX IF NOT EXISTS end_user_revoked_tokens_pk_ix ON end_user_revoked_tokens (jti);

CREATE UNIQUE INDEX IF NOT EXISTS end_users_pk_ix ON end_users (id);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_bundles_pk_ix ON evidence_bundles (id);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_logs_pk_ix ON evidence_logs (log_id);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_receipts_pk_ix ON evidence_receipts (id);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_settings_pk_ix ON evidence_settings (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_signing_keys_pk_ix ON evidence_signing_keys (kid);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_tree_heads_pk_ix ON evidence_tree_heads (id);

CREATE UNIQUE INDEX IF NOT EXISTS external_findings_pk_ix ON external_findings (id);

CREATE UNIQUE INDEX IF NOT EXISTS guardrail_break_glass_pk_ix ON guardrail_break_glass (id);

CREATE UNIQUE INDEX IF NOT EXISTS guardrail_configs_pk_ix ON guardrail_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS health_check_configs_pk_ix ON health_check_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS hook_decisions_pk_ix ON hook_decisions (id);

CREATE UNIQUE INDEX IF NOT EXISTS hook_run_coverage_pk_ix ON hook_run_coverage (id);

CREATE UNIQUE INDEX IF NOT EXISTS identity_detection_cursors_pk_ix ON identity_detection_cursors (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS idp_servers_pk_ix ON idp_servers (id);

CREATE UNIQUE INDEX IF NOT EXISTS idp_trust_bundle_snapshots_pk_ix ON idp_trust_bundle_snapshots (source_id);

CREATE UNIQUE INDEX IF NOT EXISTS idp_trust_bundle_sources_pk_ix ON idp_trust_bundle_sources (id);

CREATE UNIQUE INDEX IF NOT EXISTS integration_credentials_pk_ix ON integration_credentials (id);

CREATE UNIQUE INDEX IF NOT EXISTS iso42001_control_coverage_pk_ix ON iso42001_control_coverage (id);

CREATE UNIQUE INDEX IF NOT EXISTS iso42001_controls_pk_ix ON iso42001_controls (control_id);

CREATE UNIQUE INDEX IF NOT EXISTS issuer_signing_keys_pk_ix ON issuer_signing_keys (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_acl_resync_requests_pk_ix ON kb_acl_resync_requests (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_change_events_pk_ix ON kb_change_events (seq);

CREATE UNIQUE INDEX IF NOT EXISTS kb_chunks_pk_ix ON kb_chunks (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_collections_pk_ix ON kb_collections (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_connector_checkpoints_pk_ix ON kb_connector_checkpoints (connector_id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_connector_credentials_pk_ix ON kb_connector_credentials (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_connector_identity_mappings_pk_ix ON kb_connector_identity_mappings (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_connector_run_logs_pk_ix ON kb_connector_run_logs (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_connectors_pk_ix ON kb_connectors (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_documents_pk_ix ON kb_documents (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_embedding_spaces_pk_ix ON kb_embedding_spaces (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_oauth_states_pk_ix ON kb_oauth_states (id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_source_memberships_pk_ix ON kb_source_memberships (connector_id, principal, member);

CREATE UNIQUE INDEX IF NOT EXISTS keyring_reencryption_status_pk_ix ON keyring_reencryption_status (store);

CREATE UNIQUE INDEX IF NOT EXISTS keyring_versions_pk_ix ON keyring_versions (kid);

CREATE UNIQUE INDEX IF NOT EXISTS kubernetes_clusters_pk_ix ON kubernetes_clusters (id);

CREATE UNIQUE INDEX IF NOT EXISTS kubernetes_deployments_pk_ix ON kubernetes_deployments (id);

CREATE UNIQUE INDEX IF NOT EXISTS llm_catalog_pk_ix ON llm_catalog (id);

CREATE UNIQUE INDEX IF NOT EXISTS llm_model_pk_ix ON llm_model (id);

CREATE UNIQUE INDEX IF NOT EXISTS llm_provider_catalog_pk_ix ON llm_provider_catalog (id);

CREATE UNIQUE INDEX IF NOT EXISTS llm_providers_pk_ix ON llm_providers (id);

CREATE UNIQUE INDEX IF NOT EXISTS llm_routing_group_pk_ix ON llm_routing_group (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS llm_routing_group_tier_pk_ix ON llm_routing_group_tier (id);

CREATE UNIQUE INDEX IF NOT EXISTS llm_runner_machines_pk_ix ON llm_runner_machines (id);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_capability_snapshots_pk_ix ON mcp_capability_snapshots (id);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_catalog_entries_pk_ix ON mcp_catalog_entries (id);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_registry_configs_pk_ix ON mcp_registry_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_servers_pk_ix ON mcp_servers (id);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_service_tokens_pk_ix ON mcp_service_tokens (mcp_server_id);

CREATE UNIQUE INDEX IF NOT EXISTS media_files_pk_ix ON media_files (id);

CREATE UNIQUE INDEX IF NOT EXISTS network_bridge_enrolments_pk_ix ON network_bridge_enrolments (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS network_bridge_root_changes_pk_ix ON network_bridge_root_changes (new_root, until);

CREATE UNIQUE INDEX IF NOT EXISTS network_bridges_pk_ix ON network_bridges (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS notification_channels_pk_ix ON notification_channels (id);

CREATE UNIQUE INDEX IF NOT EXISTS notification_deliveries_pk_ix ON notification_deliveries (id);

CREATE UNIQUE INDEX IF NOT EXISTS notification_subscriptions_pk_ix ON notification_subscriptions (id);

CREATE UNIQUE INDEX IF NOT EXISTS notifications_pk_ix ON notifications (id);

CREATE UNIQUE INDEX IF NOT EXISTS oauth_app_clients_pk_ix ON oauth_app_clients (id);

CREATE UNIQUE INDEX IF NOT EXISTS oauth_cimd_clients_pk_ix ON oauth_cimd_clients (id);

CREATE UNIQUE INDEX IF NOT EXISTS oauth_facade_clients_pk_ix ON oauth_facade_clients (id);

CREATE UNIQUE INDEX IF NOT EXISTS oauth_tokens_pk_ix ON oauth_tokens (id);

CREATE UNIQUE INDEX IF NOT EXISTS observed_agent_events_pk_ix ON observed_agent_events (id);

CREATE UNIQUE INDEX IF NOT EXISTS outbound_allowed_addresses_pk_ix ON outbound_allowed_addresses (id);

CREATE UNIQUE INDEX IF NOT EXISTS cost_rollup_days_pk_ix ON cost_rollup_days (tenant_id, day);

CREATE UNIQUE INDEX IF NOT EXISTS credential_client_sightings_pk_ix ON credential_client_sightings (tenant_id, credential_ref, client_label);

CREATE UNIQUE INDEX IF NOT EXISTS credential_network_sightings_pk_ix ON credential_network_sightings (tenant_id, credential_ref, source_network);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_log_entries_pk_ix ON evidence_log_entries (log_id, seq);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_log_nodes_pk_ix ON evidence_log_nodes (log_id, level, index);

CREATE UNIQUE INDEX IF NOT EXISTS integration_sources_pk_ix ON integration_sources (tenant_id, source_name);

CREATE UNIQUE INDEX IF NOT EXISTS integration_token_uses_pk_ix ON integration_token_uses (tenant_id, credential_id, jti);

CREATE UNIQUE INDEX IF NOT EXISTS kb_reembed_items_pk_ix ON kb_reembed_items (space_id, document_id);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_server_tool_fact_trust_pk_ix ON mcp_server_tool_fact_trust (tenant_id, mcp_server_id, tool_name);

CREATE UNIQUE INDEX IF NOT EXISTS run_event_facts_pk_ix ON run_event_facts (tenant_id, root_task_id, seq);

CREATE UNIQUE INDEX IF NOT EXISTS run_policies_pk_ix ON run_policies (tenant_id, group_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS run_policy_decisions_pk_ix ON run_policy_decisions (tenant_id, root_task_id, seq, policy_id);

CREATE UNIQUE INDEX IF NOT EXISTS run_policy_named_actions_pk_ix ON run_policy_named_actions (tenant_id, group_id, pattern);

CREATE UNIQUE INDEX IF NOT EXISTS platform_measurement_changes_pk_ix ON platform_measurement_changes (id);

CREATE UNIQUE INDEX IF NOT EXISTS platform_settings_pk_ix ON platform_settings (id);

CREATE UNIQUE INDEX IF NOT EXISTS policy_bundle_versions_pk_ix ON policy_bundle_versions (id);

CREATE UNIQUE INDEX IF NOT EXISTS policy_bundles_pk_ix ON policy_bundles (id);

CREATE UNIQUE INDEX IF NOT EXISTS policy_templates_pk_ix ON policy_templates (id);

CREATE UNIQUE INDEX IF NOT EXISTS portal_email_outbox_pk_ix ON portal_email_outbox (id);

CREATE UNIQUE INDEX IF NOT EXISTS portal_signup_tokens_pk_ix ON portal_signup_tokens (id);

CREATE UNIQUE INDEX IF NOT EXISTS private_network_addresses_pk_ix ON private_network_addresses (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS private_networks_pk_ix ON private_networks (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS prompt_cache_policies_pk_ix ON prompt_cache_policies (id);

CREATE UNIQUE INDEX IF NOT EXISTS proxy_logs_pk_ix ON proxy_logs (id);

CREATE UNIQUE INDEX IF NOT EXISTS proxy_metrics_pk_ix ON proxy_metrics (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_agent_cards_pk_ix ON resource_group_agent_cards (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_agent_members_pk_ix ON resource_group_agent_members (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_agent_skills_pk_ix ON resource_group_agent_skills (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_argument_policies_pk_ix ON resource_group_argument_policies (resource_group_id, argument_policy_id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_cache_configs_pk_ix ON resource_group_cache_configs (resource_group_id, cache_config_id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_deployment_machines_pk_ix ON resource_group_deployment_machines (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_end_user_groups_pk_ix ON resource_group_end_user_groups (resource_group_id, end_user_group_id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_guardrails_pk_ix ON resource_group_guardrails (resource_group_id, guardrail_config_id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_kb_collections_pk_ix ON resource_group_kb_collections (resource_group_id, kb_collection_id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_kb_connectors_pk_ix ON resource_group_kb_connectors (resource_group_id, kb_connector_id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_llm_governance_pk_ix ON resource_group_llm_governance (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_llm_models_pk_ix ON resource_group_llm_models (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_mcp_capabilities_pk_ix ON resource_group_mcp_capabilities (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_memberships_pk_ix ON resource_group_memberships (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_prompt_cache_policies_pk_ix ON resource_group_prompt_cache_policies (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_semantic_policies_pk_ix ON resource_group_semantic_policies (resource_group_id, semantic_policy_id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_group_server_configs_pk_ix ON resource_group_server_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS resource_groups_pk_ix ON resource_groups (id);

CREATE UNIQUE INDEX IF NOT EXISTS router_cache_configs_pk_ix ON router_cache_configs (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS run_fact_extractors_pk_ix ON run_fact_extractors (id);

CREATE UNIQUE INDEX IF NOT EXISTS run_interventions_pk_ix ON run_interventions (id);

CREATE UNIQUE INDEX IF NOT EXISTS runtime_log_levels_pk_ix ON runtime_log_levels (module);

CREATE UNIQUE INDEX IF NOT EXISTS saved_log_views_pk_ix ON saved_log_views (id);

CREATE UNIQUE INDEX IF NOT EXISTS scheduler_runtime_state_pk_ix ON scheduler_runtime_state (scheduler_name);

CREATE UNIQUE INDEX IF NOT EXISTS schema_version_pk_ix ON schema_version (id);

CREATE UNIQUE INDEX IF NOT EXISTS search_provider_configs_pk_ix ON search_provider_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS semantic_cache_configs_pk_ix ON semantic_cache_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS semantic_cache_tool_rules_pk_ix ON semantic_cache_tool_rules (id);

CREATE UNIQUE INDEX IF NOT EXISTS semantic_policies_pk_ix ON semantic_policies (id);

CREATE UNIQUE INDEX IF NOT EXISTS server_configs_pk_ix ON server_configs (id);

CREATE UNIQUE INDEX IF NOT EXISTS service_account_tokens_pk_ix ON service_account_tokens (id);

CREATE UNIQUE INDEX IF NOT EXISTS service_accounts_pk_ix ON service_accounts (id);

CREATE UNIQUE INDEX IF NOT EXISTS session_budget_resets_pk_ix ON session_budget_resets (tenant_id, session_id);

CREATE UNIQUE INDEX IF NOT EXISTS sighting_gaps_pk_ix ON sighting_gaps (id);

CREATE UNIQUE INDEX IF NOT EXISTS skill_sources_pk_ix ON skill_sources (id);

CREATE UNIQUE INDEX IF NOT EXISTS support_grants_pk_ix ON support_grants (id);

CREATE UNIQUE INDEX IF NOT EXISTS system_admin_audit_logs_pk_ix ON system_admin_audit_logs (id);

CREATE UNIQUE INDEX IF NOT EXISTS system_admin_sessions_pk_ix ON system_admin_sessions (id);

CREATE UNIQUE INDEX IF NOT EXISTS system_admins_pk_ix ON system_admins (id);

CREATE UNIQUE INDEX IF NOT EXISTS system_alerts_pk_ix ON system_alerts (id);

CREATE UNIQUE INDEX IF NOT EXISTS system_operation_log_pk_ix ON system_operation_log (id);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_a2a_settings_pk_ix ON tenant_a2a_settings (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_addresses_pk_ix ON tenant_addresses (name);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_admin_audit_logs_pk_ix ON tenant_admin_audit_logs (id);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_admin_sessions_pk_ix ON tenant_admin_sessions (id);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_admins_pk_ix ON tenant_admins (id);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_call_counts_pk_ix ON tenant_call_counts (tenant_id, kind, period_start);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_role_permissions_pk_ix ON tenant_role_permissions (id);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_roles_pk_ix ON tenant_roles (id);

CREATE UNIQUE INDEX IF NOT EXISTS tenants_pk_ix ON tenants (id);

CREATE UNIQUE INDEX IF NOT EXISTS tool_approval_requests_pk_ix ON tool_approval_requests (id);

CREATE UNIQUE INDEX IF NOT EXISTS tool_metadata_reviews_pk_ix ON tool_metadata_reviews (id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_alerts_pk_ix ON usage_alerts (id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_import_checkpoints_pk_ix ON usage_import_checkpoints (connector_id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_import_connectors_pk_ix ON usage_import_connectors (id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_import_run_logs_pk_ix ON usage_import_run_logs (id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_import_supersessions_pk_ix ON usage_import_supersessions (id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_log_dead_letters_pk_ix ON usage_log_dead_letters (id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_logs_pk_ix ON usage_logs (id);

CREATE UNIQUE INDEX IF NOT EXISTS video_generation_jobs_pk_ix ON video_generation_jobs (id);

CREATE UNIQUE INDEX IF NOT EXISTS virtual_servers_pk_ix ON virtual_servers (id);

CREATE UNIQUE INDEX IF NOT EXISTS whole_exports_pk_ix ON whole_exports (id);

CREATE UNIQUE INDEX IF NOT EXISTS witnesses_pk_ix ON witnesses (id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_device_authorizations_device_code_sha256_key_ix ON admin_device_authorizations (device_code_sha256);

CREATE UNIQUE INDEX IF NOT EXISTS admin_invitations_job_id_key_ix ON admin_invitations (job_id);

CREATE UNIQUE INDEX IF NOT EXISTS admin_invitations_secret_sha256_key_ix ON admin_invitations (secret_sha256);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_tenants_tenant_id_key_ix ON cloud_tenants (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS evidence_logs_tenant_id_key_ix ON evidence_logs (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_connector_credentials_connector_id_key_ix ON kb_connector_credentials (connector_id);

CREATE UNIQUE INDEX IF NOT EXISTS kb_embedding_spaces_qdrant_collection_key_ix ON kb_embedding_spaces (qdrant_collection);

CREATE UNIQUE INDEX IF NOT EXISTS llm_provider_catalog_key_key_ix ON llm_provider_catalog (key);

CREATE UNIQUE INDEX IF NOT EXISTS outbound_allowed_addresses_address_key_ix ON outbound_allowed_addresses (address);

CREATE UNIQUE INDEX IF NOT EXISTS search_provider_configs_tenant_id_key_ix ON search_provider_configs (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_card_caps_name_ix ON agent_card_capabilities (agent_card_id, capability_name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_cards_tenant_name_ix ON agent_cards (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_skill_assets_skill_filename_ix ON agent_skill_assets (skill_id, filename);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_skill_deps_tenant_parent_dependency_ix ON agent_skill_dependencies (tenant_id, parent_skill_id, dependency_skill_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_skill_resources_skill_filename_ix ON agent_skill_resources (skill_id, filename);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_skill_scripts_skill_filename_ix ON agent_skill_scripts (skill_id, filename);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_skills_tenant_name_version_ix ON agent_skills (tenant_id, name, version);

CREATE UNIQUE INDEX IF NOT EXISTS uix_ai_assets_tenant_kind_ref_ix ON ai_assets (tenant_id, asset_kind, ref_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_audit_export_dest_tenant_name_ix ON audit_export_destinations (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_cache_tool_rule_ix ON semantic_cache_tool_rules (cache_config_id, server_config_id, capability_type, capability_name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_discovered_assets_tenant_key_ix ON discovered_assets (tenant_id, asset_key);

CREATE UNIQUE INDEX IF NOT EXISTS uix_docker_deployments_tenant_container_id_ix ON docker_deployments (tenant_id, container_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_docker_deployments_tenant_container_name_ix ON docker_deployments (tenant_id, container_name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_docker_deployments_tenant_name_ix ON docker_deployments (tenant_id, deployment_name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_docker_images_tenant_image_id_ix ON docker_images (tenant_id, image_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_iso42001_coverage_tenant_control_ix ON iso42001_control_coverage (tenant_id, control_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_llm_catalog_provider_model_ix ON llm_catalog (provider_key, model_name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_oauth_app_clients_tenant_idp_client_ix ON oauth_app_clients (tenant_id, idp_id, client_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_observed_agent_events_tenant_event_ix ON observed_agent_events (tenant_id, event_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_resource_group_memberships_tenant_resouce_group_ix ON resource_group_memberships (tenant_id, user_id, group_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_rg_agent_member_ix ON resource_group_agent_members (tenant_id, agent_id, group_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_saved_log_views_tenant_scope_owner_name_ix ON saved_log_views (tenant_id, scope, owner_admin_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_tenant_role_permissions_role_permission_ix ON tenant_role_permissions (role_id, permission);

CREATE UNIQUE INDEX IF NOT EXISTS uix_tenant_roles_tenant_name_ix ON tenant_roles (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_tenants_domain_ix ON tenants (domain);

CREATE UNIQUE INDEX IF NOT EXISTS uix_tenants_name_ix ON tenants (name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_a2a_card_signing_keys_kid_ix ON a2a_card_signing_keys (tenant_id, kid);

CREATE UNIQUE INDEX IF NOT EXISTS uq_a2a_tasks_tenant_row_ix ON a2a_tasks (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_acs_policy_attachments_name_ix ON acs_policy_attachments (tenant_id, group_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_cards_tenant_row_ix ON agent_cards (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_certificate_denials_x5t_ix ON agent_certificate_denials (tenant_id, x5t_s256);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_identities_tenant_id_ix ON agent_identities (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_implementation_releases_key_ix ON agent_implementation_releases (tenant_id, agent_id, name, version, build);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_skill_activations_tenant_row_ix ON agent_skill_activations (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_skill_dependency_inventories_tenant_row_ix ON agent_skill_dependency_inventories (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_skill_executions_tenant_row_ix ON agent_skill_executions (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_skill_scan_evidence_tenant_row_ix ON agent_skill_scan_evidence (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_skills_tenant_row_ix ON agent_skills (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_assets_tenant_row_ix ON ai_assets (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_baseline_epochs_key_ix ON ai_system_baseline_epochs (tenant_id, ai_system_id, metric_key, basis, caller_system_id, bucket, starts_at);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_baselines_key_ix ON ai_system_baselines (tenant_id, ai_system_id, metric_key, bucket, actor_id, basis, caller_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_change_previews_tenant_row_ix ON ai_system_change_previews (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_contracts_tenant_row_ix ON ai_system_contracts (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_contracts_version_ix ON ai_system_contracts (tenant_id, ai_system_id, version);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_data_scopes_system_ix ON ai_system_data_scopes (tenant_id, ai_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_dependencies_system_card_ix ON ai_system_dependencies (tenant_id, ai_system_id, agent_card_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_dependencies_system_target_ix ON ai_system_dependencies (tenant_id, ai_system_id, depends_on_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_dependencies_tenant_row_ix ON ai_system_dependencies (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_drift_events_tenant_row_ix ON ai_system_drift_events (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_health_key_ix ON ai_system_health (tenant_id, ai_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_incident_windows_tenant_row_ix ON ai_system_incident_windows (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_liveness_system_ix ON ai_system_liveness_expectations (tenant_id, ai_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_replay_suites_tenant_row_ix ON ai_system_replay_suites (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_run_feedback_user_ix ON ai_system_run_feedback (tenant_id, root_task_id, user_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_run_scopes_key_ix ON ai_system_run_scopes (tenant_id, root_task_id, scope_key);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_run_segments_run_system_ix ON ai_system_run_segments (tenant_id, run_id, segment_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_runs_root_ix ON ai_system_runs (tenant_id, root_task_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_runs_tenant_row_ix ON ai_system_runs (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_runtime_hooks_group_ix ON ai_system_runtime_hooks (tenant_id, group_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_api_keys_tenant_row_ix ON api_keys (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_argument_policies_tenant_name_ix ON argument_policies (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_assurance_checks_tenant_row_ix ON assurance_checks (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_assurance_inbox_items_tenant_row_ix ON assurance_inbox_items (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_batch_jobs_tenant_row_ix ON batch_jobs (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_batch_req_job_custom_id_ix ON batch_requests (batch_job_id, custom_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_brutor_token_keys_kid_ix ON brutor_token_keys (tenant_id, kid);

CREATE UNIQUE INDEX IF NOT EXISTS uq_compliance_incidents_tenant_row_ix ON compliance_incidents (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_config_ownership_resource_ix ON config_ownership (tenant_id, kind, resource_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_config_stacks_tenant_name_ix ON config_stacks (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_currency_rates_effective_ix ON currency_rates (tenant_id, currency, effective_at);

CREATE UNIQUE INDEX IF NOT EXISTS uq_discovered_assets_tenant_row_ix ON discovered_assets (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_docker_images_tenant_row_ix ON docker_images (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ecs_deployments_tenant_name_ix ON ecs_deployments (tenant_id, deployment_name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_end_user_groups_tenant_idp_external_ix ON end_user_groups (tenant_id, idp_server_id, source_external_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_end_user_groups_tenant_name_ix ON end_user_groups (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_end_user_idp_links_person_idp_ix ON end_user_idp_links (end_user_id, idp_server_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_end_user_idp_links_tenant_idp_subject_ix ON end_user_idp_links (tenant_id, idp_server_id, idp_subject);

CREATE UNIQUE INDEX IF NOT EXISTS uq_end_users_tenant_id_ix ON end_users (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_external_findings_id_ix ON external_findings (tenant_id, source, external_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_group_agent_card_ix ON resource_group_agent_cards (resource_group_id, agent_card_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_group_agent_skill_ix ON resource_group_agent_skills (resource_group_id, agent_skill_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_group_deployment_machine_ix ON resource_group_deployment_machines (resource_group_id, machine_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_group_llm_governance_ix ON resource_group_llm_governance (resource_group_id, llm_model_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_group_llm_model_ix ON resource_group_llm_models (resource_group_id, llm_model_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_group_server_capability_ix ON resource_group_mcp_capabilities (resource_group_id, server_config_id, capability_type, capability_name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_group_server_config_ix ON resource_group_server_configs (resource_group_id, server_config_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_hook_decisions_key_ix ON hook_decisions (tenant_id, principal_ref, session_id, sequence);

CREATE UNIQUE INDEX IF NOT EXISTS uq_hook_run_coverage_segment_ix ON hook_run_coverage (tenant_id, root_task_id, ai_system_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_idp_servers_tenant_id_ix ON idp_servers (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_idp_trust_bundle_sources_tenant_id_ix ON idp_trust_bundle_sources (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_credentials_key_hash_ix ON integration_credentials (key_hash);

CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_credentials_mtls_ix ON integration_credentials (tenant_id, mtls_spiffe_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_credentials_name_ix ON integration_credentials (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_credentials_oidc_ix ON integration_credentials (tenant_id, oidc_idp_server_id, oidc_subject, oidc_audience);

CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_credentials_previous_key_hash_ix ON integration_credentials (previous_key_hash);

CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_credentials_tenant_row_ix ON integration_credentials (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_issuer_signing_keys_kid_ix ON issuer_signing_keys (issuer, kid);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_acl_resync_requests_doc_ix ON kb_acl_resync_requests (connector_id, source_doc_key);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_collections_tenant_row_ix ON kb_collections (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_connectors_tenant_name_ix ON kb_connectors (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_connectors_tenant_row_ix ON kb_connectors (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_documents_tenant_row_ix ON kb_documents (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_embedding_spaces_tenant_row_ix ON kb_embedding_spaces (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_identity_user_type_principal_ix ON kb_connector_identity_mappings (end_user_id, connector_type, source_principal);

CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_model_tenant_row_ix ON llm_model (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_providers_tenant_key_ix ON llm_providers (tenant_id, key);

CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_providers_tenant_row_ix ON llm_providers (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_mcp_catalog_tenant_slug_ix ON mcp_catalog_entries (tenant_id, slug);

CREATE UNIQUE INDEX IF NOT EXISTS uq_mcp_servers_tenant_row_ix ON mcp_servers (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_media_files_tenant_row_ix ON media_files (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_channels_tenant_row_ix ON notification_channels (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_subscriptions_tenant_row_ix ON notification_subscriptions (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_oauth_app_clients_tenant_row_ix ON oauth_app_clients (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_oauth_cimd_clients_scope_ix ON oauth_cimd_clients (tenant_id, idp_id, cimd_url);

CREATE UNIQUE INDEX IF NOT EXISTS uq_oauth_facade_clients_scope_ix ON oauth_facade_clients (tenant_id, idp_id, client_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_oauth_tokens_tenant_idp_user_server_ix ON oauth_tokens (tenant_id, idp_id, idp_user_id, mcp_server_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_bundle_versions_version_ix ON policy_bundle_versions (bundle_id, version);

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_bundles_tenant_name_ix ON policy_bundles (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_bundles_tenant_row_ix ON policy_bundles (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_template_name_tenant_ix ON policy_templates (name, tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_prompt_cache_policies_tenant_name_ix ON prompt_cache_policies (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_replay_suites_name_ix ON ai_system_replay_suites (tenant_id, ai_system_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_resource_groups_tenant_name_ix ON resource_groups (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_resource_groups_tenant_row_ix ON resource_groups (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_response_policies_name_ix ON ai_system_response_policies (tenant_id, ai_system_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_run_fact_extractors_action_ix ON run_fact_extractors (tenant_id, group_id, action, phase);

CREATE UNIQUE INDEX IF NOT EXISTS uq_run_fact_extractors_name_ix ON run_fact_extractors (tenant_id, group_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_run_interventions_run_ix ON run_interventions (tenant_id, root_task_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_semantic_cache_configs_tenant_row_ix ON semantic_cache_configs (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_semantic_policies_tenant_name_ix ON semantic_policies (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_server_configs_tenant_row_ix ON server_configs (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_service_accounts_tenant_row_ix ON service_accounts (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_admission_policy_version_ix ON agent_skill_admission_policies (tenant_id, version);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_dependency_inventory_ix ON agent_skill_dependency_inventories (skill_id, content_hash, format_version);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_inventory_dependency_position_ix ON agent_skill_inventory_dependencies (inventory_id, "position");

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_rescan_result_evidence_ix ON agent_skill_rescan_results (evidence_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_scan_evidence_request_ix ON agent_skill_scan_evidence (scan_request_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_scan_request_binding_ix ON agent_skill_scan_requests (id, tenant_id, skill_id, content_hash, scanner_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_source_tenant_repo_ref_ix ON skill_sources (tenant_id, repo_url, git_ref);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_sources_tenant_row_ix ON skill_sources (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_admins_tenant_row_ix ON tenant_admins (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_roles_tenant_row_ix ON tenant_roles (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tool_metadata_reviews_metadata_ix ON tool_metadata_reviews (tenant_id, resource_type, resource_id, metadata_hash);

CREATE UNIQUE INDEX IF NOT EXISTS uq_usage_alert_per_period_ix ON usage_alerts (tenant_id, resource_type, group_id, metric, threshold_pct, period_start);

CREATE UNIQUE INDEX IF NOT EXISTS uq_usage_import_connectors_provider_api_ix ON usage_import_connectors (provider_id, import_api);

CREATE UNIQUE INDEX IF NOT EXISTS uq_usage_import_connectors_tenant_row_ix ON usage_import_connectors (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_virtual_servers_tenant_row_ix ON virtual_servers (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS usage_logs_request_id_key_ix ON usage_logs (request_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_guardrail_configs_tenant_name ON guardrail_configs (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS ix_health_check_configs_tenant ON health_check_configs (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS ix_kbc_tenant_name ON kb_collections (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS ix_llm_runner_machine_tenant_name ON llm_runner_machines (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS ix_mcp_catalog_global_slug ON mcp_catalog_entries (slug) WHERE (tenant_id IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS ix_scc_tenant_name ON semantic_cache_configs (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uix_admin_device_authorizations_pending_user_code ON admin_device_authorizations (user_code_sha256) WHERE ((status)::text = 'pending'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uix_admin_mfa_resets_pending ON admin_mfa_resets (principal, target_admin_id) WHERE ((status)::text = 'pending'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uix_admin_passkeys_credential ON admin_passkeys (rp_id, credential_id);

CREATE UNIQUE INDEX IF NOT EXISTS uix_admin_recovery_codes_code ON admin_recovery_codes (principal, admin_id, code_sha256);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_identities_idp_subject ON agent_identities (idp_server_id, idp_subject) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_identities_tenant_name ON agent_identities (tenant_id, name) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uix_agent_skill_blocks_live ON agent_skill_blocks (tenant_id, kind, value) WHERE (lifted_at IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uix_dcr_initial_access_tokens_sha256 ON dcr_initial_access_tokens (token_sha256);

CREATE UNIQUE INDEX IF NOT EXISTS uix_end_user_mfa_resets_pending ON end_user_mfa_resets (end_user_id) WHERE ((status)::text = 'pending'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uix_end_user_recovery_codes_code ON end_user_recovery_codes (end_user_id, code_sha256);

CREATE UNIQUE INDEX IF NOT EXISTS uix_rgas_one_pin_per_name ON resource_group_agent_skills (resource_group_id, pinned_skill_name) WHERE (pinned_skill_name IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uix_service_account_tokens_sha256 ON service_account_tokens (token_sha256);

CREATE UNIQUE INDEX IF NOT EXISTS uix_service_accounts_tenant_name ON service_accounts (tenant_id, lower((name)::text));

CREATE UNIQUE INDEX IF NOT EXISTS uix_system_admins_email ON system_admins (lower((email)::text));

CREATE UNIQUE INDEX IF NOT EXISTS uix_system_admins_username ON system_admins (lower((username)::text));

CREATE UNIQUE INDEX IF NOT EXISTS uix_tenant_admins_tenant_email ON tenant_admins (tenant_id, lower((email)::text));

CREATE UNIQUE INDEX IF NOT EXISTS uix_tenant_admins_tenant_username ON tenant_admins (tenant_id, lower((username)::text));

CREATE UNIQUE INDEX IF NOT EXISTS uq_a2a_card_signing_keys_active ON a2a_card_signing_keys (tenant_id) WHERE ((status)::text = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_a2a_card_signing_keys_staged ON a2a_card_signing_keys (tenant_id) WHERE ((status)::text = 'staged'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_achk_tenant_name ON assurance_checks (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_action_records_log_seq ON action_records (log_id, seq);

CREATE UNIQUE INDEX IF NOT EXISTS uq_admin_invitations_colleague ON admin_invitations (tenant_id, lower((email)::text)) WHERE ((ended_at IS NULL) AND ((kind)::text = 'colleague'::text));

CREATE UNIQUE INDEX IF NOT EXISTS uq_admin_invitations_open ON admin_invitations (tenant_id) WHERE ((ended_at IS NULL) AND ((kind)::text = ANY ((ARRAY['first'::character varying, 'recovery'::character varying])::text[])));

CREATE UNIQUE INDEX IF NOT EXISTS uq_admin_invitations_password ON admin_invitations (account_id) WHERE ((ended_at IS NULL) AND ((kind)::text = 'password'::text));

CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_identity_approval_history_current ON agent_identity_approval_history (agent_id) WHERE (valid_to IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_contracts_one_active ON ai_system_contracts (tenant_id, ai_system_id) WHERE ((status)::text = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_system_lifecycle_events_subject ON ai_system_lifecycle_events (tenant_id, ai_system_id, event_type, subject_id) WHERE (subject_id IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_api_keys_rotated_from ON api_keys (rotated_from_id) WHERE (rotated_from_id IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_assurance_check_reviews_sample ON assurance_check_reviews (check_id, evaluator_fingerprint, sample_key);

CREATE UNIQUE INDEX IF NOT EXISTS uq_assurance_check_rubrics_period ON assurance_check_rubrics (check_id, rubric_digest, period_start);

CREATE UNIQUE INDEX IF NOT EXISTS uq_brutor_token_keys_active ON brutor_token_keys (tenant_id) WHERE ((status)::text = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ckr_check_version_run ON assurance_check_results (check_id, check_version, run_id) WHERE ((run_id IS NOT NULL) AND (NOT backtest));

CREATE UNIQUE INDEX IF NOT EXISTS uq_ckv_check_version ON assurance_check_versions (check_id, version);

CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_jobs_deletion_period ON cloud_jobs (customer_id, scope, period_since) WHERE (((kind)::text = 'deletion'::text) AND ((status)::text <> 'superseded'::text));

CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_jobs_export_open ON cloud_jobs (customer_id) WHERE (((kind)::text = 'export'::text) AND ((status)::text = ANY ((ARRAY['waiting'::character varying, 'running'::character varying])::text[])));

CREATE UNIQUE INDEX IF NOT EXISTS uq_compliance_notice_configs_scope ON compliance_notice_configs (tenant_id, COALESCE(ai_system_id, ''::character varying));

CREATE UNIQUE INDEX IF NOT EXISTS uq_compliance_reports_period ON compliance_reports (tenant_id, framework_id, COALESCE(ai_system_id, ''::character varying), cadence, period_start);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dig_tenant_week ON assurance_digests (tenant_id, week_start);

CREATE UNIQUE INDEX IF NOT EXISTS uq_end_users_tenant_email_ci ON end_users (tenant_id, lower((email)::text)) WHERE (email IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_end_users_tenant_username_ci ON end_users (tenant_id, lower((username)::text));

CREATE UNIQUE INDEX IF NOT EXISTS uq_evidence_signing_keys_active ON evidence_signing_keys (tenant_id) WHERE ((status)::text = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_evidence_tree_heads_log_size ON evidence_tree_heads (log_id, tree_size);

CREATE UNIQUE INDEX IF NOT EXISTS uq_idp_servers_tenant_aws_server_id ON idp_servers (tenant_id, aws_server_id) WHERE (aws_server_id IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_idp_servers_tenant_oidc_issuer ON idp_servers (tenant_id, issuer) WHERE ((protocol)::text = 'oidc'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_idp_servers_tenant_trust_domain ON idp_servers (tenant_id, spiffe_trust_domain) WHERE (spiffe_trust_domain IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_idp_trust_bundle_sources_url ON idp_trust_bundle_sources (idp_server_id, url) WHERE (url IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_inbox_open_fingerprint ON assurance_inbox_items (tenant_id, fingerprint) WHERE ((state)::text <> 'resolved'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_issuer_signing_keys_active ON issuer_signing_keys (issuer) WHERE ((status)::text = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_issuer_signing_keys_staged ON issuer_signing_keys (issuer) WHERE ((status)::text = 'staged'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_documents_connector_doc_key ON kb_documents (connector_doc_key) WHERE (connector_doc_key IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_embedding_spaces_active ON kb_embedding_spaces (tenant_id) WHERE ((state)::text = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_embedding_spaces_building ON kb_embedding_spaces (tenant_id) WHERE ((state)::text = 'building'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_kb_embedding_spaces_generation ON kb_embedding_spaces (tenant_id, generation);

CREATE UNIQUE INDEX IF NOT EXISTS uq_keyring_versions_one_active ON keyring_versions (state) WHERE ((state)::text = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_keyring_versions_one_bootstrap ON keyring_versions (origin) WHERE ((origin)::text = 'bootstrap'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_keyring_versions_one_staged ON keyring_versions (state) WHERE ((state)::text = 'staged'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_model_tenant_name ON llm_model (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_mcp_servers_tenant_name ON mcp_servers (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ndel_subscription_event ON notification_deliveries (subscription_id, inbox_event_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_network_bridge_enrolments_id ON network_bridge_enrolments (id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_network_bridges_id ON network_bridges (id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_network_bridges_key ON network_bridges (tenant_id, key_fingerprint);

CREATE UNIQUE INDEX IF NOT EXISTS uq_network_bridges_name ON network_bridges (tenant_id, network_id, name) WHERE ((state)::text <> 'revoked'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_portal_signup_tokens_open_invite ON portal_signup_tokens (tenant_id, lower((email)::text)) WHERE (((purpose)::text = 'invite'::text) AND (consumed_at IS NULL) AND (revoked_at IS NULL));

CREATE UNIQUE INDEX IF NOT EXISTS uq_portal_signup_tokens_sha256 ON portal_signup_tokens (token_sha256);

CREATE UNIQUE INDEX IF NOT EXISTS uq_private_network_addresses_address ON private_network_addresses (tenant_id, address);

CREATE UNIQUE INDEX IF NOT EXISTS uq_private_networks_name ON private_networks (tenant_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_proxy_logs_chain_seq ON proxy_logs (chain_id, chain_seq) WHERE (chain_id IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_rgpcp_group_default ON resource_group_prompt_cache_policies (resource_group_id) WHERE (model_id IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_rgpcp_group_model ON resource_group_prompt_cache_policies (resource_group_id, model_id) WHERE (model_id IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_server_configs_tenant_server_name ON server_configs (tenant_id, mcp_server_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_server_configs_tenant_vserver_name ON server_configs (tenant_id, virtual_server_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS uq_skill_scan_request_pending ON agent_skill_scan_requests (tenant_id, skill_id, content_hash, scanner_id) WHERE ((status)::text = ANY ((ARRAY['queued'::character varying, 'running'::character varying])::text[]));

CREATE UNIQUE INDEX IF NOT EXISTS uq_system_alerts_active_dedup ON system_alerts (dedup_key) WHERE ((status)::text = ANY ((ARRAY['active'::character varying, 'acknowledged'::character varying])::text[]));

CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_addresses_fold ON tenant_addresses (fold) WHERE (NOT similar_allowed);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_addresses_main ON tenant_addresses (customer_id) WHERE ((role)::text = 'main'::text);

CREATE UNIQUE INDEX IF NOT EXISTS uq_virtual_servers_tenant_name ON virtual_servers (tenant_id, name);
