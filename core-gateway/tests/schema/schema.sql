--
-- PostgreSQL database dump
--



SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: approvalstatus; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.approvalstatus AS ENUM (
    'NOT_REQUIRED',
    'PENDING',
    'APPROVED',
    'REJECTED',
    'EXPIRED'
);


--
-- Name: assettype; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.assettype AS ENUM (
    'TEMPLATE',
    'IMAGE',
    'DATA'
);


--
-- Name: dependencytype; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.dependencytype AS ENUM (
    'REQUIRED',
    'OPTIONAL',
    'CONDITIONAL'
);


--
-- Name: executionstatus; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.executionstatus AS ENUM (
    'PENDING',
    'RUNNING',
    'COMPLETED',
    'FAILED',
    'CANCELLED',
    'TIMED_OUT'
);


--
-- Name: grouptype; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.grouptype AS ENUM (
    'ORGANIZATION',
    'DIVISION',
    'DEPARTMENT',
    'BUSINESS_UNIT',
    'TEAM',
    'PROJECT',
    'PROGRAM',
    'INITIATIVE',
    'AI_SYSTEM',
    'CUSTOM'
);


--
-- Name: scriptexecutionmode; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.scriptexecutionmode AS ENUM (
    'SANDBOX',
    'TRUSTED',
    'DISABLED'
);


--
-- Name: scriptlanguage; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.scriptlanguage AS ENUM (
    'PYTHON',
    'JAVASCRIPT',
    'TYPESCRIPT',
    'BASH'
);


--
-- Name: skilldisclosuremode; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.skilldisclosuremode AS ENUM (
    'PROGRESSIVE',
    'EXECUTE',
    'BOTH'
);


--
-- Name: skillresourcetype; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.skillresourcetype AS ENUM (
    'REFERENCE',
    'FORM',
    'SCHEMA',
    'TEMPLATE',
    'EXAMPLE',
    'ASSET'
);


--
-- Name: skillstatus; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.skillstatus AS ENUM (
    'DRAFT',
    'VALIDATED',
    'PUBLISHED',
    'DEPRECATED',
    'ARCHIVED',
    'REVOKED'
);


--
-- Name: brutor_admission_append_only(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_admission_append_only() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'brutor: % rows are append-only', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$;


--
-- Name: brutor_admission_exception_revoke_only(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_admission_exception_revoke_only() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.revoked_at IS NULL
       AND NEW.revoked_at IS NOT NULL AND NEW.revoked_by IS NOT NULL
       AND NEW.revoke_reason IS NOT NULL AND length(btrim(NEW.revoke_reason)) > 0
       AND (NEW.id, NEW.tenant_id, NEW.skill_id, NEW.content_hash, NEW.scanner_id, NEW.kind,
            NEW.reason, NEW.expires_at, NEW.created_by, NEW.created_at)
           IS NOT DISTINCT FROM
           (OLD.id, OLD.tenant_id, OLD.skill_id, OLD.content_hash, OLD.scanner_id, OLD.kind,
            OLD.reason, OLD.expires_at, OLD.created_by, OLD.created_at)
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'brutor: an admission exception is only ever revoked, once' USING ERRCODE = '55000';
END
$$;


--
-- Name: brutor_agent_skill_active_version(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_active_version() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_tenant text;
    v_name text;
    v_status text;
BEGIN
    SELECT tenant_id, name, status::text INTO v_tenant, v_name, v_status
      FROM agent_skills WHERE id = NEW.agent_skill_id FOR SHARE;
    IF NOT FOUND OR v_tenant <> NEW.tenant_id OR v_name <> NEW.skill_name THEN
        RAISE EXCEPTION 'skill_active_version_refused: skill % is not a version of % in this tenant',
            NEW.agent_skill_id, NEW.skill_name USING ERRCODE = '55000';
    END IF;
    IF v_status <> 'PUBLISHED' THEN
        RAISE EXCEPTION 'skill_active_version_refused: skill % is %; only a published version is selected',
            NEW.agent_skill_id, lower(v_status) USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_block_list(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_block_list() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_what text;
    v_id text;
    v_reason text;
    v_match text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status::text IN ('PUBLISHED', 'DEPRECATED') THEN
            v_what := 'published';
        ELSIF NEW.origin_type IN ('git', 'zip') THEN
            v_what := 'imported';
        END IF;
    ELSIF NEW.status::text = 'PUBLISHED' AND OLD.status::text <> 'PUBLISHED' THEN
        v_what := 'published';
    ELSIF NEW.enabled AND NOT OLD.enabled THEN
        v_what := 'switched on';
    ELSIF NEW.distribution_enabled AND NOT OLD.distribution_enabled THEN
        v_what := 'distributed';
    END IF;
    IF v_what IS NULL THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(hashtextextended('skill_block_list:' || NEW.tenant_id, 0));
    SELECT b.id, b.reason, CASE WHEN b.kind = 'repository' THEN 'its repository is'
                                WHEN b.value = NEW.content_hash THEN 'this exact content is'
                                ELSE 'a version with the same files is' END
      INTO v_id, v_reason, v_match
      FROM agent_skill_blocks b
     WHERE b.tenant_id = NEW.tenant_id AND b.lifted_at IS NULL
       AND ((b.kind = 'content_hash' AND (b.value = NEW.content_hash OR NEW.bundle_digest IN (b.bundle_digest, b.original_digest)
                                                 OR (NEW.original_bundle_digest = NEW.bundle_digest
                                                     AND NEW.original_digest IN (b.bundle_digest, b.original_digest))))
            OR (b.kind = 'repository' AND (b.value = NEW.source_repository
                                           OR starts_with(NEW.source_repository, b.value || '/'))))
     ORDER BY b.kind, (b.value = NEW.content_hash) IS TRUE DESC, length(b.value) DESC, b.created_at LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'skill_blocked: skill % version % is not %: % on the block list (%): %',
            NEW.name, NEW.version, v_what, v_match, v_id, v_reason USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_blocks_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_blocks_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id)
           AND current_setting('brutor.deleting_tenant', true) IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'brutor: an entry of the block list is lifted, not deleted' USING ERRCODE = '55000';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.original_digest IS NULL AND NEW.original_digest IS NOT NULL THEN
        OLD.original_digest := NEW.original_digest;
        IF NEW IS NOT DISTINCT FROM OLD THEN
            RETURN NEW;  -- its version's original became known
        END IF;
    END IF;
    IF NEW.original_digest IS DISTINCT FROM OLD.original_digest THEN
        RAISE EXCEPTION 'brutor: the original an entry of the block list holds for does not change' USING ERRCODE = '55000';
    END IF;
    IF OLD.lifted_at IS NOT NULL OR NEW.lifted_at IS NULL
       OR (NEW.id, NEW.tenant_id, NEW.kind, NEW.value, NEW.bundle_digest, NEW.reason, NEW.created_by, NEW.created_at)
          IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.kind, OLD.value, OLD.bundle_digest, OLD.reason,
                               OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'brutor: an entry of the block list changes once, when it is lifted' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_execution_hash(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_execution_hash() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_hash varchar;
BEGIN
    IF NEW.skill_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT content_hash INTO v_hash FROM agent_skills WHERE id = NEW.skill_id;
    IF NEW.skill_content_hash IS NOT NULL AND NEW.skill_content_hash IS DISTINCT FROM v_hash THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('skill_version_locked: execution %s states content hash %s, '
                             'but skill %s holds %s', NEW.id, NEW.skill_content_hash,
                             NEW.skill_id, coalesce(v_hash, 'none (a draft)'));
    END IF;
    NEW.skill_content_hash := v_hash;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_file_lock(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_file_lock() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_skill varchar;
    v_status text;
    v_tenant varchar;
BEGIN
    FOREACH v_skill IN ARRAY (CASE TG_OP
            WHEN 'INSERT' THEN ARRAY[NEW.skill_id]
            WHEN 'DELETE' THEN ARRAY[OLD.skill_id]
            ELSE ARRAY[OLD.skill_id, NEW.skill_id] END) LOOP
        SELECT status::text INTO v_status FROM agent_skills WHERE id = v_skill FOR UPDATE;
        IF FOUND AND v_status = 'VALIDATED' THEN
            -- A file edit of a validated version returns it to draft.
            UPDATE agent_skills SET status = 'DRAFT' WHERE id = v_skill;
        ELSIF FOUND AND v_status IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED', 'REVOKED') THEN
            v_tenant := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
            IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT 1 FROM tenants WHERE id = v_tenant) THEN
                CONTINUE;  -- the tenant is being deleted, and its skills with it
            END IF;
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('skill_version_locked: skill %s is %s; its files cannot change',
                                 v_skill, lower(v_status));
        END IF;
    END LOOP;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_lifecycle_lock(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_lifecycle_lock() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status::text = 'REVOKED'
           AND EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id)
           AND current_setting('brutor.deleting_tenant', true) IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'skill_revoked_retained: skill % version % is revoked; its record is kept',
                OLD.name, OLD.version USING ERRCODE = '55000';
        END IF;
        RETURN OLD;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status::text = 'REVOKED' THEN
            RAISE EXCEPTION 'skill_revoke_refused: a version is revoked from a status it was served in, '
                'never created revoked' USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.status::text = 'REVOKED' THEN
        IF NEW.status::text <> 'REVOKED'
           OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
           OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by
           OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason THEN
            RAISE EXCEPTION 'skill_revoked_final: skill % version % is revoked; its status and revocation '
                'do not change', OLD.name, OLD.version USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.status::text = 'REVOKED' AND OLD.status::text NOT IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED') THEN
        RAISE EXCEPTION 'skill_revoke_refused: skill % version % is %, never served; only a published, '
            'deprecated or archived version is revoked', OLD.name, OLD.version, lower(OLD.status::text)
            USING ERRCODE = '55000';
    END IF;

    IF OLD.status::text = 'PUBLISHED' AND NEW.status::text IN ('DEPRECATED', 'ARCHIVED')
       AND (EXISTS (SELECT 1 FROM resource_group_agent_skills
                     WHERE agent_skill_id = OLD.id AND version_pinned)
            OR EXISTS (SELECT 1 FROM agent_skill_active_versions WHERE agent_skill_id = OLD.id)) THEN
        RAISE EXCEPTION 'skill_version_in_use: skill % version % is pinned by a group or is the active '
            'version; move the pin or the selection first', OLD.name, OLD.version
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_original_lock(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_original_lock() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.status::text IN ('DRAFT', 'VALIDATED')
       OR (NEW.original_digest, NEW.original_bundle_digest)
          IS NOT DISTINCT FROM (OLD.original_digest, OLD.original_bundle_digest) THEN
        RETURN NEW;
    END IF;
    IF OLD.original_bundle_digest IS NOT DISTINCT FROM OLD.bundle_digest
       OR NEW.original_bundle_digest IS DISTINCT FROM NEW.bundle_digest THEN
        RAISE EXCEPTION 'skill_version_locked: skill % is %; what it was imported from cannot change',
            OLD.id, lower(OLD.status::text) USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_pin(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_pin() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_name text;
    v_status text;
BEGIN
    IF NOT NEW.version_pinned THEN
        NEW.pinned_skill_name := NULL;
        RETURN NEW;
    END IF;
    SELECT name, status::text INTO v_name, v_status
      FROM agent_skills WHERE id = NEW.agent_skill_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'skill_pin_refused: skill % does not exist', NEW.agent_skill_id
            USING ERRCODE = '55000';
    END IF;
    IF (TG_OP = 'INSERT' OR NOT OLD.version_pinned OR OLD.agent_skill_id <> NEW.agent_skill_id)
       AND v_status <> 'PUBLISHED' THEN
        RAISE EXCEPTION 'skill_pin_refused: skill % is %; only a published version is pinned',
            NEW.agent_skill_id, lower(v_status) USING ERRCODE = '55000';
    END IF;
    NEW.pinned_skill_name := v_name;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_repository_lock(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_repository_lock() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.source_repository IS DISTINCT FROM OLD.source_repository
       AND OLD.status::text NOT IN ('DRAFT', 'VALIDATED') THEN
        RAISE EXCEPTION 'skill_version_locked: skill % is %; its provenance cannot change',
            OLD.id, lower(OLD.status::text) USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_agent_skill_version_lock(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_agent_skill_version_lock() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_manifest text;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status::text IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED', 'REVOKED') THEN
        IF NEW.status::text NOT IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED', 'REVOKED') THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('skill_version_locked: skill %s is %s and cannot return to %s; '
                                 'create a new version', OLD.id, lower(OLD.status::text),
                                 lower(NEW.status::text));
        END IF;
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.compatibility IS DISTINCT FROM OLD.compatibility OR NEW.allowed_tools IS DISTINCT FROM OLD.allowed_tools OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.skill_md IS DISTINCT FROM OLD.skill_md OR NEW.skill_sidecar IS DISTINCT FROM OLD.skill_sidecar OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.bundle_digest IS DISTINCT FROM OLD.bundle_digest OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.gateway_config::jsonb IS DISTINCT FROM OLD.gateway_config::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('skill_version_locked: skill %s is %s; its content cannot change',
                                 OLD.id, lower(OLD.status::text));
        END IF;
        IF NEW.source_digest IS DISTINCT FROM OLD.source_digest
           OR NEW.source_locator IS DISTINCT FROM OLD.source_locator
           OR (NEW.parent_version_id IS DISTINCT FROM OLD.parent_version_id
               AND NEW.parent_version_id IS NOT NULL) THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('skill_version_locked: skill %s is %s; its provenance cannot change',
                                 OLD.id, lower(OLD.status::text));
        END IF;
    ELSIF TG_OP = 'UPDATE' AND OLD.status::text = 'VALIDATED' THEN
        IF NEW.status::text IN ('PUBLISHED', 'DEPRECATED', 'ARCHIVED', 'REVOKED') THEN
            -- What is published (or archived) is exactly what was validated.
            v_manifest := brutor_skill_manifest(NEW);
            IF (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.compatibility IS DISTINCT FROM OLD.compatibility OR NEW.allowed_tools IS DISTINCT FROM OLD.allowed_tools OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.skill_md IS DISTINCT FROM OLD.skill_md OR NEW.skill_sidecar IS DISTINCT FROM OLD.skill_sidecar OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.bundle_digest IS DISTINCT FROM OLD.bundle_digest OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.gateway_config::jsonb IS DISTINCT FROM OLD.gateway_config::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text)
               OR encode(sha256(convert_to(v_manifest, 'UTF8')), 'hex') IS DISTINCT FROM OLD.content_hash THEN
                RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('skill_version_locked: skill %s changed after it was validated; '
                                     'validate it again', OLD.id);
            END IF;
            RETURN NEW;
        END IF;
        IF NEW.status::text = 'VALIDATED' AND (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version OR NEW.description IS DISTINCT FROM OLD.description OR NEW.license IS DISTINCT FROM OLD.license OR NEW.compatibility IS DISTINCT FROM OLD.compatibility OR NEW.allowed_tools IS DISTINCT FROM OLD.allowed_tools OR NEW.skill_md_content IS DISTINCT FROM OLD.skill_md_content OR NEW.skill_md_hash IS DISTINCT FROM OLD.skill_md_hash OR NEW.skill_md IS DISTINCT FROM OLD.skill_md OR NEW.skill_sidecar IS DISTINCT FROM OLD.skill_sidecar OR NEW.content_manifest IS DISTINCT FROM OLD.content_manifest OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.bundle_digest IS DISTINCT FROM OLD.bundle_digest OR NEW.metadata::jsonb IS DISTINCT FROM OLD.metadata::jsonb OR NEW.egress_allowlist::jsonb IS DISTINCT FROM OLD.egress_allowlist::jsonb OR NEW.gateway_config::jsonb IS DISTINCT FROM OLD.gateway_config::jsonb OR NEW.risk_classes::jsonb IS DISTINCT FROM OLD.risk_classes::jsonb OR NEW.disclosure_mode::text IS DISTINCT FROM OLD.disclosure_mode::text) THEN
            -- An edit of a validated version returns it to draft: its
            -- validation was of the content it had.
            NEW.status := 'DRAFT';
        END IF;
        IF NEW.status::text = 'DRAFT' THEN
            NEW.last_validated_at := NULL;
            NEW.validation_errors := NULL;
        END IF;
    END IF;
    IF NEW.status::text = 'DRAFT' THEN
        NEW.content_manifest := NULL;
        NEW.content_hash := NULL;
        NEW.bundle_digest := NULL;
    ELSIF TG_OP = 'INSERT' OR OLD.status::text = 'DRAFT' THEN
        NEW.content_manifest := brutor_skill_manifest(NEW);
        NEW.content_hash := encode(sha256(convert_to(NEW.content_manifest, 'UTF8')), 'hex');
        NEW.bundle_digest := brutor_skill_manifest_bundle(NEW.content_manifest);
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_bound_via_goes_with_its_group(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_bound_via_goes_with_its_group() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    DELETE FROM resource_group_llm_models b USING resource_groups g
     WHERE g.id = b.resource_group_id AND g.tenant_id = OLD.tenant_id AND b.bound_via_routing_group_id = OLD.id;
    RETURN NULL;
END
$$;


--
-- Name: brutor_bound_via_of_the_tenant(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_bound_via_of_the_tenant() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    PERFORM 1 FROM llm_routing_group r JOIN resource_groups g ON g.tenant_id = r.tenant_id
      WHERE g.id = NEW.resource_group_id AND r.id = NEW.bound_via_routing_group_id FOR KEY SHARE OF r;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'a binding is derived from a routing group its tenant does not have'
            USING ERRCODE = 'foreign_key_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_inventory_fixed(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_inventory_fixed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'brutor: % rows are fixed once written', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$;


--
-- Name: brutor_one_tenant_membership(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_one_tenant_membership() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
-- Arguments: column, parent table, column, parent table, ...
DECLARE
    first text;
    found text;
    i integer;
BEGIN
    FOR i IN 0 .. TG_NARGS / 2 - 1 LOOP
        EXECUTE format('SELECT tenant_id FROM %I.%I WHERE id = %L', TG_TABLE_SCHEMA, TG_ARGV[2 * i + 1],
                       to_jsonb(NEW) ->> TG_ARGV[2 * i]) INTO found;
        -- An empty column names nothing; a row that is not there is the foreign key's to refuse.
        CONTINUE WHEN found IS NULL;
        IF first IS NULL THEN
            first := found;
        ELSIF first <> found THEN
            RAISE EXCEPTION 'a row of % would join rows of two tenants', TG_TABLE_NAME
                USING ERRCODE = 'foreign_key_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = TG_NAME;
        END IF;
    END LOOP;
    RETURN NEW;
END
$$;


--
-- Name: brutor_rescan_result_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_rescan_result_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'brutor: a rescan result is fixed once written' USING ERRCODE = '55000';
    END IF;
    PERFORM 1 FROM agent_skill_scan_evidence e
     WHERE e.id = NEW.evidence_id AND e.tenant_id = NEW.tenant_id AND e.skill_id = NEW.skill_id
       AND e.content_hash = NEW.content_hash AND e.scanner_id = NEW.scanner_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'brutor: a rescan result names its evidence''s version, content and scanner'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_scan_request_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_scan_request_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'queued' OR NEW.attempts <> 0 OR NEW.lease_owner IS NOT NULL
           OR NEW.started_at IS NOT NULL OR NEW.completed_at IS NOT NULL THEN
            RAISE EXCEPTION 'brutor: a scan request is queued with no attempt' USING ERRCODE = '55000';
        END IF;
        PERFORM 1 FROM agent_skills s
         WHERE s.id = NEW.skill_id AND s.tenant_id = NEW.tenant_id AND s.content_hash = NEW.content_hash;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'brutor: a scan request names a version of its tenant and its current content hash'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.skill_id, NEW.content_hash, NEW.scanner_id, NEW.scanner_version,
        NEW.trigger, NEW.requested_by, NEW.created_at, NEW.deadline_at)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.skill_id, OLD.content_hash, OLD.scanner_id, OLD.scanner_version,
        OLD.trigger, OLD.requested_by, OLD.created_at, OLD.deadline_at) THEN
        RAISE EXCEPTION 'brutor: what a scan request asks never changes' USING ERRCODE = '55000';
    END IF;
    IF OLD.status IN ('done', 'failed', 'timeout') THEN
        RAISE EXCEPTION 'brutor: a settled scan request is fixed' USING ERRCODE = '55000';
    END IF;
    IF NEW.attempts < OLD.attempts THEN
        RAISE EXCEPTION 'brutor: a scan request''s attempts never go down' USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'queued' AND NEW.status = 'queued' AND NEW.attempts = OLD.attempts THEN
        RETURN NEW;  -- still waiting (its next attempt may move)
    END IF;
    IF NOT (
        (OLD.status = 'queued' AND NEW.status = 'running' AND NEW.attempts = OLD.attempts + 1)
        OR (OLD.status = 'running' AND NEW.status = 'running' AND NEW.attempts = OLD.attempts + 1)
        OR (OLD.status = 'running' AND NEW.status = 'queued' AND NEW.attempts = OLD.attempts)
        OR (NEW.status IN ('done', 'failed', 'timeout') AND NEW.attempts = OLD.attempts)
    ) THEN
        RAISE EXCEPTION 'brutor: a scan request cannot go from % to %', OLD.status, NEW.status
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_skill_asset_bytes(text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_asset_bytes(p_content text, p_encoding text) RETURNS bytea
    LANGUAGE sql IMMUTABLE
    AS $$
SELECT CASE WHEN p_encoding = 'base64' THEN decode(p_content, 'base64')
            ELSE convert_to(p_content, 'UTF8') END
$$;


--
-- Name: brutor_skill_attributes(jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_attributes(p jsonb) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT
    AS $$
SELECT encode(sha256(convert_to(p::text, 'UTF8')), 'hex')
$$;


--
-- Name: brutor_skill_base64_canonical(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_base64_canonical(p text) RETURNS boolean
    LANGUAGE sql IMMUTABLE STRICT
    AS $_$
SELECT CASE
    WHEN p ~ '^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$'
        THEN translate(encode(decode(p, 'base64'), 'base64'), E'\n', '') = p
    ELSE false
END
$_$;


--
-- Name: brutor_skill_bundle_digest(character varying, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_bundle_digest(p_skill_id character varying, p_skill_md text) RETURNS text
    LANGUAGE sql STABLE
    AS $$
SELECT 'sha256:' || encode(sha256(convert_to(
           'brutor-skill-bundle 1' || E'\n'
           || coalesce(string_agg(f.digest || ' ' || f.path || E'\n', '' ORDER BY f.path COLLATE "C"), ''),
           'UTF8')), 'hex')
  FROM brutor_skill_files(p_skill_id, p_skill_md) AS f
$$;


--
-- Name: brutor_skill_clearance_forget_skill(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_clearance_forget_skill() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- The lock every distribution decision is made under: a decision in
    -- flight is waited for and then forgotten; one that starts later sees
    -- this change.
    PERFORM 1 FROM agent_skills WHERE id = NEW.skill_id FOR NO KEY UPDATE;
    DELETE FROM agent_skill_distribution_clearances WHERE skill_id = NEW.skill_id;
    RETURN NULL;
END
$$;


--
-- Name: brutor_skill_clearance_forget_tenant(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_clearance_forget_tenant() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    DELETE FROM agent_skill_distribution_clearances WHERE tenant_id = NEW.tenant_id;
    RETURN NULL;
END
$$;


--
-- Name: brutor_skill_digest(bytea); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_digest(p bytea) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT
    AS $$
SELECT encode(sha256(p), 'hex') || ' ' || octet_length(p)::text
$$;


--
-- Name: brutor_skill_field(text, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_field(p_name text, p_value text) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$
SELECT 'field ' || p_name || ' '
       || coalesce(brutor_skill_digest(convert_to(p_value, 'UTF8')), 'absent') || E'\n'
$$;


--
-- Name: brutor_skill_files(character varying, text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_files(p_skill_id character varying, p_skill_md text) RETURNS TABLE(kind_order integer, path text, digest text, line text)
    LANGUAGE sql STABLE
    AS $$
SELECT 0, 'SKILL.md'::text, brutor_skill_digest(convert_to(p_skill_md, 'UTF8')), NULL::text
 WHERE p_skill_md IS NOT NULL
UNION ALL
SELECT 1, s.filename::text, d.digest,
       'script ' || d.digest || ' ' || s.language::text || ' ' || s.execution_mode::text || ' '
       || brutor_skill_attributes(jsonb_build_object(
              'args_schema', s.args_schema::jsonb, 'description', s.description))
       || ' ' || s.filename
  FROM agent_skill_scripts AS s,
       LATERAL (SELECT brutor_skill_digest(convert_to(s.script_content, 'UTF8')) AS digest) AS d
 WHERE s.skill_id = p_skill_id
UNION ALL
SELECT 2, r.filename::text, d.digest,
       'resource ' || d.digest || ' '
       || brutor_skill_attributes(jsonb_build_object(
              'mime_type', r.mime_type, 'resource_type', r.resource_type::text))
       || ' ' || r.filename
  FROM agent_skill_resources AS r,
       LATERAL (SELECT brutor_skill_digest(convert_to(r.content, 'UTF8')) AS digest) AS d
 WHERE r.skill_id = p_skill_id
UNION ALL
SELECT 3, a.filename::text, d.digest,
       'asset ' || d.digest || ' ' || a.encoding || ' '
       || brutor_skill_attributes(jsonb_build_object(
              'asset_type', a.asset_type::text, 'description', a.description,
              'mime_type', a.mime_type, 'vars_schema', a.vars_schema::jsonb))
       || ' ' || a.filename
  FROM agent_skill_assets AS a,
       LATERAL (SELECT brutor_skill_digest(brutor_skill_asset_bytes(a.content, a.encoding)) AS digest) AS d
 WHERE a.skill_id = p_skill_id
$$;


--
-- Name: brutor_skill_manifest_bundle(text); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_manifest_bundle(p text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT
    AS $_$
SELECT substring(p from E'\nbundle (sha256:[0-9a-f]{64})\n$')
$_$;


--
-- Name: brutor_skill_metadata_valid(json); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_metadata_valid(p json) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    AS $$
SELECT CASE
    WHEN p IS NULL OR json_typeof(p) = 'null' THEN true
    WHEN json_typeof(p) <> 'object' THEN false
    ELSE NOT EXISTS (SELECT 1 FROM json_each(p) AS e WHERE json_typeof(e.value) <> 'string')
END
$$;


--
-- Name: brutor_skill_risk_classes_valid(jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_risk_classes_valid(p jsonb) RETURNS boolean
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


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: agent_skills; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skills (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(64) NOT NULL,
    description character varying(1024) NOT NULL,
    license character varying(1024),
    compatibility text,
    allowed_tools text,
    tenant_limits json,
    tenant_governance json,
    skill_md_content text NOT NULL,
    skill_md_hash character varying(64) NOT NULL,
    metadata json,
    version character varying(50) NOT NULL,
    status public.skillstatus NOT NULL,
    enabled boolean NOT NULL,
    distribution_enabled boolean DEFAULT false NOT NULL,
    disclosure_mode public.skilldisclosuremode DEFAULT 'PROGRESSIVE'::public.skilldisclosuremode NOT NULL,
    published_at timestamp with time zone,
    published_by character varying(255),
    deprecated_at timestamp with time zone,
    deprecation_reason text,
    validation_errors json,
    last_validated_at timestamp with time zone,
    execution_count integer NOT NULL,
    last_executed_at timestamp with time zone,
    workflow_definition json,
    workflow_executions json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    source_repo_id character varying(255),
    source_commit_sha character varying(64),
    source_path character varying(1024),
    created_by character varying(255),
    updated_by character varying(255),
    egress_allowlist json DEFAULT '[]'::json NOT NULL,
    content_manifest text,
    content_hash character varying(64),
    risk_classes jsonb,
    pricing jsonb,
    trusted_fact_source boolean DEFAULT false NOT NULL,
    skill_md text,
    gateway_config jsonb DEFAULT '{}'::jsonb NOT NULL,
    skill_sidecar text,
    bundle_digest character varying(71),
    parent_version_id character varying(255),
    source_digest character varying(1200),
    source_locator character varying(2048),
    verification_status character varying(16) DEFAULT 'unsigned'::character varying NOT NULL,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    revocation_reason text,
    origin_type character varying(16) DEFAULT 'manual'::character varying NOT NULL,
    content_authors json DEFAULT '[]'::json NOT NULL,
    source_repository character varying(1024),
    original_digest character varying(71),
    original_bundle_digest character varying(71),
    CONSTRAINT ck_agent_skills_bundle_digest CHECK ((((bundle_digest IS NULL) = (content_hash IS NULL)) AND ((bundle_digest IS NULL) OR ((bundle_digest)::text = public.brutor_skill_manifest_bundle(content_manifest))))),
    CONSTRAINT ck_agent_skills_content_hash_of_manifest CHECK (((content_hash IS NULL) OR ((content_manifest IS NOT NULL) AND ((content_hash)::text = encode(sha256(convert_to(content_manifest, 'UTF8'::name)), 'hex'::text))))),
    CONSTRAINT ck_agent_skills_content_hash_when_locked CHECK (((status = 'DRAFT'::public.skillstatus) = (content_hash IS NULL))),
    CONSTRAINT ck_agent_skills_gateway_config CHECK ((jsonb_typeof(gateway_config) = 'object'::text)),
    CONSTRAINT ck_agent_skills_metadata CHECK (((skill_md IS NULL) OR public.brutor_skill_metadata_valid(metadata))),
    CONSTRAINT ck_agent_skills_origin_type CHECK (((origin_type)::text = ANY ((ARRAY['manual'::character varying, 'zip'::character varying, 'git'::character varying, 'new_version'::character varying])::text[]))),
    CONSTRAINT ck_agent_skills_original_digest CHECK ((((original_digest IS NULL) = (original_bundle_digest IS NULL)) AND ((original_digest IS NULL) OR (((original_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text) AND ((original_bundle_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text))))),
    CONSTRAINT ck_agent_skills_parent_version CHECK (((parent_version_id)::text IS DISTINCT FROM (id)::text)),
    CONSTRAINT ck_agent_skills_pricing CHECK (((pricing IS NULL) OR (jsonb_typeof(pricing) = 'object'::text))),
    CONSTRAINT ck_agent_skills_revocation_stated CHECK ((((revoked_at IS NULL) = (revoked_by IS NULL)) AND ((revoked_at IS NULL) = (revocation_reason IS NULL)) AND ((revocation_reason IS NULL) OR (btrim(revocation_reason) <> ''::text)))),
    CONSTRAINT ck_agent_skills_revoked_when CHECK ((((status)::text = 'REVOKED'::text) = (revoked_at IS NOT NULL))),
    CONSTRAINT ck_agent_skills_risk_classes CHECK (public.brutor_skill_risk_classes_valid(risk_classes)),
    CONSTRAINT ck_agent_skills_sidecar_when_servable CHECK ((((status)::text = ANY (ARRAY['DRAFT'::text, 'ARCHIVED'::text, 'REVOKED'::text])) OR (skill_sidecar IS NOT NULL))),
    CONSTRAINT ck_agent_skills_skill_md_when_servable CHECK ((((status)::text = ANY (ARRAY['DRAFT'::text, 'ARCHIVED'::text, 'REVOKED'::text])) OR (skill_md IS NOT NULL))),
    CONSTRAINT ck_agent_skills_source_digest CHECK (((source_digest IS NULL) OR ((source_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text) OR ((source_digest)::text ~ '^git:([0-9a-f]{40}|[0-9a-f]{64}):[^[:cntrl:]]+$'::text))),
    CONSTRAINT ck_agent_skills_source_locator CHECK (((source_locator IS NULL) OR (((source_locator)::text <> ''::text) AND ((source_locator)::text !~ '[[:cntrl:]]'::text) AND ((source_locator)::text !~ '^[A-Za-z][A-Za-z0-9+.-]*://[^/]*@'::text) AND ((source_locator)::text !~ '^[A-Za-z][A-Za-z0-9+.-]*://[^?#]*[?#]'::text)))),
    CONSTRAINT ck_agent_skills_source_repository CHECK (((((COALESCE(source_digest, ''::character varying))::text ~~ 'git:%'::text) = (source_repository IS NOT NULL)) AND (NOT ((source_repository)::text IS DISTINCT FROM lower((source_repository)::text))))),
    CONSTRAINT ck_agent_skills_verification_status CHECK (((verification_status)::text = ANY ((ARRAY['unsigned'::character varying, 'unknown'::character varying])::text[])))
);


--
-- Name: brutor_skill_manifest(public.agent_skills); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_manifest(r public.agent_skills) RETURNS text
    LANGUAGE plpgsql STABLE
    AS $$
DECLARE
    v_bundle text := brutor_skill_bundle_digest(r.id, r.skill_md);
BEGIN
    RETURN 'brutor-skill-manifest 2' || E'\n'
        || brutor_skill_field('allowed_tools', r.allowed_tools)
        || brutor_skill_field('compatibility', r.compatibility)
        || brutor_skill_field('description', r.description)
        || brutor_skill_field('disclosure_mode', r.disclosure_mode::text)
        || brutor_skill_field('gateway_config', r.gateway_config::text)
        || brutor_skill_field('license', r.license)
        || brutor_skill_field('metadata', CASE WHEN r.metadata IS NULL OR json_typeof(r.metadata) = 'null' THEN NULL ELSE r.metadata::jsonb::text END)
        || brutor_skill_field('name', r.name)
        || brutor_skill_field('skill_md_content', r.skill_md_content)
        || brutor_skill_field('version', r.version)
        || 'risk_classes ' || CASE
               WHEN r.risk_classes IS NULL THEN 'undeclared'
               WHEN jsonb_array_length(r.risk_classes) = 0 THEN 'none'
               ELSE (SELECT string_agg(x, ',' ORDER BY x COLLATE "C")
                       FROM jsonb_array_elements_text(r.risk_classes) AS x) END || E'\n'
        || coalesce((
            SELECT string_agg(line || E'\n', '' ORDER BY line COLLATE "C")
              FROM (
                SELECT 'egress '
                       || CASE WHEN e->>'host' IS NOT NULL THEN 'host ' || (e->>'host')
                               ELSE 'cidr ' || (e->>'cidr') END
                       || ' '
                       || (SELECT string_agg(p, ',' ORDER BY p::integer)
                             FROM json_array_elements_text(e->'ports') AS p) AS line
                  FROM json_array_elements(coalesce(r.egress_allowlist, '[]'::json)) AS e
              ) AS egress), '')
        || 'skill_md ' || coalesce(brutor_skill_digest(convert_to(r.skill_md, 'UTF8')), 'absent') || E'\n'
        || 'sidecar ' || coalesce(brutor_skill_digest(convert_to(
               r.skill_sidecar || 'bundle_digest: "' || v_bundle || '"' || E'\n', 'UTF8')), 'absent') || E'\n'
        || coalesce((
            SELECT string_agg(f.line || E'\n', '' ORDER BY f.kind_order, f.path COLLATE "C")
              FROM brutor_skill_files(r.id, r.skill_md) AS f
             WHERE f.kind_order > 0), '')
        || 'bundle ' || v_bundle || E'\n';
END
$$;


--
-- Name: brutor_skill_origin_kept(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_skill_origin_kept() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.origin_type IS DISTINCT FROM OLD.origin_type AND OLD.origin_type <> 'manual' THEN
        RAISE EXCEPTION 'brutor: an imported skill version keeps its origin (%)', OLD.origin_type
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: brutor_tenant_never_changes(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.brutor_tenant_never_changes() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'a row of % cannot become another tenant''s', TG_TABLE_NAME
        USING ERRCODE = 'foreign_key_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = TG_NAME;
END
$$;


--
-- Name: kb_collection_bindings_change_log(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.kb_collection_bindings_change_log() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    changed_collection varchar;
BEGIN
    IF TG_OP = 'DELETE' THEN
        changed_collection := OLD.kb_collection_id;
    ELSE
        changed_collection := NEW.kb_collection_id;
    END IF;
    -- A binding deleted with its collection finds no collection row: the
    -- collection's own trigger has recorded the change.
    INSERT INTO kb_change_events (tenant_id, collection_id, kind)
    SELECT c.tenant_id, c.id, 'collection' FROM kb_collections c WHERE c.id = changed_collection;
    RETURN NULL;
END
$$;


--
-- Name: kb_collections_change_log(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.kb_collections_change_log() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, kind)
        VALUES (OLD.tenant_id, OLD.id, 'collection');
        RETURN NULL;
    END IF;
    IF (NEW.enabled, NEW.top_k, NEW.similarity_threshold, NEW.max_context_tokens,
        NEW.acl_enforcement, NEW.chunk_size_tokens, NEW.chunk_overlap_tokens,
        NEW.system_prompt_template)
       IS DISTINCT FROM
       (OLD.enabled, OLD.top_k, OLD.similarity_threshold, OLD.max_context_tokens,
        OLD.acl_enforcement, OLD.chunk_size_tokens, OLD.chunk_overlap_tokens,
        OLD.system_prompt_template) THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, kind)
        VALUES (NEW.tenant_id, NEW.id, 'collection');
    END IF;
    RETURN NULL;
END
$$;


--
-- Name: kb_documents_acl_version(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.kb_documents_acl_version() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.acl IS DISTINCT FROM OLD.acl THEN
        NEW.acl_version := OLD.acl_version + 1;
    ELSE
        NEW.acl_version := OLD.acl_version;
    END IF;
    RETURN NEW;
END
$$;


--
-- Name: kb_documents_change_log(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.kb_documents_change_log() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status = 'ready' THEN
            INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
            VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'content');
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (OLD.tenant_id, OLD.collection_id, OLD.id, 'deleted');
        RETURN NULL;
    END IF;
    IF NEW.collection_id IS DISTINCT FROM OLD.collection_id THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (OLD.tenant_id, OLD.collection_id, OLD.id, 'content'),
               (NEW.tenant_id, NEW.collection_id, NEW.id, 'content');
    ELSIF NEW.status = 'removed' AND OLD.status IS DISTINCT FROM 'removed' THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'removed');
    ELSIF (NEW.status = 'ready') IS DISTINCT FROM (OLD.status = 'ready') THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'content');
    END IF;
    IF NEW.acl IS DISTINCT FROM OLD.acl
       OR NEW.acl_indexed_version IS DISTINCT FROM OLD.acl_indexed_version THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'acl');
    END IF;
    RETURN NULL;
END
$$;


--
-- Name: oauth_tokens_new_credential_generation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.oauth_tokens_new_credential_generation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
        BEGIN
            IF NEW.revoked IS TRUE AND OLD.revoked IS NOT TRUE THEN
                NEW.credential_generation := gen_random_uuid();
            END IF;
            RETURN NEW;
        END
        $$;


--
-- Name: a2a_card_signing_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.a2a_card_signing_keys (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    kid character varying(64) NOT NULL,
    algorithm character varying(8) NOT NULL,
    public_jwk jsonb NOT NULL,
    private_key_encrypted text,
    status character varying(16) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255) NOT NULL,
    activate_at timestamp with time zone,
    retire_after timestamp with time zone,
    retired_at timestamp with time zone,
    CONSTRAINT ck_a2a_card_signing_keys_algorithm CHECK (((algorithm)::text = 'ES256'::text)),
    CONSTRAINT ck_a2a_card_signing_keys_status CHECK (((((status)::text = 'staged'::text) AND (activate_at IS NOT NULL) AND (retire_after IS NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'active'::text) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retiring'::text) AND (retire_after IS NOT NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retired'::text) AND (retired_at IS NOT NULL) AND (private_key_encrypted IS NULL))))
);


--
-- Name: a2a_push_notification_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.a2a_push_notification_configs (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    task_id character varying(64) NOT NULL,
    config_json json NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: a2a_tasks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.a2a_tasks (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    resource_group_id character varying(255),
    context_id character varying(64),
    state character varying(32) NOT NULL,
    status_timestamp timestamp with time zone DEFAULT now() NOT NULL,
    task_json jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    api_key_id character varying(255),
    gateway_user_id character varying(255),
    idp_user_id character varying(255),
    subject_id character varying(255),
    actor_agent_id character varying(255)
);


--
-- Name: acs_policy_attachments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.acs_policy_attachments (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    group_id character varying(255) NOT NULL,
    name character varying(128) NOT NULL,
    "position" integer NOT NULL,
    mode character varying(16) DEFAULT 'enforce'::character varying NOT NULL,
    scope character varying(16) DEFAULT 'all'::character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    spec_version character varying(32) NOT NULL,
    engine_version character varying(32) NOT NULL,
    manifest jsonb NOT NULL,
    rego_bundles jsonb,
    cedar_documents jsonb,
    manifest_sha256 character varying(64) NOT NULL,
    bound_points jsonb NOT NULL,
    annotator_bindings jsonb DEFAULT '{}'::jsonb NOT NULL,
    gateway_acknowledgement jsonb,
    version integer DEFAULT 1 NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_acs_policy_attachments_acknowledgement CHECK (((gateway_acknowledgement IS NULL) OR (jsonb_typeof(gateway_acknowledgement) = 'object'::text))),
    CONSTRAINT ck_acs_policy_attachments_counts CHECK ((("position" >= 0) AND (version >= 1))),
    CONSTRAINT ck_acs_policy_attachments_json CHECK (((jsonb_typeof(manifest) = 'object'::text) AND ((rego_bundles IS NULL) OR (jsonb_typeof(rego_bundles) = 'object'::text)) AND ((cedar_documents IS NULL) OR (jsonb_typeof(cedar_documents) = 'object'::text)) AND (jsonb_typeof(bound_points) = 'array'::text) AND (jsonb_typeof(annotator_bindings) = 'object'::text))),
    CONSTRAINT ck_acs_policy_attachments_mode CHECK (((mode)::text = ANY ((ARRAY['enforce'::character varying, 'evaluate_only'::character varying])::text[]))),
    CONSTRAINT ck_acs_policy_attachments_scope CHECK (((scope)::text = ANY ((ARRAY['all'::character varying, 'hooks'::character varying, 'gateway'::character varying])::text[]))),
    CONSTRAINT ck_acs_policy_attachments_sha CHECK (((manifest_sha256)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_acs_policy_attachments_spec CHECK (((spec_version)::text = ANY ((ARRAY['0.4.0-alpha.1'::character varying, '0.5.0-alpha.1'::character varying])::text[])))
);


--
-- Name: action_records; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.action_records (
    record_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    log_id character varying(64) NOT NULL,
    seq bigint NOT NULL,
    ai_system_id character varying(255),
    root_task_id character varying(255),
    proxy_log_id character varying(255),
    verdict character varying(32) NOT NULL,
    kind character varying(8) NOT NULL,
    surface character varying(32) NOT NULL,
    epoch character varying(96),
    "timestamp" timestamp with time zone NOT NULL,
    tags jsonb,
    record jsonb NOT NULL,
    statement bytea NOT NULL,
    kid character varying(182) NOT NULL,
    chain_parent_record_id character varying(64) GENERATED ALWAYS AS (((record -> 'chain'::text) ->> 'parent_record_id'::text)) STORED,
    chain_relation character varying(32) GENERATED ALWAYS AS (((record -> 'chain'::text) ->> 'relation'::text)) STORED,
    human_disposed boolean GENERATED ALWAYS AS (COALESCE((((record -> 'disposition'::text) -> 'human_disposed'::text) = 'true'::jsonb), false)) STORED,
    backfilled boolean GENERATED ALWAYS AS (COALESCE((((record -> 'context'::text) -> 'backfilled'::text) = 'true'::jsonb), false)) STORED,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: admin_device_authorizations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_device_authorizations (
    id character varying(50) NOT NULL,
    device_code_sha256 character varying(64) NOT NULL,
    user_code_sha256 character varying(64) NOT NULL,
    client_kind character varying(16) NOT NULL,
    client character varying(128),
    host_label character varying(128),
    ip_address character varying(45),
    user_agent text,
    requested_scope json,
    read_only boolean NOT NULL,
    status character varying(16) NOT NULL,
    interval_seconds integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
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


--
-- Name: admin_invitations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_invitations (
    id character varying(40) NOT NULL,
    customer_id character varying(40) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    kind character varying(20) NOT NULL,
    job_id character varying(40),
    email character varying(254),
    secret_sha256 character varying(64),
    created_at timestamp with time zone NOT NULL,
    approved_at timestamp with time zone,
    approved_by character varying(50),
    due_at timestamp with time zone,
    expires_at timestamp with time zone,
    sent_at timestamp with time zone,
    ended_at timestamp with time zone,
    end_reason character varying(20),
    accepted_by character varying(50),
    notices jsonb NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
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


--
-- Name: admin_mfa_resets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_mfa_resets (
    id character varying(36) NOT NULL,
    principal character varying(32) NOT NULL,
    target_admin_id character varying(50) NOT NULL,
    target_username character varying(100) NOT NULL,
    tenant_id character varying(255),
    reason text NOT NULL,
    via character varying(32) NOT NULL,
    status character varying(16) NOT NULL,
    requested_by_principal character varying(32),
    requested_by_id character varying(50),
    requested_by_name character varying(255) NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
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


--
-- Name: admin_passkey_challenges; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_passkey_challenges (
    sha256 character varying(64) NOT NULL,
    ends_at timestamp with time zone NOT NULL
);


--
-- Name: admin_passkeys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_passkeys (
    id character varying(36) NOT NULL,
    principal character varying(32) NOT NULL,
    admin_id character varying(50) NOT NULL,
    tenant_id character varying(255),
    rp_id character varying(255) NOT NULL,
    credential_id bytea NOT NULL,
    public_key bytea NOT NULL,
    sign_count bigint DEFAULT '0'::bigint NOT NULL,
    backup_eligible boolean NOT NULL,
    backed_up boolean NOT NULL,
    transports json NOT NULL,
    name character varying(60) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone
);


--
-- Name: admin_recovery_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_recovery_codes (
    id character varying(36) NOT NULL,
    principal character varying(32) NOT NULL,
    admin_id character varying(50) NOT NULL,
    code_sha256 character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    used_at timestamp with time zone,
    CONSTRAINT ck_admin_recovery_codes_sha256 CHECK (((code_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: admin_stream_tickets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_stream_tickets (
    ticket_hash character varying(64) NOT NULL,
    stream character varying(64) NOT NULL,
    admin_id character varying(255) NOT NULL,
    admin_type character varying(32) NOT NULL,
    tenant_id character varying(255),
    session_claims json NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: agent_card_capabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_card_capabilities (
    id character varying(255) NOT NULL,
    agent_card_id character varying(255) NOT NULL,
    capability_name character varying(255) NOT NULL,
    description text,
    input_schema json,
    output_schema json,
    timeout_secs integer,
    rate_limit_per_hour integer,
    data_classification json,
    handler_type character varying(32),
    handler_ref character varying(255),
    extensions jsonb,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    risk_classes jsonb,
    CONSTRAINT ck_agent_card_capabilities_risk_classes CHECK (((risk_classes IS NULL) OR ((jsonb_typeof(risk_classes) = 'array'::text) AND (risk_classes <@ '["destructive", "idempotent", "open_world", "read_only"]'::jsonb))))
);


--
-- Name: agent_cards; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_cards (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    version character varying(64) DEFAULT '1.0.0'::character varying NOT NULL,
    description text,
    source_url character varying(1024),
    icon_url character varying(2048),
    card_json json NOT NULL,
    supported_interfaces jsonb,
    extensions jsonb,
    protocol_version character varying(8) DEFAULT '0.3'::character varying NOT NULL,
    extended_card_json jsonb,
    tenant_limits json,
    tenant_governance json,
    signed_by character varying(255),
    signed_at timestamp with time zone,
    trust_tier character varying(32) DEFAULT 'unsigned'::character varying NOT NULL,
    revoked_at timestamp with time zone,
    revoked_reason text,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    health_status character varying(32) DEFAULT 'unknown'::character varying NOT NULL,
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
    trusted_fact_source boolean DEFAULT false NOT NULL,
    skill_settings jsonb,
    region character varying(32),
    received_card bytea,
    CONSTRAINT ck_agent_cards_one_signed_document CHECK (((received_card IS NULL) OR (signed_card_json IS NULL))),
    CONSTRAINT ck_agent_cards_outcome_signing_jwks_shape CHECK (((outcome_signing_jwks IS NULL) OR ((jsonb_typeof(outcome_signing_jwks) = 'object'::text) AND (COALESCE(jsonb_typeof((outcome_signing_jwks -> 'keys'::text)), 'none'::text) = 'array'::text) AND (NOT jsonb_path_exists(outcome_signing_jwks, '$."keys"[*]?(@.type() != "object")'::jsonpath))))),
    CONSTRAINT ck_agent_cards_skill_settings CHECK (((skill_settings IS NULL) OR (jsonb_typeof(skill_settings) = 'object'::text))),
    CONSTRAINT ck_agent_cards_task_pricing CHECK (((task_pricing IS NULL) OR (jsonb_typeof(task_pricing) = 'object'::text)))
);


--
-- Name: agent_certificate_denials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_certificate_denials (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    agent_id character varying(255) NOT NULL,
    x5t_s256 character(43) NOT NULL,
    spiffe_id character varying(2048),
    not_after timestamp with time zone,
    reason character varying(500) NOT NULL,
    created_by character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_agent_certificate_denials_reason CHECK (((char_length((reason)::text) >= 1) AND (char_length((reason)::text) <= 500))),
    CONSTRAINT ck_agent_certificate_denials_spiffe_id CHECK (((spiffe_id IS NULL) OR ((spiffe_id)::text ~ '^spiffe://[a-z0-9._-]{1,255}/[^\s?#]+$'::text))),
    CONSTRAINT ck_agent_certificate_denials_x5t CHECK ((x5t_s256 ~ '^[A-Za-z0-9_-]{43}$'::text))
);


--
-- Name: agent_grants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_grants (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    agent_id character varying(255) NOT NULL,
    action_type character varying(16) NOT NULL,
    target character varying(512) DEFAULT '*'::character varying NOT NULL,
    effect character varying(32) NOT NULL,
    constraints jsonb,
    enabled boolean DEFAULT true NOT NULL,
    expires_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revision integer DEFAULT 1 NOT NULL,
    CONSTRAINT ck_agent_grants_action_type CHECK (((action_type)::text = ANY ((ARRAY['llm_call'::character varying, 'mcp_tool'::character varying, 'a2a_call'::character varying, 'skill_exec'::character varying, 'host_tool'::character varying])::text[]))),
    CONSTRAINT ck_agent_grants_mcp_target CHECK ((((action_type)::text <> 'mcp_tool'::text) OR ((target)::text ~ '^[^/]+/.+$'::text))),
    CONSTRAINT ck_agent_grants_revision CHECK ((revision >= 1))
);


--
-- Name: agent_identities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_identities (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    owner_user_id integer,
    owner_label character varying(255),
    idp_server_id character varying(255),
    idp_subject character varying(512),
    source character varying(16) DEFAULT 'manual'::character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    revoked_at timestamp with time zone,
    expires_at timestamp with time zone,
    status character varying(16) DEFAULT 'active'::character varying NOT NULL,
    default_deny boolean DEFAULT true NOT NULL,
    enforcement_mode character varying(16) DEFAULT 'enforce'::character varying NOT NULL,
    autonomy_level character varying(24),
    implementation_name character varying(64),
    approved_versions jsonb DEFAULT '[]'::jsonb NOT NULL,
    require_release boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    required_claims jsonb,
    deleted_at timestamp with time zone,
    deleted_by character varying(255),
    credential_binding character varying(16) DEFAULT 'any'::character varying NOT NULL,
    approved_builds jsonb DEFAULT '[]'::jsonb NOT NULL,
    CONSTRAINT ck_agent_identities_approved_builds CHECK (((jsonb_typeof(approved_builds) = 'array'::text) AND (jsonb_array_length(approved_builds) <= 64) AND (NOT jsonb_path_exists(approved_builds, '$[*]?(!(@ like_regex "^sha256:[0-9a-f]{64}$"))'::jsonpath)))),
    CONSTRAINT ck_agent_identities_credential_binding CHECK (((credential_binding)::text = ANY ((ARRAY['any'::character varying, 'token'::character varying, 'mtls'::character varying, 'pop'::character varying])::text[]))),
    CONSTRAINT ck_agent_identities_deleted CHECK ((((status)::text = 'deleted'::text) = (deleted_at IS NOT NULL))),
    CONSTRAINT ck_agent_identities_required_claims CHECK (((required_claims IS NULL) OR (jsonb_typeof(required_claims) = 'object'::text)))
);


--
-- Name: agent_identity_approval_history; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_identity_approval_history (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    agent_id character varying(255) NOT NULL,
    approved_versions jsonb NOT NULL,
    valid_from timestamp with time zone DEFAULT now() NOT NULL,
    valid_to timestamp with time zone,
    changed_by character varying(255),
    source character varying(32) NOT NULL,
    approved_builds jsonb DEFAULT '[]'::jsonb NOT NULL,
    CONSTRAINT ck_agent_identity_approval_history_period CHECK (((valid_to IS NULL) OR (valid_to >= valid_from))),
    CONSTRAINT ck_agent_identity_approval_history_source CHECK (((source)::text = ANY ((ARRAY['declaration'::character varying, 'backfill_contract'::character varying, 'backfill_live'::character varying])::text[])))
);


--
-- Name: agent_implementation_releases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_implementation_releases (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    agent_id character varying(255) NOT NULL,
    name character varying(64) NOT NULL,
    version character varying(64) NOT NULL,
    build character varying(128) DEFAULT ''::character varying NOT NULL,
    trust character varying(16) NOT NULL,
    first_seen_at timestamp with time zone NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    run_count integer DEFAULT 0 NOT NULL,
    fingerprints jsonb DEFAULT '[]'::jsonb NOT NULL,
    CONSTRAINT ck_agent_implementation_releases_trust CHECK (((trust)::text = ANY ((ARRAY['verified'::character varying, 'declared'::character varying])::text[])))
);


--
-- Name: agent_skill_activations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_activations (
    id character varying(32) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    principal_ref character varying(512) NOT NULL,
    group_id character varying(255),
    skill_id character varying(255),
    skill_name character varying(64) NOT NULL,
    skill_version character varying(50) NOT NULL,
    content_hash character varying(64),
    parent_id character varying(32),
    depth integer NOT NULL,
    origin character varying(24) NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    closed_at timestamp with time zone,
    close_reason character varying(16),
    revoked_seen_at timestamp with time zone,
    CONSTRAINT ck_agent_skill_activations_close_reason CHECK (((close_reason IS NULL) OR ((close_reason)::text = ANY ((ARRAY['closed'::character varying, 'run_ended'::character varying, 'expired'::character varying, 'cascade'::character varying])::text[])))),
    CONSTRAINT ck_agent_skill_activations_closed CHECK (((closed_at IS NULL) = (close_reason IS NULL))),
    CONSTRAINT ck_agent_skill_activations_depth CHECK (((depth >= 1) AND (depth <= 8))),
    CONSTRAINT ck_agent_skill_activations_origin CHECK (((origin)::text = ANY ((ARRAY['mcp_load'::character varying, 'mcp_skill_entry'::character varying, 'rest'::character varying, 'a2a'::character varying])::text[])))
);


--
-- Name: agent_skill_active_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_active_versions (
    tenant_id character varying(255) NOT NULL,
    skill_name character varying(255) NOT NULL,
    agent_skill_id character varying(255) NOT NULL,
    selected_by character varying(255) NOT NULL,
    selected_at timestamp with time zone NOT NULL,
    reason text
);


--
-- Name: agent_skill_admission_exceptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_admission_exceptions (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    content_hash character varying(64) NOT NULL,
    scanner_id character varying(64) NOT NULL,
    kind character varying(32) NOT NULL,
    reason text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_by character varying(255) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    revoke_reason text,
    CONSTRAINT ck_skill_admission_exception_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_skill_admission_exception_expiry CHECK ((expires_at > created_at)),
    CONSTRAINT ck_skill_admission_exception_kind CHECK (((kind)::text = ANY ((ARRAY['findings'::character varying, 'scanner_failure'::character varying, 'commands_on_load'::character varying, 'preapproved_shells'::character varying])::text[]))),
    CONSTRAINT ck_skill_admission_exception_reason CHECK ((length(TRIM(BOTH FROM reason)) > 0)),
    CONSTRAINT ck_skill_admission_exception_subject CHECK ((((scanner_id)::text = 'brutor-content-check'::text) = ((kind)::text = ANY ((ARRAY['commands_on_load'::character varying, 'preapproved_shells'::character varying])::text[]))))
);


--
-- Name: agent_skill_admission_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_admission_policies (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    version integer NOT NULL,
    policy json NOT NULL,
    reason text,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_skill_admission_policy_version CHECK ((version >= 1))
);


--
-- Name: agent_skill_assets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_assets (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    asset_type public.assettype NOT NULL,
    filename character varying(255) NOT NULL,
    description text,
    content text NOT NULL,
    content_hash character varying(64) NOT NULL,
    mime_type character varying(100),
    size_bytes integer,
    encoding character varying(20) NOT NULL,
    vars_schema json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_agent_skill_assets_encoding CHECK ((((encoding)::text = ANY ((ARRAY['utf-8'::character varying, 'base64'::character varying])::text[])) AND (((encoding)::text <> 'base64'::text) OR public.brutor_skill_base64_canonical(content))))
);


--
-- Name: agent_skill_blocks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_blocks (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    kind character varying(16) NOT NULL,
    value character varying(1024) NOT NULL,
    bundle_digest character varying(71),
    reason text NOT NULL,
    created_by character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    lifted_by character varying(255),
    lifted_at timestamp with time zone,
    lift_reason text,
    original_digest character varying(71),
    CONSTRAINT ck_agent_skill_blocks_bundle_digest CHECK (((bundle_digest IS NULL) OR (((kind)::text = 'content_hash'::text) AND ((bundle_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_agent_skill_blocks_kind CHECK (((kind)::text = ANY ((ARRAY['content_hash'::character varying, 'repository'::character varying])::text[]))),
    CONSTRAINT ck_agent_skill_blocks_lifted CHECK ((((lifted_at IS NULL) = (lifted_by IS NULL)) AND ((lifted_at IS NULL) = (lift_reason IS NULL)))),
    CONSTRAINT ck_agent_skill_blocks_original_digest CHECK (((original_digest IS NULL) OR (((kind)::text = 'content_hash'::text) AND ((original_digest)::text ~ '^sha256:[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_agent_skill_blocks_reason CHECK (((TRIM(BOTH FROM reason) <> ''::text) AND ((lift_reason IS NULL) OR (TRIM(BOTH FROM lift_reason) <> ''::text)))),
    CONSTRAINT ck_agent_skill_blocks_value CHECK (
CASE kind
    WHEN 'content_hash'::text THEN ((value)::text ~ '^[0-9a-f]{64}$'::text)
    ELSE (((value)::text = lower((value)::text)) AND ((value)::text ~ '^[^/[:space:]]+(/[^/[:space:]]+)+$'::text))
END)
);


--
-- Name: agent_skill_dependencies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_dependencies (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    parent_skill_id character varying(255) NOT NULL,
    dependency_skill_id character varying(255) NOT NULL,
    dependency_type public.dependencytype NOT NULL,
    execution_order integer NOT NULL,
    condition json,
    description character varying(500),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255)
);


--
-- Name: agent_skill_dependency_inventories; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_dependency_inventories (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    content_hash character varying(64) NOT NULL,
    format_version integer NOT NULL,
    publisher_trust character varying(16) NOT NULL,
    signature_files json NOT NULL,
    complete boolean NOT NULL,
    truncated boolean NOT NULL,
    manifests json NOT NULL,
    dependency_count integer NOT NULL,
    unpinned_count integer NOT NULL,
    unhashed_count integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_skill_dependency_inventory_counts CHECK (((dependency_count >= 0) AND (unpinned_count >= 0) AND (unhashed_count >= 0) AND (unpinned_count <= dependency_count) AND (unhashed_count <= dependency_count))),
    CONSTRAINT ck_skill_dependency_inventory_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_skill_dependency_inventory_trust CHECK (((publisher_trust)::text = ANY ((ARRAY['verified'::character varying, 'unsigned'::character varying, 'unknown'::character varying, 'invalid'::character varying])::text[])))
);


--
-- Name: agent_skill_distribution_clearances; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_distribution_clearances (
    skill_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    content_hash character varying(64) NOT NULL,
    admitted boolean NOT NULL,
    policy_version integer NOT NULL,
    scanner_versions json NOT NULL,
    refused json DEFAULT '[]'::json NOT NULL,
    decided_at timestamp with time zone DEFAULT now() NOT NULL,
    valid_until timestamp with time zone,
    decided_by character varying(255),
    CONSTRAINT ck_skill_clearance_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: agent_skill_executions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_executions (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255),
    group_id character varying(255),
    user_id integer,
    skill_name character varying(64),
    skill_version character varying(50),
    group_name character varying(255),
    username character varying(255),
    request_id character varying(255) NOT NULL,
    correlation_id character varying(255),
    parent_execution_id character varying(255),
    execution_status public.executionstatus NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    running_at timestamp with time zone,
    completed_at timestamp with time zone,
    duration_ms integer,
    mcp_servers_used json,
    llm_models_used json,
    total_tokens integer,
    total_mcp_calls integer,
    estimated_cost_usd double precision,
    approval_status public.approvalstatus NOT NULL,
    approved_by character varying(255),
    approved_at timestamp with time zone,
    approval_notes text,
    approval_expires_at timestamp with time zone,
    error_type character varying(100),
    error_message text,
    error_details json,
    execution_context json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    skill_content_hash character varying(64),
    principal_ref character varying(512),
    root_task_id character varying(255)
);


--
-- Name: agent_skill_inventory_dependencies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_inventory_dependencies (
    id character varying(255) NOT NULL,
    inventory_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    "position" integer NOT NULL,
    ecosystem character varying(16) NOT NULL,
    name character varying(214) NOT NULL,
    version_spec character varying(128),
    source_kind character varying(16) NOT NULL,
    pinned boolean NOT NULL,
    hashed boolean NOT NULL,
    locked_by character varying(1024),
    effectively_pinned boolean NOT NULL,
    effectively_hashed boolean NOT NULL,
    scope character varying(16) NOT NULL,
    lockfile boolean NOT NULL,
    source_file character varying(1024) NOT NULL,
    line integer,
    CONSTRAINT ck_skill_inventory_dependency_ecosystem CHECK (((ecosystem)::text = ANY ((ARRAY['pypi'::character varying, 'npm'::character varying])::text[]))),
    CONSTRAINT ck_skill_inventory_dependency_no_url CHECK ((((source_kind)::text = 'registry'::text) OR (version_spec IS NULL))),
    CONSTRAINT ck_skill_inventory_dependency_scope CHECK (((scope)::text = ANY ((ARRAY['runtime'::character varying, 'optional'::character varying, 'dev'::character varying, 'build'::character varying, 'peer'::character varying])::text[]))),
    CONSTRAINT ck_skill_inventory_dependency_source_kind CHECK (((source_kind)::text = ANY ((ARRAY['registry'::character varying, 'vcs'::character varying, 'url'::character varying, 'path'::character varying, 'workspace'::character varying, 'alias'::character varying])::text[])))
);


--
-- Name: agent_skill_rescan_results; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_rescan_results (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    evidence_id character varying(255) NOT NULL,
    content_hash character varying(64) NOT NULL,
    scanner_id character varying(64) NOT NULL,
    outcome character varying(16) NOT NULL,
    action character varying(16) NOT NULL,
    policy_version integer NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_skill_rescan_result_action CHECK (((action)::text = ANY ((ARRAY['none'::character varying, 'alerted'::character varying, 'switched_off'::character varying])::text[]))),
    CONSTRAINT ck_skill_rescan_result_outcome CHECK (((outcome)::text = ANY ((ARRAY['passed'::character varying, 'findings'::character varying, 'failed'::character varying, 'not_required'::character varying, 'superseded'::character varying])::text[]))),
    CONSTRAINT ck_skill_rescan_result_switched_off CHECK ((((action)::text <> 'switched_off'::text) OR ((outcome)::text = 'findings'::text)))
);


--
-- Name: agent_skill_resources; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_resources (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    resource_type public.skillresourcetype NOT NULL,
    filename character varying(255) NOT NULL,
    content text NOT NULL,
    content_hash character varying(64) NOT NULL,
    mime_type character varying(100),
    size_bytes integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: agent_skill_scan_evidence; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_scan_evidence (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    content_hash character varying(64) NOT NULL,
    scanner_id character varying(64) NOT NULL,
    scanner_version character varying(64),
    rules_digest character varying(64),
    policy_fingerprint character varying(64),
    status character varying(16) NOT NULL,
    error_code character varying(64),
    max_severity character varying(16),
    findings_count integer NOT NULL,
    findings json NOT NULL,
    findings_truncated boolean NOT NULL,
    analyzers json NOT NULL,
    trigger character varying(16) NOT NULL,
    requested_by character varying(255),
    started_at timestamp with time zone NOT NULL,
    completed_at timestamp with time zone NOT NULL,
    duration_ms integer,
    incomplete_reasons json DEFAULT '[]'::json NOT NULL,
    scan_request_id character varying(255) NOT NULL,
    CONSTRAINT ck_skill_scan_evidence_analysis_identified CHECK ((((status)::text <> ALL ((ARRAY['clean'::character varying, 'findings'::character varying, 'incomplete'::character varying])::text[])) OR ((scanner_version IS NOT NULL) AND (rules_digest IS NOT NULL)))),
    CONSTRAINT ck_skill_scan_evidence_clean_has_none CHECK ((((status)::text <> 'clean'::text) OR (findings_count = 0))),
    CONSTRAINT ck_skill_scan_evidence_digests CHECK ((((content_hash)::text ~ '^[0-9a-f]{64}$'::text) AND ((rules_digest IS NULL) OR ((rules_digest)::text ~ '^[0-9a-f]{64}$'::text)) AND ((policy_fingerprint IS NULL) OR ((policy_fingerprint)::text ~ '^[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_skill_scan_evidence_findings_count CHECK ((findings_count >= 0)),
    CONSTRAINT ck_skill_scan_evidence_findings_has_some CHECK ((((status)::text <> 'findings'::text) OR (findings_count > 0))),
    CONSTRAINT ck_skill_scan_evidence_incomplete_reasons CHECK (((json_typeof(incomplete_reasons) = 'array'::text) AND (((status)::text = 'incomplete'::text) OR (json_array_length(incomplete_reasons) = 0)))),
    CONSTRAINT ck_skill_scan_evidence_severity CHECK (((max_severity IS NULL) OR ((max_severity)::text = ANY ((ARRAY['info'::character varying, 'low'::character varying, 'medium'::character varying, 'high'::character varying, 'critical'::character varying])::text[])))),
    CONSTRAINT ck_skill_scan_evidence_status CHECK (((status)::text = ANY ((ARRAY['clean'::character varying, 'findings'::character varying, 'error'::character varying, 'timeout'::character varying, 'not_run'::character varying, 'incomplete'::character varying])::text[])))
);


--
-- Name: agent_skill_scan_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_scan_requests (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    content_hash character varying(64) NOT NULL,
    scanner_id character varying(64) NOT NULL,
    scanner_version character varying(64) NOT NULL,
    status character varying(16) NOT NULL,
    trigger character varying(16) NOT NULL,
    requested_by character varying(255),
    attempts integer NOT NULL,
    lease_owner character varying(64),
    lease_expires_at timestamp with time zone,
    next_attempt_at timestamp with time zone NOT NULL,
    deadline_at timestamp with time zone NOT NULL,
    error_code character varying(64),
    created_at timestamp with time zone NOT NULL,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    CONSTRAINT ck_skill_scan_request_attempts CHECK ((attempts >= 0)),
    CONSTRAINT ck_skill_scan_request_completed CHECK ((((status)::text = ANY ((ARRAY['done'::character varying, 'failed'::character varying, 'timeout'::character varying])::text[])) = (completed_at IS NOT NULL))),
    CONSTRAINT ck_skill_scan_request_deadline CHECK ((deadline_at > created_at)),
    CONSTRAINT ck_skill_scan_request_digest CHECK (((content_hash)::text ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT ck_skill_scan_request_lease CHECK ((((status)::text = 'running'::text) = ((lease_owner IS NOT NULL) AND (lease_expires_at IS NOT NULL)))),
    CONSTRAINT ck_skill_scan_request_status CHECK (((status)::text = ANY ((ARRAY['queued'::character varying, 'running'::character varying, 'done'::character varying, 'failed'::character varying, 'timeout'::character varying])::text[])))
);


--
-- Name: agent_skill_scripts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_skill_scripts (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    skill_id character varying(255) NOT NULL,
    filename character varying(255) NOT NULL,
    description text,
    script_content text NOT NULL,
    script_hash character varying(64) NOT NULL,
    language public.scriptlanguage NOT NULL,
    execution_mode public.scriptexecutionmode NOT NULL,
    args_schema json,
    approved_by character varying(255),
    approved_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_asset_factsheets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_asset_factsheets (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    asset_id character varying(255) NOT NULL,
    period_hours integer NOT NULL,
    snapshot_json jsonb NOT NULL,
    trigger character varying(32),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_assets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_assets (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    asset_kind character varying(32) NOT NULL,
    ref_id character varying(255) NOT NULL,
    display_name character varying(255),
    icon_url character varying(1024),
    source_enabled boolean,
    observed boolean,
    owner character varying(255),
    lifecycle_stage character varying(32) DEFAULT 'active'::character varying NOT NULL,
    risk_tier character varying(32),
    intended_use text,
    gpai_classification character varying(24),
    operated_by character varying(16),
    enforcement_mode character varying(16) DEFAULT 'off'::character varying NOT NULL,
    tags jsonb,
    status character varying(32) DEFAULT 'ok'::character varying NOT NULL,
    source character varying(16) DEFAULT 'discovered'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_system_assurance_reports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_assurance_reports (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    period_hours integer NOT NULL,
    report_json jsonb NOT NULL,
    health_state character varying(16),
    contract_version integer,
    contract_hash character varying(80),
    trigger character varying(24) DEFAULT 'manual'::character varying NOT NULL,
    captured_by character varying(255),
    signature_json jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_system_baseline_epochs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_baseline_epochs (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    metric_key character varying(64) NOT NULL,
    basis character varying(16) DEFAULT 'runs'::character varying NOT NULL,
    caller_system_id character varying(255) DEFAULT 'all'::character varying NOT NULL,
    bucket character varying(128) DEFAULT 'all'::character varying NOT NULL,
    starts_at timestamp with time zone NOT NULL,
    kind character varying(32) NOT NULL,
    drift_event_id character varying(64),
    measurement_change_id character varying(64),
    reason text,
    declared_by character varying(255),
    declared_at timestamp with time zone DEFAULT now() NOT NULL,
    record_id character varying(64),
    sealed_at timestamp with time zone,
    CONSTRAINT ck_ai_system_baseline_epochs_basis CHECK (((basis)::text = ANY ((ARRAY['runs'::character varying, 'segments'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_baseline_epochs_kind CHECK (((kind)::text = ANY ((ARRAY['accepted_change'::character varying, 'false_positive'::character varying, 'measurement_change'::character varying, 'catalogue_change'::character varying])::text[])))
);


--
-- Name: ai_system_baselines; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_baselines (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    metric_key character varying(64) NOT NULL,
    bucket character varying(128) DEFAULT 'all'::character varying NOT NULL,
    actor_id character varying(255) DEFAULT 'all'::character varying NOT NULL,
    basis character varying(16) DEFAULT 'runs'::character varying NOT NULL,
    caller_system_id character varying(255) DEFAULT 'all'::character varying NOT NULL,
    median double precision,
    mad double precision,
    p50 double precision,
    p90 double precision,
    p99 double precision,
    distribution jsonb,
    sample_count integer DEFAULT 0 NOT NULL,
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    state character varying(16) DEFAULT 'learning'::character varying NOT NULL,
    computed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_ai_system_baselines_basis CHECK (((basis)::text = ANY ((ARRAY['runs'::character varying, 'segments'::character varying])::text[])))
);


--
-- Name: ai_system_change_previews; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_change_previews (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    note text,
    changes jsonb NOT NULL,
    base_closure jsonb NOT NULL,
    base_hash character varying(80) NOT NULL,
    draft_closure jsonb NOT NULL,
    draft_hash character varying(80) NOT NULL,
    diff_summary jsonb,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    applied_at timestamp with time zone,
    applied_by character varying(255),
    CONSTRAINT ck_change_previews_expiry CHECK ((expires_at > created_at))
);


--
-- Name: ai_system_compliance_profiles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_compliance_profiles (
    ai_system_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    core jsonb DEFAULT '{}'::jsonb NOT NULL,
    frameworks jsonb DEFAULT '{}'::jsonb NOT NULL,
    declaration_record_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255)
);


--
-- Name: ai_system_contracts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_contracts (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    version integer NOT NULL,
    contract_hash character varying(80) NOT NULL,
    resolved_closure jsonb NOT NULL,
    status character varying(16) DEFAULT 'draft'::character varying NOT NULL,
    diff_from_version integer,
    diff_summary jsonb,
    lifecycle_stage_at_promotion character varying(32),
    dry_run_summary jsonb,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    approved_by character varying(255),
    approved_at timestamp with time zone,
    promoted_at timestamp with time zone,
    rejection_reason text,
    created_by_principal character varying(32),
    created_by_id character varying(64),
    approved_by_principal character varying(32),
    approved_by_id character varying(64),
    self_approved boolean DEFAULT false NOT NULL
);


--
-- Name: ai_system_data_scopes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_data_scopes (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    mode character varying(8) DEFAULT 'audit'::character varying NOT NULL,
    on_unbound character varying(8) DEFAULT 'deny'::character varying NOT NULL,
    keys jsonb DEFAULT '[]'::jsonb NOT NULL,
    rules jsonb DEFAULT '[]'::jsonb NOT NULL,
    unscoped_tools jsonb DEFAULT '[]'::jsonb NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by character varying(255),
    CONSTRAINT ck_data_scope_mcp_names CHECK (((NOT jsonb_path_exists(rules, '$[*]."tool"?(!(@ like_regex "^(skill|a2a|model):.|^[^/*?:\\s[:cntrl:]]+/[^/*?:\\s[:cntrl:]]+$"))'::jsonpath)) AND (NOT jsonb_path_exists(unscoped_tools, '$[*]?(!(@ like_regex "^(skill|a2a|model):.|^[^/*?:\\s[:cntrl:]]+/[^/*?:\\s[:cntrl:]]+$"))'::jsonpath)))),
    CONSTRAINT ck_data_scope_mode CHECK (((mode)::text = ANY ((ARRAY['off'::character varying, 'audit'::character varying, 'enforce'::character varying])::text[]))),
    CONSTRAINT ck_data_scope_on_unbound CHECK (((on_unbound)::text = ANY ((ARRAY['deny'::character varying, 'allow'::character varying])::text[])))
);


--
-- Name: ai_system_dependencies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_dependencies (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    role character varying(32) NOT NULL,
    depends_on_system_id character varying(255),
    agent_card_id character varying(255),
    criticality character varying(16) DEFAULT 'critical'::character varying NOT NULL,
    fallback text,
    contributes_to_decision boolean DEFAULT true NOT NULL,
    separability_rationale text,
    separability_record_id character varying(64),
    separability_sealed_at timestamp with time zone,
    contract_pin character varying(64),
    supplier_legal_entity character varying(255),
    assumptions jsonb DEFAULT '{}'::jsonb NOT NULL,
    expected_outcomes jsonb,
    declared_by character varying(255),
    declared_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by character varying(255),
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_ai_system_dependencies_criticality CHECK (((criticality)::text = ANY ((ARRAY['critical'::character varying, 'degradable'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_dependencies_no_self_edge CHECK (((ai_system_id)::text <> (depends_on_system_id)::text)),
    CONSTRAINT ck_ai_system_dependencies_role CHECK (((role)::text = ANY ((ARRAY['shared_service'::character varying, 'external'::character varying])::text[])))
);


--
-- Name: ai_system_drift_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_drift_events (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    actor_id character varying(255),
    basis character varying(16) DEFAULT 'runs'::character varying NOT NULL,
    caller_system_id character varying(255),
    drift_class character varying(24) NOT NULL,
    metric_key character varying(64) NOT NULL,
    detected_at timestamp with time zone DEFAULT now() NOT NULL,
    change_point_at timestamp with time zone,
    baseline_value double precision,
    observed_value double precision,
    effect_size double precision,
    direction character varying(8),
    severity character varying(16) DEFAULT 'medium'::character varying NOT NULL,
    attributed_cause character varying(32) DEFAULT 'unexplained'::character varying NOT NULL,
    cause_confidence double precision,
    cause_evidence jsonb,
    correlated_metrics jsonb,
    response_taken jsonb,
    system_alert_id character varying(64),
    status character varying(16) DEFAULT 'active'::character varying NOT NULL,
    resolution_note text,
    resolved_by character varying(255),
    resolved_at timestamp with time zone,
    resolution_kind character varying(32),
    CONSTRAINT ck_ai_system_drift_events_basis CHECK (((basis)::text = ANY ((ARRAY['runs'::character varying, 'segments'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_drift_events_open_no_kind CHECK ((((status)::text <> ALL ((ARRAY['active'::character varying, 'acknowledged'::character varying])::text[])) OR (resolution_kind IS NULL))),
    CONSTRAINT ck_ai_system_drift_events_resolution_kind CHECK (((resolution_kind IS NULL) OR ((resolution_kind)::text = ANY ((ARRAY['accepted_change'::character varying, 'cause_fixed'::character varying, 'false_positive'::character varying, 'auto_cleared'::character varying])::text[]))))
);


--
-- Name: ai_system_evidence; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_evidence (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    kind character varying(40) NOT NULL,
    title character varying(500) NOT NULL,
    notes text,
    uri text,
    sha256 character varying(64),
    assessor character varying(255),
    independent boolean,
    produced_at timestamp with time zone,
    valid_until timestamp with time zone,
    dependency_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255)
);


--
-- Name: ai_system_gate_exceptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_gate_exceptions (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    requirement character varying(64) NOT NULL,
    granted_level character varying(16) NOT NULL,
    justification text NOT NULL,
    granted_by character varying(255) NOT NULL,
    granted_by_id character varying(255),
    granted_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    reminded_at timestamp with time zone,
    CONSTRAINT ck_gate_exceptions_justification CHECK (((char_length(justification) >= 20) AND (char_length(justification) <= 4000))),
    CONSTRAINT ck_gate_exceptions_level CHECK (((granted_level)::text = 'bound_key'::text)),
    CONSTRAINT ck_gate_exceptions_requirement CHECK (((requirement)::text = 'workload_identity_enforced'::text)),
    CONSTRAINT ck_gate_exceptions_window CHECK (((expires_at > granted_at) AND (expires_at <= (granted_at + '180 days'::interval))))
);


--
-- Name: ai_system_health; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_health (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    health_state character varying(16) DEFAULT 'unknown'::character varying NOT NULL,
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
    runs_24h integer DEFAULT 0 NOT NULL,
    last_run_at timestamp with time zone,
    open_drift_events integer DEFAULT 0 NOT NULL,
    reasons jsonb,
    dependency_cap jsonb,
    recent_runs jsonb,
    computed_at timestamp with time zone DEFAULT now() NOT NULL,
    delegate_basis_score double precision,
    CONSTRAINT ck_ai_system_health_delegate_basis_score CHECK (((delegate_basis_score IS NULL) OR ((delegate_basis_score >= (0)::double precision) AND (delegate_basis_score <= (1)::double precision))))
);


--
-- Name: ai_system_incident_window_findings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_incident_window_findings (
    incident_window_id character varying(64) NOT NULL,
    drift_event_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    role character varying(16) NOT NULL,
    attached_by character varying(255),
    attached_at timestamp with time zone DEFAULT now() NOT NULL,
    record_id character varying(64),
    sealed_at timestamp with time zone,
    CONSTRAINT ck_ai_system_incident_window_findings_role CHECK (((role)::text = ANY ((ARRAY['declared'::character varying, 'attached'::character varying])::text[])))
);


--
-- Name: ai_system_incident_windows; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_incident_windows (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255),
    resource_type character varying(32),
    resource_id character varying(255),
    starts_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    cause_category character varying(32) NOT NULL,
    reason text NOT NULL,
    drift_event_id character varying(64),
    declared_by character varying(255),
    declared_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by character varying(255),
    updated_at timestamp with time zone,
    record_id character varying(64),
    sealed_at timestamp with time zone,
    CONSTRAINT ck_ai_system_incident_windows_bounds CHECK ((ends_at > starts_at)),
    CONSTRAINT ck_ai_system_incident_windows_cause CHECK (((cause_category)::text = ANY ((ARRAY['provider_outage'::character varying, 'platform_incident'::character varying, 'maintenance'::character varying, 'other'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_incident_windows_resource CHECK (((resource_type IS NULL) = (resource_id IS NULL))),
    CONSTRAINT ck_ai_system_incident_windows_resource_type CHECK (((resource_type IS NULL) OR ((resource_type)::text = ANY ((ARRAY['model'::character varying, 'provider'::character varying, 'mcp_server'::character varying, 'skill'::character varying, 'knowledge_base'::character varying, 'agent'::character varying])::text[]))))
);


--
-- Name: ai_system_lifecycle_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_lifecycle_events (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    event_type character varying(32) DEFAULT 'stage_transition'::character varying NOT NULL,
    from_stage character varying(32),
    to_stage character varying(32),
    subject_id character varying(64),
    details jsonb,
    approved_by character varying(255),
    recorded_by character varying(255) NOT NULL,
    recorded_by_id character varying(255),
    successor_system_id character varying(255),
    no_successor boolean DEFAULT false NOT NULL,
    note text,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_ai_system_lifecycle_events_stage CHECK ((((event_type)::text <> 'stage_transition'::text) OR (to_stage IS NOT NULL))),
    CONSTRAINT ck_ai_system_lifecycle_events_type CHECK (((event_type)::text = ANY ((ARRAY['stage_transition'::character varying, 'agent.new_release'::character varying])::text[])))
);


--
-- Name: ai_system_liveness_expectations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_liveness_expectations (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    mode character varying(16) DEFAULT 'on_demand'::character varying NOT NULL,
    expected_min_runs integer DEFAULT 1 NOT NULL,
    window_seconds integer DEFAULT 3600 NOT NULL,
    grace_seconds integer DEFAULT 300 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    max_quiet_processed_seconds integer,
    learned_from_runs integer,
    learned_median_gap_seconds integer,
    learned_p95_gap_seconds integer,
    learned_at timestamp with time zone,
    accepted_from_learned boolean DEFAULT false NOT NULL,
    last_seen_run_at timestamp with time zone,
    last_checked_at timestamp with time zone,
    last_alert_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_system_reach_rules; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_reach_rules (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    scope_key character varying(64) NOT NULL,
    group_by character varying(72) NOT NULL,
    window_hours integer DEFAULT 24 NOT NULL,
    max_distinct integer NOT NULL,
    severity character varying(8) DEFAULT 'high'::character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    CONSTRAINT ck_reach_max CHECK ((max_distinct >= 1)),
    CONSTRAINT ck_reach_severity CHECK (((severity)::text = ANY ((ARRAY['low'::character varying, 'medium'::character varying, 'high'::character varying, 'critical'::character varying])::text[]))),
    CONSTRAINT ck_reach_window CHECK (((window_hours >= 1) AND (window_hours <= 720)))
);


--
-- Name: ai_system_record_access; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_record_access (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    correlation_id character varying(255),
    tool character varying(255) NOT NULL,
    scope_key character varying(64) NOT NULL,
    record_ref character varying(64),
    verdict character varying(20) NOT NULL,
    mode character varying(8) NOT NULL,
    subject_id character varying(255),
    api_key_id character varying(255),
    agent_id character varying(255),
    accessed_at timestamp with time zone DEFAULT now() NOT NULL,
    record_ref_kid character varying(16),
    record_refs jsonb,
    CONSTRAINT ck_record_access_refs CHECK ((((record_ref IS NULL) AND (record_ref_kid IS NULL) AND (record_refs IS NULL)) OR COALESCE((((record_ref)::text ~ '^[0-9a-f]{64}$'::text) AND ((record_ref_kid)::text ~ '^[a-z][a-z0-9-]{2,15}$'::text) AND (jsonb_typeof(record_refs) = 'object'::text) AND ((record_refs ->> (record_ref_kid)::text) = (record_ref)::text)), false)))
);


--
-- Name: ai_system_replay_cases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_replay_cases (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    suite_id character varying(64) NOT NULL,
    source_run_id character varying(64),
    source_root_task_id character varying(255),
    recorded_request jsonb NOT NULL,
    recorded_trajectory jsonb NOT NULL,
    recorded_terminal_state character varying(32),
    recorded_action_count integer,
    recorded_tool_signature character varying(512),
    stratum character varying(64),
    side_effect_policy character varying(16) DEFAULT 'mock'::character varying NOT NULL,
    criticality character varying(16) DEFAULT 'normal'::character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL,
    request_body_pruned_at timestamp with time zone,
    subject_gateway_user_id character varying(255),
    subject_idp_user_id character varying(255),
    subject_id character varying(255),
    subject_email_sha256 character varying(64)
);


--
-- Name: ai_system_replay_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_replay_runs (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    suite_id character varying(64) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    contract_id character varying(64),
    status character varying(16) DEFAULT 'running'::character varying NOT NULL,
    triggered_by character varying(24) DEFAULT 'manual'::character varying NOT NULL,
    triggered_by_actor character varying(255),
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    total_cases integer DEFAULT 0 NOT NULL,
    matched integer DEFAULT 0 NOT NULL,
    policy_changed integer DEFAULT 0 NOT NULL,
    outcome_changed integer DEFAULT 0 NOT NULL,
    failed integer DEFAULT 0 NOT NULL,
    skipped integer DEFAULT 0 NOT NULL,
    pass_rate double precision,
    critical_outcome_changed integer DEFAULT 0 NOT NULL,
    case_results jsonb,
    error_message text,
    preview_id character varying(64),
    preview_side character varying(8),
    CONSTRAINT ck_replay_runs_one_closure CHECK ((((contract_id IS NOT NULL) AND (preview_id IS NULL) AND (preview_side IS NULL)) OR ((contract_id IS NULL) AND (preview_id IS NOT NULL) AND (preview_side IS NOT NULL) AND ((preview_side)::text = ANY ((ARRAY['base'::character varying, 'draft'::character varying])::text[])))))
);


--
-- Name: ai_system_replay_suites; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_replay_suites (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    pass_threshold double precision DEFAULT '0.9'::double precision NOT NULL,
    sampling_strategy character varying(16) DEFAULT 'stratified'::character varying NOT NULL,
    target_case_count integer DEFAULT 30 NOT NULL,
    replayable boolean DEFAULT true NOT NULL,
    not_replayable_reason text,
    enabled boolean DEFAULT true NOT NULL,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    cases_removed integer DEFAULT 0 NOT NULL,
    stale_since timestamp with time zone,
    stale_reason text,
    case_set_accepted_at timestamp with time zone,
    case_set_accepted_by character varying(255)
);


--
-- Name: ai_system_response_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_response_policies (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    enabled boolean DEFAULT true NOT NULL,
    signal_kind character varying(16) DEFAULT 'drift'::character varying NOT NULL,
    drift_class character varying(24),
    severity_at_least character varying(16) DEFAULT 'high'::character varying NOT NULL,
    actions jsonb NOT NULL,
    allow_suspend boolean DEFAULT false NOT NULL,
    require_human_to_restore boolean DEFAULT true NOT NULL,
    response_cooldown_seconds integer DEFAULT 3600 NOT NULL,
    last_fired_at timestamp with time zone,
    last_fired_drift_event_id character varying(64),
    fire_count integer DEFAULT 0 NOT NULL,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_system_run_feedback; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_run_feedback (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    user_id character varying(255) NOT NULL,
    score smallint NOT NULL,
    comment text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_system_run_scopes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_run_scopes (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    scope_key character varying(64) NOT NULL,
    scope_values jsonb NOT NULL,
    source character varying(16) DEFAULT 'declared'::character varying NOT NULL,
    declared_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: ai_system_run_segments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_run_segments (
    id character varying(64) NOT NULL,
    run_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    root_system_id character varying(255),
    segment_system_id character varying(255) NOT NULL,
    caller_system_id character varying(255),
    min_depth smallint DEFAULT '0'::smallint NOT NULL,
    first_action_at timestamp with time zone NOT NULL,
    last_action_at timestamp with time zone NOT NULL,
    active_ms integer DEFAULT 0 NOT NULL,
    action_count integer DEFAULT 0 NOT NULL,
    llm_call_count integer DEFAULT 0 NOT NULL,
    tool_call_count integer DEFAULT 0 NOT NULL,
    error_count integer DEFAULT 0 NOT NULL,
    tool_error_count integer DEFAULT 0 NOT NULL,
    guardrail_block_count integer DEFAULT 0 NOT NULL,
    policy_denial_count integer DEFAULT 0 NOT NULL,
    approval_request_count integer DEFAULT 0 NOT NULL,
    total_tokens bigint DEFAULT '0'::bigint NOT NULL,
    cost_usd numeric(18,8) DEFAULT '0'::numeric NOT NULL,
    models_used jsonb DEFAULT '{}'::jsonb NOT NULL,
    tool_set_signature character varying(64),
    caller_agent_id character varying(255),
    a2a_task_state character varying(32),
    outcome character varying(16) NOT NULL,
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
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    tool_cost_usd numeric(18,8) DEFAULT '0'::numeric NOT NULL,
    unpriced_tool_call_count integer DEFAULT 0 NOT NULL,
    unpriced_by_kind jsonb DEFAULT '{}'::jsonb NOT NULL,
    outcome_basis jsonb,
    outcome_basis_conformance character varying(16),
    CONSTRAINT ck_ai_system_run_segments_agent_impl_trust CHECK (((agent_impl_trust)::text = ANY ((ARRAY['verified'::character varying, 'declared'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_run_segments_outcome CHECK (((outcome)::text = ANY ((ARRAY['answered'::character varying, 'failed'::character varying, 'rejected'::character varying, 'timed_out'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_run_segments_outcome_basis_conformance CHECK (((outcome_basis_conformance IS NULL) OR ((outcome_basis_conformance)::text = ANY ((ARRAY['none'::character varying, 'ok'::character varying, 'capped'::character varying, 'missing'::character varying, 'invalid'::character varying])::text[])))),
    CONSTRAINT ck_ai_system_run_segments_outcome_basis_object CHECK (((outcome_basis IS NULL) OR (jsonb_typeof(outcome_basis) = 'object'::text))),
    CONSTRAINT ck_ai_system_run_segments_outcome_basis_sealed_form CHECK (((outcome_basis IS NULL) OR ((NOT (outcome_basis ? 'raw'::text)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]."id"'::jsonpath)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]?((!(exists (@."id_hmac")) || @."id_hmac".type() != "string") || !(@."id_hmac" like_regex "^rid1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$"))'::jsonpath)) AND ((NOT (outcome_basis ? 'raw_hmac'::text)) OR ((outcome_basis ->> 'raw_hmac'::text) ~ '^rraw1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$'::text)) AND ((NOT (outcome_basis ? 'basis_signature'::text)) OR ((jsonb_typeof((outcome_basis -> 'basis_signature'::text)) = 'object'::text) AND (NOT jsonb_path_exists(outcome_basis, '$."basis_signature"?(((((exists (@.keyvalue()?(!(@."key" == "verdict" || @."key" == "kid"))) || !(exists (@."verdict"))) || @."verdict".type() != "string") || !((@."verdict" == "verified" || @."verdict" == "invalid") || @."verdict" == "absent")) || exists (@."kid") && ((@."kid".type() != "string" || !(@."kid" like_regex "^[A-Za-z0-9._-]{1,64}$")) || @."verdict" == "absent")) || @."verdict" == "verified" && !(exists (@."kid")))'::jsonpath)))) AND (NOT jsonb_path_exists(outcome_basis, '$.keyvalue()?(!((((((((((@."key" == "carrier" || @."key" == "received_at") || @."key" == "basis_signature") || @."key" == "raw_hmac") || @."key" == "problem") || @."key" == "records") || @."key" == "as_of") || @."key" == "ruleset") || @."key" == "expires") || @."key" == "expires_effective") || @."key" == "missing"))'::jsonpath)) AND (NOT jsonb_path_exists(outcome_basis, '$."records"[*]?(@.type() != "object" || exists (@.keyvalue()?(!((@."key" == "kind" || @."key" == "id_hmac") || @."key" == "version"))))'::jsonpath))))),
    CONSTRAINT ck_ai_system_run_segments_unpriced_by_kind CHECK ((jsonb_typeof(unpriced_by_kind) = 'object'::text))
);


--
-- Name: ai_system_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_runs (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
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
    started_at timestamp with time zone NOT NULL,
    ended_at timestamp with time zone,
    duration_ms integer,
    awaiting_human_ms integer DEFAULT 0 NOT NULL,
    active_duration_ms integer DEFAULT 0 NOT NULL,
    terminal_state character varying(24) NOT NULL,
    finalized_by character varying(16) NOT NULL,
    action_count integer DEFAULT 0 NOT NULL,
    llm_call_count integer DEFAULT 0 NOT NULL,
    tool_call_count integer DEFAULT 0 NOT NULL,
    skill_call_count integer DEFAULT 0 NOT NULL,
    a2a_call_count integer DEFAULT 0 NOT NULL,
    turn_count integer DEFAULT 0 NOT NULL,
    turn_attribution character varying(16) DEFAULT 'inferred'::character varying NOT NULL,
    step_count integer DEFAULT 0 NOT NULL,
    max_delegation_depth integer DEFAULT 0 NOT NULL,
    distinct_tools integer DEFAULT 0 NOT NULL,
    tools_used jsonb,
    scope_declared boolean,
    records_touched integer,
    scope_violation_count integer,
    scope_unbound_count integer,
    tool_signature character varying(64),
    tool_set_signature character varying(64),
    total_tokens integer DEFAULT 0 NOT NULL,
    prompt_tokens integer DEFAULT 0 NOT NULL,
    completion_tokens integer DEFAULT 0 NOT NULL,
    total_cost_usd numeric(18,8) DEFAULT '0'::numeric NOT NULL,
    models_used jsonb,
    cache_hit_count integer DEFAULT 0 NOT NULL,
    tokens_saved integer DEFAULT 0 NOT NULL,
    error_count integer DEFAULT 0 NOT NULL,
    retry_count integer DEFAULT 0 NOT NULL,
    fallback_count integer DEFAULT 0 NOT NULL,
    tool_error_count integer DEFAULT 0 NOT NULL,
    tool_error_types jsonb,
    guardrail_trip_count integer DEFAULT 0 NOT NULL,
    guardrail_block_count integer DEFAULT 0 NOT NULL,
    policy_denial_count integer DEFAULT 0 NOT NULL,
    approval_request_count integer DEFAULT 0 NOT NULL,
    input_bytes integer DEFAULT 0 NOT NULL,
    output_bytes integer DEFAULT 0 NOT NULL,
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
    rag_used boolean DEFAULT false NOT NULL,
    rag_chunks integer DEFAULT 0 NOT NULL,
    prompt_fingerprint character varying(64),
    rag_collection_ids character varying(1024),
    outcome_id character varying(128),
    outcome_conformance character varying(16),
    outcome_counts_toward_baseline boolean,
    outcome_contract_version integer,
    error_cause character varying(32),
    chain_integrity character varying(24) DEFAULT 'intact'::character varying NOT NULL,
    reopened_count integer DEFAULT 0 NOT NULL,
    source character varying(16) DEFAULT 'gateway'::character varying NOT NULL,
    feedback_score smallint,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    credential_assurance_min character varying(16),
    credential_mixed boolean,
    credential_refs jsonb,
    tool_cost_usd numeric(18,8) DEFAULT '0'::numeric NOT NULL,
    unpriced_tool_call_count integer DEFAULT 0 NOT NULL,
    unpriced_by_kind jsonb DEFAULT '{}'::jsonb NOT NULL,
    source_network_count integer,
    delegate_basis_deviation_count integer DEFAULT 0 NOT NULL,
    run_policy_denial_count integer DEFAULT 0 NOT NULL,
    run_policy_hold_count integer DEFAULT 0 NOT NULL,
    run_policy_audit_hit_count integer DEFAULT 0 NOT NULL,
    run_history_events integer DEFAULT 0 NOT NULL,
    run_history_level smallint DEFAULT '0'::smallint NOT NULL,
    run_history_incomplete boolean DEFAULT false NOT NULL,
    implementation_fingerprints jsonb,
    CONSTRAINT ck_ai_system_runs_agent_impl_trust CHECK (((agent_impl_trust)::text = ANY ((ARRAY['verified'::character varying, 'declared'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_runs_credential_assurance_min CHECK (((credential_assurance_min IS NULL) OR ((credential_assurance_min)::text = ANY ((ARRAY['key'::character varying, 'bound_key'::character varying, 'workload'::character varying, 'workload_pop'::character varying])::text[])))),
    CONSTRAINT ck_ai_system_runs_delegate_basis_deviation_count CHECK ((delegate_basis_deviation_count >= 0)),
    CONSTRAINT ck_ai_system_runs_history_events CHECK (((run_history_events >= 0) AND (run_history_events <= 100000))),
    CONSTRAINT ck_ai_system_runs_history_level CHECK ((run_history_level = ANY (ARRAY[0, 80, 100]))),
    CONSTRAINT ck_ai_system_runs_run_policy_counts CHECK (((run_policy_denial_count >= 0) AND (run_policy_hold_count >= 0) AND (run_policy_audit_hit_count >= 0))),
    CONSTRAINT ck_ai_system_runs_unpriced_by_kind CHECK ((jsonb_typeof(unpriced_by_kind) = 'object'::text))
);


--
-- Name: ai_system_runtime_hooks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ai_system_runtime_hooks (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    group_id character varying(255) NOT NULL,
    mode character varying(16) DEFAULT 'off'::character varying NOT NULL,
    declared_host_tools jsonb,
    coverage_policy jsonb,
    created_by character varying(255),
    updated_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    evaluations_per_minute integer,
    hold_principal_on_critical boolean DEFAULT true NOT NULL,
    CONSTRAINT ck_ai_system_runtime_hooks_coverage CHECK (((coverage_policy IS NULL) OR (jsonb_typeof(coverage_policy) = 'object'::text))),
    CONSTRAINT ck_ai_system_runtime_hooks_mode CHECK (((mode)::text = ANY ((ARRAY['off'::character varying, 'observe'::character varying, 'enforce'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_ai_system_runtime_hooks_rate CHECK (((evaluations_per_minute IS NULL) OR ((evaluations_per_minute >= 1) AND (evaluations_per_minute <= 1000000)))),
    CONSTRAINT ck_ai_system_runtime_hooks_tools CHECK (((declared_host_tools IS NULL) OR (jsonb_typeof(declared_host_tools) = 'array'::text)))
);


--
-- Name: api_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.api_keys (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    key_hash character varying(255) NOT NULL,
    key_prefix character varying(50) NOT NULL,
    name character varying(200) NOT NULL,
    description text,
    scope character varying(20) NOT NULL,
    allowed_skill_ids json,
    skill_rate_limit_daily integer,
    user_id integer,
    user_email character varying(255),
    agent_id character varying(255),
    group_id character varying(255),
    expires_at timestamp with time zone,
    enabled boolean NOT NULL,
    is_platform_service boolean DEFAULT false NOT NULL,
    revoked boolean NOT NULL,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    revoked_reason text,
    last_used_at timestamp with time zone,
    last_used_by_user_id integer,
    usage_count integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by character varying(255),
    allowed_cidrs jsonb,
    rotated_from_id character varying(255),
    rotation_overlap_until timestamp with time zone,
    last_used_ip character varying(45),
    last_used_network character varying(64),
    CONSTRAINT ck_api_keys_allowed_cidrs CHECK (((allowed_cidrs IS NULL) OR ((jsonb_typeof(allowed_cidrs) = 'array'::text) AND ((jsonb_array_length(allowed_cidrs) >= 1) AND (jsonb_array_length(allowed_cidrs) <= 20))))),
    CONSTRAINT ck_api_keys_not_own_successor CHECK (((rotated_from_id IS NULL) OR ((rotated_from_id)::text <> (id)::text)))
);


--
-- Name: argument_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.argument_policies (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description character varying(1024),
    surface character varying(64) NOT NULL,
    target character varying(255) NOT NULL,
    argument_key character varying(255) NOT NULL,
    analyzer character varying(32) NOT NULL,
    analyzer_config jsonb,
    rules jsonb DEFAULT '[]'::jsonb NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    severity character varying(32) DEFAULT 'deny'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revision integer DEFAULT 1 NOT NULL,
    during_skill character varying(255),
    CONSTRAINT ck_argument_policies_analyzer CHECK (((analyzer)::text = ANY ((ARRAY['sql'::character varying, 'url'::character varying, 'shell'::character varying, 'path'::character varying, 'json'::character varying])::text[]))),
    CONSTRAINT ck_argument_policies_during_skill CHECK (((during_skill IS NULL) OR ((during_skill)::text ~ '^[a-z0-9*?-]{1,128}$'::text))),
    CONSTRAINT ck_argument_policies_mcp_target CHECK ((((surface)::text <> 'mcp_input'::text) OR ((target)::text ~ '^[^/]+/.+$'::text))),
    CONSTRAINT ck_argument_policies_revision CHECK ((revision >= 1)),
    CONSTRAINT ck_argument_policies_severity CHECK (((severity)::text = ANY ((ARRAY['deny'::character varying, 'warn'::character varying, 'approval_required'::character varying])::text[]))),
    CONSTRAINT ck_argument_policies_surface CHECK (((surface)::text = ANY ((ARRAY['llm_output_tool_calls'::character varying, 'mcp_input'::character varying, 'skill_input'::character varying, 'host_tool_input'::character varying])::text[])))
);


--
-- Name: assurance_check_results; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_check_results (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    check_id character varying(64) NOT NULL,
    check_version integer NOT NULL,
    run_id character varying(64),
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    value jsonb NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    evaluator_fingerprint character varying(64) NOT NULL,
    backtest boolean DEFAULT false NOT NULL,
    tokens_used integer,
    evaluated_at timestamp with time zone DEFAULT now() NOT NULL,
    seal_state character varying(16),
    seal_attempts integer DEFAULT 0 NOT NULL,
    seal_next_attempt_at timestamp with time zone,
    seal_error character varying(32),
    seal_detail character varying(300),
    CONSTRAINT ck_ckr_seal_due CHECK (
CASE
    WHEN ((seal_state)::text = 'pending'::text) THEN (seal_next_attempt_at IS NOT NULL)
    ELSE (seal_next_attempt_at IS NULL)
END),
    CONSTRAINT ck_ckr_seal_state CHECK (((seal_state)::text = ANY ((ARRAY['sealed'::character varying, 'pending'::character varying, 'exhausted'::character varying, 'refused'::character varying])::text[])))
);


--
-- Name: assurance_check_reviews; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_check_reviews (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    check_id character varying(64) NOT NULL,
    evaluator_fingerprint character varying(64) NOT NULL,
    week date NOT NULL,
    sample_key character varying(255) NOT NULL,
    assessment_record_id character varying(64),
    judged_result character varying(16) NOT NULL,
    judged_score numeric(10,4),
    human_result character varying(16),
    human_score numeric(10,4),
    status character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    blind boolean DEFAULT true NOT NULL,
    reviewer_id character varying(255),
    reviewed_at timestamp with time zone,
    adjudication_record_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    seal_state character varying(16),
    seal_attempts integer DEFAULT 0 NOT NULL,
    seal_next_attempt_at timestamp with time zone,
    seal_error character varying(32),
    seal_detail character varying(300),
    CONSTRAINT ck_review_seal_due CHECK (
CASE
    WHEN ((seal_state)::text = 'pending'::text) THEN (seal_next_attempt_at IS NOT NULL)
    ELSE (seal_next_attempt_at IS NULL)
END),
    CONSTRAINT ck_review_seal_state CHECK (((seal_state)::text = ANY ((ARRAY['sealed'::character varying, 'pending'::character varying, 'exhausted'::character varying, 'refused'::character varying])::text[])))
);


--
-- Name: assurance_check_rubrics; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_check_rubrics (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    check_id character varying(64) NOT NULL,
    rubric_digest character varying(64) NOT NULL,
    rubric jsonb NOT NULL,
    period_start date NOT NULL,
    period_end date,
    record_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    seal_state character varying(16),
    seal_attempts integer DEFAULT 0 NOT NULL,
    seal_next_attempt_at timestamp with time zone,
    seal_error character varying(32),
    seal_detail character varying(300),
    CONSTRAINT ck_rubric_seal_due CHECK (
CASE
    WHEN ((seal_state)::text = 'pending'::text) THEN (seal_next_attempt_at IS NOT NULL)
    ELSE (seal_next_attempt_at IS NULL)
END),
    CONSTRAINT ck_rubric_seal_state CHECK (((seal_state)::text = ANY ((ARRAY['sealed'::character varying, 'pending'::character varying, 'exhausted'::character varying, 'refused'::character varying])::text[])))
);


--
-- Name: assurance_check_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_check_versions (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    check_id character varying(64) NOT NULL,
    version integer NOT NULL,
    spec_hash character varying(64) NOT NULL,
    spec jsonb NOT NULL,
    backtest_summary jsonb,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: assurance_checks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_checks (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description_nl text,
    version integer DEFAULT 1 NOT NULL,
    spec_hash character varying(64) NOT NULL,
    scope jsonb DEFAULT '{}'::jsonb NOT NULL,
    tier character varying(16) NOT NULL,
    evaluator jsonb NOT NULL,
    output character varying(24) NOT NULL,
    trigger character varying(16) NOT NULL,
    threshold jsonb,
    route_to_inbox boolean DEFAULT true NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    created_by character varying(255),
    approved_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_achk_output CHECK (((output)::text = ANY ((ARRAY['boolean'::character varying, 'classification'::character varying, 'score'::character varying, 'count'::character varying, 'extraction'::character varying])::text[]))),
    CONSTRAINT ck_achk_tier CHECK (((tier)::text = ANY ((ARRAY['deterministic'::character varying, 'semantic'::character varying])::text[]))),
    CONSTRAINT ck_achk_trigger CHECK (((trigger)::text = ANY ((ARRAY['on_finalize'::character varying, 'batch'::character varying])::text[])))
);


--
-- Name: assurance_digests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_digests (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    week_start date NOT NULL,
    content jsonb NOT NULL,
    generated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: assurance_inbox_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_inbox_events (
    id character varying(64) NOT NULL,
    item_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    admin character varying(255),
    event character varying(32) NOT NULL,
    detail jsonb,
    CONSTRAINT ck_inbox_event CHECK (((event)::text = ANY ((ARRAY['created'::character varying, 'reoccurred'::character varying, 'acknowledged'::character varying, 'assigned'::character varying, 'resolved'::character varying, 'reopened'::character varying])::text[])))
);


--
-- Name: assurance_inbox_items; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assurance_inbox_items (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255),
    category character varying(32) NOT NULL,
    severity character varying(16) NOT NULL,
    fingerprint character varying(512) NOT NULL,
    title character varying(500) NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    occurrence_count integer DEFAULT 1 NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    state character varying(16) DEFAULT 'open'::character varying NOT NULL,
    acknowledged_at timestamp with time zone,
    acknowledged_by character varying(255),
    assignee_admin character varying(255),
    disposition character varying(32),
    resolution_note text,
    resolved_at timestamp with time zone,
    resolved_by character varying(255),
    source character varying(64),
    health_exempt boolean DEFAULT false NOT NULL,
    CONSTRAINT ck_inbox_disposition CHECK (((disposition IS NULL) OR ((disposition)::text = ANY ((ARRAY['true_positive'::character varying, 'false_positive'::character varying, 'expected'::character varying, 'fixed'::character varying, 'expired'::character varying])::text[])))),
    CONSTRAINT ck_inbox_health_exempt_external CHECK (((NOT health_exempt) OR (source IS NOT NULL))),
    CONSTRAINT ck_inbox_severity CHECK (((severity)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[]))),
    CONSTRAINT ck_inbox_source CHECK (((source IS NULL) OR ((source)::text ~ '^external:[a-z0-9][a-z0-9-]{1,31}$'::text))),
    CONSTRAINT ck_inbox_state CHECK (((state)::text = ANY ((ARRAY['open'::character varying, 'acknowledged'::character varying, 'resolved'::character varying])::text[])))
);


--
-- Name: audit_chain_checkpoints; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_chain_checkpoints (
    id character varying(64) NOT NULL,
    chain_id character varying(64) NOT NULL,
    seq_start bigint NOT NULL,
    seq_end bigint NOT NULL,
    head_hash character varying(64) NOT NULL,
    signature character varying(128) NOT NULL,
    public_key character varying(182) NOT NULL,
    signed_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: audit_chain_prunes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_chain_prunes (
    id character varying(64) NOT NULL,
    chain_id character varying(64) NOT NULL,
    tenant_id character varying(255),
    seq_min bigint NOT NULL,
    seq_max bigint NOT NULL,
    row_count integer NOT NULL,
    runs jsonb NOT NULL,
    reason character varying(16) NOT NULL,
    actor character varying(255),
    pruned_at timestamp with time zone DEFAULT now() NOT NULL,
    signature character varying(128),
    public_key character varying(182),
    CONSTRAINT ck_audit_chain_prunes_seal_complete CHECK (((signature IS NULL) = (public_key IS NULL)))
);


--
-- Name: audit_export_destinations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_export_destinations (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    destination_type character varying(32) NOT NULL,
    enabled boolean NOT NULL,
    config json NOT NULL,
    field_allowlist json,
    interval_seconds integer NOT NULL,
    last_exported_at timestamp with time zone,
    last_run_at timestamp with time zone,
    last_run_status character varying(32),
    last_run_rows integer,
    last_run_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    preset character varying(32),
    address_hmac_key_encrypted text,
    CONSTRAINT ck_audit_export_hmac_needs_preset CHECK (((address_hmac_key_encrypted IS NULL) OR COALESCE(((preset)::text = 'abuse_detection'::text), false))),
    CONSTRAINT ck_audit_export_preset CHECK (((preset IS NULL) OR ((preset)::text = 'abuse_detection'::text))),
    CONSTRAINT ck_audit_export_preset_or_allowlist CHECK (((preset IS NULL) OR (field_allowlist IS NULL) OR (json_typeof(field_allowlist) = 'null'::text)))
);


--
-- Name: batch_jobs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.batch_jobs (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    resource_group_id character varying(255),
    resource_group_name character varying(255),
    user_id integer,
    username character varying(255),
    api_key_id character varying(255),
    agent_id character varying(255),
    llm_model_id character varying(255),
    llm_model_name character varying(255),
    provider character varying(100) NOT NULL,
    model character varying(255) NOT NULL,
    endpoint character varying(255) NOT NULL,
    completion_window character varying(50) NOT NULL,
    provider_batch_id character varying(500),
    provider_input_file_id character varying(500),
    provider_output_file_id character varying(500),
    provider_error_file_id character varying(500),
    description text,
    custom_metadata json,
    status character varying(50) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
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
    total_requests integer NOT NULL,
    completed_requests integer NOT NULL,
    failed_requests integer NOT NULL,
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


--
-- Name: batch_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.batch_requests (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    batch_job_id character varying(255) NOT NULL,
    custom_id character varying(500) NOT NULL,
    request_index integer,
    status character varying(50) NOT NULL,
    request_body json,
    model_requested character varying(255),
    response_status_code integer,
    response_body json,
    input_tokens integer,
    output_tokens integer,
    estimated_cost_usd double precision,
    error_type character varying(100),
    error_message text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone
);


--
-- Name: brutor_token_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.brutor_token_keys (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    kid character varying(64) NOT NULL,
    algorithm character varying(8) NOT NULL,
    public_jwk jsonb NOT NULL,
    private_key_encrypted text NOT NULL,
    status character varying(16) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    retire_after timestamp with time zone,
    retired_at timestamp with time zone,
    CONSTRAINT ck_brutor_token_keys_algorithm CHECK (((algorithm)::text = ANY ((ARRAY['ES256'::character varying, 'EdDSA'::character varying])::text[]))),
    CONSTRAINT ck_brutor_token_keys_status CHECK ((((status)::text = ANY ((ARRAY['active'::character varying, 'retiring'::character varying, 'retired'::character varying])::text[])) AND (((status)::text <> 'retiring'::text) OR (retire_after IS NOT NULL))))
);


--
-- Name: cloud_entra_applications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cloud_entra_applications (
    application character varying(500) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: cloud_idempotency_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cloud_idempotency_keys (
    key character varying(26) NOT NULL,
    customer_id character varying(40) NOT NULL,
    operation character varying(60) NOT NULL,
    request_sha256 character varying(64) NOT NULL,
    status_code integer NOT NULL,
    answer jsonb NOT NULL,
    created_at timestamp with time zone NOT NULL
);


--
-- Name: cloud_jobs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cloud_jobs (
    id character varying(40) NOT NULL,
    customer_id character varying(40) NOT NULL,
    kind character varying(20) NOT NULL,
    scope character varying(20),
    status character varying(30) NOT NULL,
    revision bigint,
    period_since timestamp with time zone,
    requested_at timestamp with time zone NOT NULL,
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


--
-- Name: cloud_tenants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cloud_tenants (
    customer_id character varying(40) NOT NULL,
    tenant_id character varying(255),
    presence character varying(20) DEFAULT 'present'::character varying NOT NULL,
    document jsonb NOT NULL,
    document_sha256 character varying(64) NOT NULL,
    revision bigint NOT NULL,
    accepted_at timestamp with time zone NOT NULL,
    applied_revision bigint,
    closing_since timestamp with time zone,
    over_plan_since timestamp with time zone,
    log_days_kept integer,
    steps jsonb NOT NULL,
    steps_due_at timestamp with time zone,
    steps_claim character varying(40),
    steps_claimed_until timestamp with time zone,
    administrator_since timestamp with time zone,
    first_call_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    deletion_job_id character varying(40),
    ai_systems_swapped_at timestamp with time zone,
    CONSTRAINT ck_cloud_tenants_applied_revision CHECK (((applied_revision IS NULL) OR (applied_revision <= revision))),
    CONSTRAINT ck_cloud_tenants_deleted_at CHECK ((((presence)::text = 'deleted'::text) = (deleted_at IS NOT NULL))),
    CONSTRAINT ck_cloud_tenants_presence CHECK (((presence)::text = ANY ((ARRAY['present'::character varying, 'deleting'::character varying, 'deleted'::character varying])::text[]))),
    CONSTRAINT ck_cloud_tenants_revision CHECK ((revision >= 1))
);


--
-- Name: cloud_token_uses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cloud_token_uses (
    jti character varying(64) NOT NULL,
    expires_at timestamp with time zone NOT NULL
);


--
-- Name: cloud_usage_days; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cloud_usage_days (
    customer_id character varying(40) NOT NULL,
    day date NOT NULL,
    ai_systems_in_production_peak bigint NOT NULL,
    governed_calls bigint NOT NULL,
    test_calls bigint NOT NULL,
    calls_refused_by_plan bigint NOT NULL,
    administrators bigint NOT NULL,
    end_users bigint NOT NULL,
    media_storage_bytes bigint NOT NULL,
    skill_runs bigint NOT NULL,
    counted_at timestamp with time zone NOT NULL,
    final boolean DEFAULT false NOT NULL
);


--
-- Name: collector_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.collector_keys (
    key_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    collector_id character varying(255) NOT NULL,
    collector_type character varying(64),
    public_key text NOT NULL,
    trust_tier character varying(16) DEFAULT 'customer'::character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    revoked_at timestamp with time zone,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
    superseded_by character varying(255)
);


--
-- Name: compliance_documentation_exports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.compliance_documentation_exports (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    framework_id character varying(64) NOT NULL,
    template character varying(64) NOT NULL,
    contract_version integer,
    content jsonb NOT NULL,
    digest character varying(64) NOT NULL,
    record_id character varying(64),
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: compliance_frameworks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.compliance_frameworks (
    id character varying(64) NOT NULL,
    tag_key character varying(64),
    title character varying(255) NOT NULL,
    kind character varying(16) NOT NULL,
    jurisdiction character varying(64) NOT NULL,
    reference text NOT NULL,
    catalog_version character varying(32) DEFAULT '2026-09'::character varying NOT NULL,
    verified_against_instrument boolean DEFAULT false NOT NULL,
    retention_floor_days integer,
    deadline_rules jsonb DEFAULT '{}'::jsonb NOT NULL,
    sort_order integer DEFAULT 100 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: compliance_incident_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.compliance_incident_events (
    id character varying(64) NOT NULL,
    incident_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    event character varying(16) NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    actor_id character varying(255),
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    record_id character varying(64)
);


--
-- Name: compliance_incidents; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.compliance_incidents (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255),
    title character varying(255) NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    classification character varying(64) NOT NULL,
    severity character varying(16) NOT NULL,
    became_aware_at timestamp with time zone NOT NULL,
    classified_at timestamp with time zone,
    frameworks jsonb DEFAULT '[]'::jsonb NOT NULL,
    deadlines jsonb DEFAULT '{}'::jsonb NOT NULL,
    status character varying(16) DEFAULT 'open'::character varying NOT NULL,
    reported_at timestamp with time zone,
    authority character varying(255),
    external_reference character varying(255),
    linked_run_ids jsonb DEFAULT '[]'::jsonb NOT NULL,
    linked_inbox_item_ids jsonb DEFAULT '[]'::jsonb NOT NULL,
    stage_submissions jsonb DEFAULT '{}'::jsonb NOT NULL,
    last_record_id character varying(64),
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: compliance_notice_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.compliance_notice_configs (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255),
    enabled boolean DEFAULT true NOT NULL,
    surface character varying(16) DEFAULT 'both'::character varying NOT NULL,
    texts jsonb DEFAULT '{}'::jsonb NOT NULL,
    text_digests jsonb DEFAULT '{}'::jsonb NOT NULL,
    exemption jsonb,
    record_id character varying(64),
    updated_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: compliance_reports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.compliance_reports (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    framework_id character varying(64) NOT NULL,
    ai_system_id character varying(255),
    cadence character varying(16) NOT NULL,
    period_start date NOT NULL,
    period_end date NOT NULL,
    catalog_version character varying(32) NOT NULL,
    status character varying(16) DEFAULT 'generating'::character varying NOT NULL,
    summary jsonb DEFAULT '{}'::jsonb NOT NULL,
    rows jsonb DEFAULT '[]'::jsonb NOT NULL,
    error text,
    record_id character varying(64),
    bundle_id character varying(64),
    countersignatures jsonb DEFAULT '[]'::jsonb NOT NULL,
    generated_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: config_ownership; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.config_ownership (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    kind character varying(64) NOT NULL,
    resource_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    stack character varying(63) NOT NULL,
    applied_digest character varying(71) NOT NULL,
    plan_digest character varying(71) NOT NULL,
    fingerprint_kid character varying(16),
    labels jsonb,
    generated_by character varying(128),
    applied_at timestamp with time zone DEFAULT now() NOT NULL,
    applied_by character varying(255) NOT NULL,
    channel character varying(20) NOT NULL,
    CONSTRAINT ck_config_ownership_channel CHECK (((channel)::text = ANY ((ARRAY['api_token'::character varying, 'cli'::character varying, 'console'::character varying, 'service_account'::character varying, 'system'::character varying])::text[]))),
    CONSTRAINT ck_config_ownership_stack CHECK (((stack)::text ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'::text)),
    CONSTRAINT ck_config_ownership_stack_length CHECK (((length((stack)::text) >= 1) AND (length((stack)::text) <= 63)))
);


--
-- Name: config_stacks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.config_stacks (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(63) NOT NULL,
    description text,
    labels jsonb,
    prune boolean DEFAULT false NOT NULL,
    generated_by character varying(128),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_config_stacks_description_length CHECK (((description IS NULL) OR (length(description) <= 1024))),
    CONSTRAINT ck_config_stacks_name CHECK (((name)::text ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'::text)),
    CONSTRAINT ck_config_stacks_name_length CHECK (((length((name)::text) >= 1) AND (length((name)::text) <= 63)))
);


--
-- Name: cost_rollup_daily; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cost_rollup_daily (
    id bigint NOT NULL,
    tenant_id character varying(255) NOT NULL,
    day date NOT NULL,
    cost_kind character varying(16) NOT NULL,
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
    calls bigint NOT NULL,
    failed_calls bigint NOT NULL,
    unpriced_calls bigint NOT NULL,
    cost_usd numeric(18,8) NOT NULL,
    total_tokens bigint NOT NULL,
    CONSTRAINT ck_cost_rollup_daily_cost_kind CHECK (((cost_kind)::text = ANY ((ARRAY['model'::character varying, 'tool'::character varying, 'resource'::character varying, 'prompt'::character varying, 'skill'::character varying, 'a2a_task'::character varying])::text[]))),
    CONSTRAINT ck_cost_rollup_daily_counts CHECK (((calls >= 0) AND (failed_calls >= 0) AND (failed_calls <= calls) AND (unpriced_calls >= 0) AND (unpriced_calls <= calls) AND (cost_usd >= (0)::numeric) AND (total_tokens >= 0))),
    CONSTRAINT ck_cost_rollup_daily_kind_measures CHECK (((((cost_kind)::text = 'model'::text) AND (unpriced_calls = 0)) OR (((cost_kind)::text <> 'model'::text) AND (total_tokens = 0)))),
    CONSTRAINT ck_cost_rollup_daily_list_price CHECK ((((list_currency IS NULL) = (list_unit_price IS NULL)) AND ((list_currency IS NULL) = (fx_rate IS NULL)) AND ((list_currency IS NULL) OR ((cost_kind)::text <> 'model'::text)) AND ((list_currency IS NULL) OR ((length((list_currency)::text) = 3) AND (upper((list_currency)::text) = (list_currency)::text) AND (list_unit_price >= (0)::numeric) AND (fx_rate > (0)::numeric) AND (((list_currency)::text <> 'USD'::text) OR (fx_rate = (1)::numeric))))))
);


--
-- Name: cost_rollup_daily_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cost_rollup_daily_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: cost_rollup_daily_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cost_rollup_daily_id_seq OWNED BY public.cost_rollup_daily.id;


--
-- Name: cost_rollup_days; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cost_rollup_days (
    tenant_id character varying(255) NOT NULL,
    day date NOT NULL,
    closed_at timestamp with time zone NOT NULL,
    row_count bigint NOT NULL,
    source_max_created_at timestamp with time zone,
    source_max_id character varying(255),
    pruned_before timestamp with time zone,
    pruned_rows bigint DEFAULT '0'::bigint NOT NULL,
    CONSTRAINT ck_cost_rollup_days_pruned CHECK (((pruned_rows >= 0) AND (pruned_rows <= row_count) AND ((pruned_before IS NULL) = (pruned_rows = 0)))),
    CONSTRAINT ck_cost_rollup_days_pruned_in_day CHECK (((pruned_before IS NULL) OR ((pruned_before > ((day)::timestamp without time zone AT TIME ZONE 'UTC'::text)) AND (pruned_before <= (((day + 1))::timestamp without time zone AT TIME ZONE 'UTC'::text))))),
    CONSTRAINT ck_cost_rollup_days_source CHECK (((row_count >= 0) AND ((source_max_id IS NULL) = (source_max_created_at IS NULL)) AND ((row_count = 0) = (source_max_id IS NULL))))
);


--
-- Name: cost_rollup_pruned_daily; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cost_rollup_pruned_daily (
    id bigint NOT NULL,
    tenant_id character varying(255) NOT NULL,
    day date NOT NULL,
    cost_kind character varying(16) NOT NULL,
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
    calls bigint NOT NULL,
    failed_calls bigint NOT NULL,
    unpriced_calls bigint NOT NULL,
    cost_usd numeric(18,8) NOT NULL,
    total_tokens bigint NOT NULL,
    CONSTRAINT ck_cost_rollup_pruned_daily_cost_kind CHECK (((cost_kind)::text = ANY ((ARRAY['model'::character varying, 'tool'::character varying, 'resource'::character varying, 'prompt'::character varying, 'skill'::character varying, 'a2a_task'::character varying])::text[]))),
    CONSTRAINT ck_cost_rollup_pruned_daily_counts CHECK (((calls >= 0) AND (failed_calls >= 0) AND (failed_calls <= calls) AND (unpriced_calls >= 0) AND (unpriced_calls <= calls) AND (cost_usd >= (0)::numeric) AND (total_tokens >= 0))),
    CONSTRAINT ck_cost_rollup_pruned_daily_kind_measures CHECK (((((cost_kind)::text = 'model'::text) AND (unpriced_calls = 0)) OR (((cost_kind)::text <> 'model'::text) AND (total_tokens = 0)))),
    CONSTRAINT ck_cost_rollup_pruned_daily_list_price CHECK ((((list_currency IS NULL) = (list_unit_price IS NULL)) AND ((list_currency IS NULL) = (fx_rate IS NULL)) AND ((list_currency IS NULL) OR ((cost_kind)::text <> 'model'::text)) AND ((list_currency IS NULL) OR ((length((list_currency)::text) = 3) AND (upper((list_currency)::text) = (list_currency)::text) AND (list_unit_price >= (0)::numeric) AND (fx_rate > (0)::numeric) AND (((list_currency)::text <> 'USD'::text) OR (fx_rate = (1)::numeric))))))
);


--
-- Name: cost_rollup_pruned_daily_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.cost_rollup_pruned_daily_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: cost_rollup_pruned_daily_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.cost_rollup_pruned_daily_id_seq OWNED BY public.cost_rollup_pruned_daily.id;


--
-- Name: credential_client_sightings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.credential_client_sightings (
    tenant_id character varying(255) NOT NULL,
    credential_ref character varying(512) NOT NULL,
    client_label character varying(64) NOT NULL,
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL,
    calls bigint NOT NULL,
    noticed_at timestamp with time zone DEFAULT now() NOT NULL,
    expected_at timestamp with time zone,
    expected_by character varying(255),
    CONSTRAINT ck_ccs_counts CHECK (((calls >= 1) AND (last_seen >= first_seen)))
);


--
-- Name: credential_network_sightings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.credential_network_sightings (
    tenant_id character varying(255) NOT NULL,
    credential_ref character varying(512) NOT NULL,
    source_network character varying(64) NOT NULL,
    network_class character varying(16) NOT NULL,
    network_label character varying(64),
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL,
    calls bigint NOT NULL,
    noticed_at timestamp with time zone DEFAULT now() NOT NULL,
    returned_at timestamp with time zone,
    expected_at timestamp with time zone,
    expected_by character varying(255),
    CONSTRAINT ck_cns_class CHECK (((network_class)::text = ANY ((ARRAY['loopback'::character varying, 'private'::character varying, 'cgnat'::character varying, 'link_local'::character varying, 'cloud'::character varying, 'other'::character varying])::text[]))),
    CONSTRAINT ck_cns_counts CHECK (((calls >= 1) AND (last_seen >= first_seen)))
);


--
-- Name: currency_rates; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.currency_rates (
    id character varying(36) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    currency character varying(3) NOT NULL,
    usd_per_unit numeric(30,18) NOT NULL,
    effective_at timestamp with time zone NOT NULL,
    created_by character varying(255) NOT NULL,
    source character varying(500),
    CONSTRAINT ck_currency_rates_currency CHECK (((length((currency)::text) = 3) AND (upper((currency)::text) = (currency)::text) AND ((currency)::text <> 'USD'::text))),
    CONSTRAINT ck_currency_rates_positive CHECK ((usd_per_unit > (0)::numeric)),
    CONSTRAINT ck_currency_rates_source CHECK (((source IS NULL) OR ((length((source)::text) >= 1) AND (length((source)::text) <= 500))))
);


--
-- Name: data_erasure_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.data_erasure_events (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    subject_fingerprint character varying(64) NOT NULL,
    subject_kinds jsonb NOT NULL,
    requested_by character varying(255) NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    dry_run boolean DEFAULT false NOT NULL,
    counts jsonb NOT NULL
);


--
-- Name: dcr_initial_access_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.dcr_initial_access_tokens (
    id character varying(36) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    idp_id character varying(255) NOT NULL,
    label character varying(255) NOT NULL,
    token_sha256 character varying(64) NOT NULL,
    max_uses integer NOT NULL,
    uses integer DEFAULT 0 NOT NULL,
    created_by character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    last_used_at timestamp with time zone,
    CONSTRAINT ck_dcr_initial_access_tokens_expiry CHECK ((expires_at > created_at)),
    CONSTRAINT ck_dcr_initial_access_tokens_uses CHECK (((max_uses >= 1) AND (uses >= 0) AND (uses <= max_uses)))
);


--
-- Name: disclosure_records; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.disclosure_records (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    log_id character varying(64) NOT NULL,
    seq bigint,
    audience character varying(255) NOT NULL,
    selector jsonb DEFAULT '{}'::jsonb NOT NULL,
    completeness character varying(24) NOT NULL,
    disclosed_record_ids jsonb DEFAULT '[]'::jsonb NOT NULL,
    suppressed_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    bundle_digest character varying(64),
    statement bytea,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255)
);


--
-- Name: discovered_assets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.discovered_assets (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    asset_key character varying(512) NOT NULL,
    asset_type character varying(32) NOT NULL,
    provider character varying(64),
    display_name character varying(512),
    model_hint character varying(255),
    endpoint_scheme character varying(16),
    endpoint_host character varying(255),
    endpoint_port integer,
    endpoint_path character varying(512),
    computed_confidence double precision DEFAULT '0'::double precision NOT NULL,
    governance_status character varying(32) DEFAULT 'unknown'::character varying NOT NULL,
    governed_kind character varying(32),
    governed_ref character varying(255),
    device_id character varying(128),
    device_name character varying(255),
    status character varying(16) DEFAULT 'active'::character varying NOT NULL,
    evidence_count integer DEFAULT 0 NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    gateway_observed_at timestamp with time zone
);


--
-- Name: discovery_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.discovery_events (
    event_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    collector_id character varying(255),
    collector_type character varying(64),
    collector_version character varying(64),
    trust_tier character varying(16),
    asset_key character varying(512),
    emitted_at timestamp with time zone,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    accepted boolean DEFAULT true NOT NULL,
    reject_reason character varying(255),
    payload jsonb,
    content_sha256 character varying(64) NOT NULL,
    CONSTRAINT ck_discovery_events_content_sha256 CHECK (((content_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: discovery_evidence; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.discovery_evidence (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    discovered_asset_id character varying(255) NOT NULL,
    evidence_type character varying(32) NOT NULL,
    observed_at timestamp with time zone,
    observation text,
    passive boolean DEFAULT false NOT NULL,
    host_derived boolean DEFAULT false NOT NULL,
    collector_id character varying(255),
    trust_tier character varying(16),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: docker_deployments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.docker_deployments (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    deployment_name character varying(255) NOT NULL,
    mcp_server_id character varying(255),
    mcp_server_name character varying(255),
    image_id integer,
    image_name character varying(600) NOT NULL,
    container_id character varying(64) NOT NULL,
    container_name character varying(255) NOT NULL,
    github_repo character varying(500),
    network character varying(255) NOT NULL,
    host_port integer,
    internal_port integer NOT NULL,
    environment json,
    volumes json,
    memory_limit character varying(50) NOT NULL,
    cpu_limit double precision NOT NULL,
    restart_policy character varying(50) NOT NULL,
    deployed_by character varying(50),
    deployed_at timestamp without time zone DEFAULT now() NOT NULL,
    status character varying(50) NOT NULL,
    last_status_check timestamp without time zone,
    last_started_at timestamp without time zone,
    last_stopped_at timestamp without time zone,
    health_status character varying(50),
    consecutive_failures integer NOT NULL,
    cpu_usage_percent double precision,
    memory_usage_mb double precision,
    network_rx_mb double precision,
    network_tx_mb double precision,
    stats_updated_at timestamp without time zone
);


--
-- Name: docker_deployments_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.docker_deployments_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: docker_deployments_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.docker_deployments_id_seq OWNED BY public.docker_deployments.id;


--
-- Name: docker_images; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.docker_images (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    image_id character varying(64) NOT NULL,
    repository character varying(500) NOT NULL,
    tag character varying(100) NOT NULL,
    full_name character varying(600) NOT NULL,
    size_bytes integer NOT NULL,
    created_at timestamp without time zone NOT NULL,
    build_method character varying(50) NOT NULL,
    dockerfile_content text,
    build_args json,
    build_logs text,
    github_repo character varying(500),
    github_branch character varying(100),
    build_path character varying(500),
    managed_by character varying(50),
    imported_at timestamp without time zone DEFAULT now() NOT NULL,
    last_used timestamp without time zone,
    is_active boolean NOT NULL
);


--
-- Name: docker_images_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.docker_images_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: docker_images_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.docker_images_id_seq OWNED BY public.docker_images.id;


--
-- Name: ecs_deployments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ecs_deployments (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    deployment_name character varying(255) NOT NULL,
    mcp_server_id character varying(255),
    mcp_server_name character varying(255),
    region character varying(50) NOT NULL,
    cluster_name character varying(255) NOT NULL,
    service_name character varying(255) NOT NULL,
    service_arn character varying(512),
    task_definition_arn character varying(512),
    discovery_namespace_id character varying(64) NOT NULL,
    discovery_service_arn character varying(512),
    endpoint_url character varying(512),
    image_name character varying(512) NOT NULL,
    container_port integer DEFAULT 8000 NOT NULL,
    health_check_path character varying(255),
    command jsonb,
    cpu character varying(10) NOT NULL,
    memory character varying(10) NOT NULL,
    desired_count integer DEFAULT 1 NOT NULL,
    running_count integer DEFAULT 0 NOT NULL,
    pending_count integer DEFAULT 0 NOT NULL,
    environment jsonb,
    secret_store character varying(20) NOT NULL,
    secret_names jsonb,
    log_group character varying(512) NOT NULL,
    log_stream_prefix character varying(255) NOT NULL,
    resources jsonb DEFAULT '{}'::jsonb NOT NULL,
    status character varying(50) DEFAULT 'creating'::character varying NOT NULL,
    rollout_state character varying(50),
    health_status character varying(50),
    last_error text,
    deployed_by character varying(255),
    deployed_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone,
    stopped_at timestamp with time zone,
    last_status_check timestamp with time zone
);


--
-- Name: edition_marker; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.edition_marker (
    id integer NOT NULL,
    enterprise_first_started_at timestamp with time zone NOT NULL,
    enterprise_last_started_at timestamp with time zone NOT NULL,
    enterprise_first_version character varying(50) NOT NULL,
    enterprise_last_version character varying(50) NOT NULL,
    cloud_mode_at timestamp with time zone,
    CONSTRAINT ck_edition_marker_single_row CHECK ((id = 1))
);


--
-- Name: end_user_group_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_user_group_members (
    end_user_group_id character varying(64) NOT NULL,
    end_user_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    source character varying(16) DEFAULT 'manual'::character varying NOT NULL
);


--
-- Name: end_user_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_user_groups (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    display_name character varying(255),
    description text,
    source character varying(16) DEFAULT 'manual'::character varying NOT NULL,
    source_external_id character varying(255),
    idp_server_id character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: end_user_idp_links; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_user_idp_links (
    id character varying(36) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    end_user_id integer NOT NULL,
    idp_server_id character varying(255) NOT NULL,
    idp_subject character varying(500) NOT NULL,
    linked_at timestamp with time zone DEFAULT now() NOT NULL,
    linked_by character varying(16) NOT NULL,
    linked_by_admin character varying(255),
    CONSTRAINT ck_end_user_idp_links_admin CHECK ((((linked_by)::text = 'administrator'::text) = (linked_by_admin IS NOT NULL))),
    CONSTRAINT ck_end_user_idp_links_linked_by CHECK (((linked_by)::text = ANY ((ARRAY['person'::character varying, 'administrator'::character varying])::text[]))),
    CONSTRAINT ck_end_user_idp_links_subject CHECK ((TRIM(BOTH FROM idp_subject) <> ''::text))
);


--
-- Name: end_user_mfa_resets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_user_mfa_resets (
    id character varying(36) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    end_user_id integer,
    target_username character varying(255) NOT NULL,
    reason text NOT NULL,
    status character varying(16) NOT NULL,
    requested_by_principal character varying(32) NOT NULL,
    requested_by_id character varying(50) NOT NULL,
    requested_by_name character varying(255) NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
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


--
-- Name: end_user_recovery_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_user_recovery_codes (
    id character varying(36) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    end_user_id integer NOT NULL,
    code_sha256 character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    used_at timestamp with time zone,
    CONSTRAINT ck_end_user_recovery_codes_sha256 CHECK (((code_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: end_user_revoked_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_user_revoked_tokens (
    jti character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    end_user_id integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone DEFAULT now() NOT NULL,
    reason character varying(32) DEFAULT 'logout'::character varying NOT NULL
);


--
-- Name: end_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_users (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    role_id character varying(50),
    primary_group_id character varying(255),
    username character varying(100) NOT NULL,
    email character varying(255),
    display_name character varying(255),
    password_hash character varying(255) NOT NULL,
    is_verified boolean NOT NULL,
    is_active boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_login timestamp with time zone,
    user_metadata json,
    avatar_url character varying(500),
    photo_data bytea,
    photo_mime_type character varying(100),
    photo_size integer,
    photo_hash character varying(64),
    totp_secret text,
    totp_enabled boolean NOT NULL,
    totp_verified_at timestamp with time zone,
    sessions_valid_after timestamp with time zone,
    source character varying(16) DEFAULT 'manual'::character varying NOT NULL,
    source_external_id character varying(255),
    totp_last_step bigint
);


--
-- Name: end_users_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.end_users_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: end_users_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.end_users_id_seq OWNED BY public.end_users.id;


--
-- Name: evidence_bundles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_bundles (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    log_id character varying(64) NOT NULL,
    selector jsonb NOT NULL,
    audience character varying(255),
    payloads_mode character varying(16) NOT NULL,
    selection character varying(24) NOT NULL,
    framework_id character varying(64),
    catalog_version character varying(32),
    obligation_key character varying(128),
    root_record_id character varying(64),
    record_count integer NOT NULL,
    bundle_digest character varying(64) NOT NULL,
    record_id character varying(64),
    disclosure_record_id character varying(64),
    bundle jsonb NOT NULL,
    size_bytes integer NOT NULL,
    requested_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: evidence_log_entries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_log_entries (
    log_id character varying(64) NOT NULL,
    seq bigint NOT NULL,
    kind character varying(24) NOT NULL,
    leaf_hash character varying(64) NOT NULL,
    ref_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: evidence_log_nodes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_log_nodes (
    log_id character varying(64) NOT NULL,
    level integer NOT NULL,
    index bigint NOT NULL,
    hash character varying(64) NOT NULL
);


--
-- Name: evidence_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_logs (
    log_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    next_seq bigint DEFAULT '0'::bigint NOT NULL,
    tree_size bigint DEFAULT '0'::bigint NOT NULL,
    root character varying(64),
    kid character varying(182),
    last_tree_head_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: evidence_receipts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_receipts (
    id character varying(64) NOT NULL,
    tree_head_id character varying(64) NOT NULL,
    witness_id character varying(64),
    kind character varying(16) NOT NULL,
    receipt bytea NOT NULL,
    leaf_index bigint,
    tree_size bigint,
    witness_iat bigint,
    verdict character varying(16) DEFAULT 'unverified'::character varying NOT NULL,
    verified_at timestamp with time zone,
    vendor_ext jsonb,
    error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: evidence_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_settings (
    tenant_id character varying(255) NOT NULL,
    per_tenant_key boolean DEFAULT false NOT NULL,
    salt_digests_default boolean DEFAULT false NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by character varying(255)
);


--
-- Name: evidence_signing_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_signing_keys (
    kid character varying(182) NOT NULL,
    tenant_id character varying(255),
    encrypted_seed text,
    status character varying(16) DEFAULT 'active'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_at timestamp with time zone,
    rotation_record_id character varying(64),
    custody character varying(16) DEFAULT 'sealed'::character varying NOT NULL,
    key_ref text,
    backend character varying(32),
    disabled_at timestamp with time zone,
    CONSTRAINT ck_evidence_signing_keys_custody CHECK (((custody)::text = ANY ((ARRAY['sealed'::character varying, 'created'::character varying, 'referenced'::character varying])::text[]))),
    CONSTRAINT ck_evidence_signing_keys_custody_shape CHECK (
CASE
    WHEN ((custody)::text = 'sealed'::text) THEN ((encrypted_seed IS NOT NULL) AND (key_ref IS NULL) AND (backend IS NULL))
    ELSE ((encrypted_seed IS NULL) AND (key_ref IS NOT NULL) AND (backend IS NOT NULL))
END),
    CONSTRAINT ck_evidence_signing_keys_disabled CHECK (((disabled_at IS NULL) OR (((custody)::text = 'created'::text) AND ((status)::text = 'retired'::text))))
);


--
-- Name: evidence_tree_heads; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.evidence_tree_heads (
    id character varying(64) NOT NULL,
    log_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    tree_size bigint NOT NULL,
    root character varying(64) NOT NULL,
    prev_size bigint DEFAULT '0'::bigint NOT NULL,
    prev_root character varying(64),
    statement bytea NOT NULL,
    transparent_statement bytea,
    issued_at timestamp with time zone NOT NULL,
    stamp_seq bigint,
    grade character varying(16) DEFAULT 'standalone'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: external_findings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.external_findings (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    credential_id character varying(64),
    source character varying(64) NOT NULL,
    external_id character varying(128) NOT NULL,
    ai_system_id character varying(255),
    credential_ref character varying(512),
    api_key_id character varying(255),
    kind character varying(32) NOT NULL,
    severity_reported character varying(16) NOT NULL,
    severity character varying(16) NOT NULL,
    confidence numeric(4,3),
    title character varying(200) NOT NULL,
    evidence jsonb NOT NULL,
    observed_at timestamp with time zone,
    received_count integer DEFAULT 1 NOT NULL,
    first_received_at timestamp with time zone NOT NULL,
    last_received_at timestamp with time zone NOT NULL,
    inbox_item_id character varying(64),
    CONSTRAINT ck_external_findings_confidence CHECK (((confidence IS NULL) OR ((confidence >= (0)::numeric) AND (confidence <= (1)::numeric)))),
    CONSTRAINT ck_external_findings_received CHECK (((received_count >= 1) AND (last_received_at >= first_received_at))),
    CONSTRAINT ck_external_findings_severity CHECK ((((severity_reported)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[])) AND ((severity)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[])))),
    CONSTRAINT ck_external_findings_source CHECK (((source)::text ~ '^external:[a-z0-9][a-z0-9-]{1,31}$'::text))
);


--
-- Name: guardrail_break_glass; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.guardrail_break_glass (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    reason text NOT NULL,
    activated_by character varying(255) NOT NULL,
    activated_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    deactivated_at timestamp with time zone,
    deactivated_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: guardrail_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.guardrail_configs (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description character varying(1024),
    is_default boolean DEFAULT false NOT NULL,
    priority integer,
    scope_mcp_server_id character varying(255),
    scope_tool_name character varying(255),
    enabled boolean DEFAULT false NOT NULL,
    chat_input_enabled boolean DEFAULT true NOT NULL,
    chat_output_enabled boolean DEFAULT false NOT NULL,
    streaming_output_mode character varying(10) DEFAULT 'auto'::character varying NOT NULL,
    embeddings_input_enabled boolean DEFAULT true NOT NULL,
    image_gen_input_enabled boolean DEFAULT true NOT NULL,
    image_gen_output_enabled boolean DEFAULT false NOT NULL,
    audio_tts_input_enabled boolean DEFAULT true NOT NULL,
    audio_tts_output_enabled boolean DEFAULT false NOT NULL,
    audio_stt_input_enabled boolean DEFAULT true NOT NULL,
    audio_stt_output_enabled boolean DEFAULT true NOT NULL,
    video_gen_input_enabled boolean DEFAULT true NOT NULL,
    video_gen_output_enabled boolean DEFAULT false NOT NULL,
    batch_input_enabled boolean DEFAULT true NOT NULL,
    batch_output_enabled boolean DEFAULT false NOT NULL,
    moderation_input_enabled boolean DEFAULT true NOT NULL,
    mcp_input_enabled boolean DEFAULT true NOT NULL,
    mcp_output_enabled boolean DEFAULT true NOT NULL,
    skill_input_enabled boolean DEFAULT true NOT NULL,
    skill_output_enabled boolean DEFAULT true NOT NULL,
    a2a_inbound_enabled boolean DEFAULT false NOT NULL,
    a2a_outbound_enabled boolean DEFAULT false NOT NULL,
    pii_detection_enabled boolean DEFAULT true NOT NULL,
    pii_action character varying(20),
    pii_provider character varying(32),
    pii_categories json,
    pii_threshold double precision,
    prompt_injection_enabled boolean DEFAULT true NOT NULL,
    prompt_injection_action character varying(20),
    prompt_injection_sensitivity double precision,
    prompt_injection_provider character varying(32),
    jailbreak_detection_enabled boolean DEFAULT true NOT NULL,
    jailbreak_action character varying(20),
    jailbreak_provider character varying(32),
    toxic_content_enabled boolean DEFAULT false NOT NULL,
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
    secrets_detection_enabled boolean DEFAULT false NOT NULL,
    secrets_action character varying(20) DEFAULT 'redact'::character varying NOT NULL,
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
    fail_open boolean DEFAULT false NOT NULL,
    log_all_checks boolean,
    fail_open_overrides json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now(),
    revision integer DEFAULT 1 NOT NULL,
    CONSTRAINT ck_guardrail_configs_revision CHECK ((revision >= 1))
);


--
-- Name: health_check_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.health_check_configs (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    dashboard_enabled boolean NOT NULL,
    dashboard_interval_seconds integer NOT NULL,
    dashboard_show_ai_models boolean NOT NULL,
    dashboard_show_mcp_servers boolean NOT NULL,
    mcp_enabled boolean NOT NULL,
    mcp_interval_seconds integer NOT NULL,
    mcp_timeout_seconds integer NOT NULL,
    mcp_retry_attempts integer NOT NULL,
    mcp_failure_threshold integer NOT NULL,
    mcp_pause_when_inactive boolean NOT NULL,
    mcp_recovery_check_interval integer NOT NULL,
    ai_enabled boolean NOT NULL,
    ai_interval_seconds integer NOT NULL,
    ai_timeout_seconds integer NOT NULL,
    ai_retry_attempts integer NOT NULL,
    ai_failure_threshold integer NOT NULL,
    ai_pause_when_inactive boolean NOT NULL,
    ai_recovery_check_interval integer NOT NULL,
    ai_test_prompt character varying(500) NOT NULL,
    ai_max_tokens integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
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


--
-- Name: hook_decisions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.hook_decisions (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    principal_ref character varying(512) NOT NULL,
    session_id character varying(255) NOT NULL,
    sequence bigint NOT NULL,
    request_hash character varying(64) NOT NULL,
    root_task_id character varying(255),
    point character varying(32) NOT NULL,
    verdict jsonb NOT NULL,
    args_hash character varying(64),
    proxy_log_id character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    warnings jsonb DEFAULT '[]'::jsonb NOT NULL,
    critical boolean DEFAULT false NOT NULL,
    principal_held jsonb,
    content_hash character varying(71),
    CONSTRAINT ck_hook_decisions_content_hash CHECK (((content_hash IS NULL) OR ((content_hash)::text ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT ck_hook_decisions_hashes CHECK ((((request_hash)::text ~ '^[0-9a-f]{64}$'::text) AND ((args_hash IS NULL) OR ((args_hash)::text ~ '^[0-9a-f]{64}$'::text)))),
    CONSTRAINT ck_hook_decisions_point CHECK (((point)::text = ANY ((ARRAY['agent_startup'::character varying, 'input'::character varying, 'pre_model_call'::character varying, 'post_model_call'::character varying, 'pre_tool_call'::character varying, 'post_tool_call'::character varying, 'output'::character varying, 'agent_shutdown'::character varying])::text[]))),
    CONSTRAINT ck_hook_decisions_principal_held CHECK (((principal_held IS NULL) OR ((jsonb_typeof(principal_held) = 'object'::text) AND (principal_held ? 'principal_ref'::text) AND (principal_held ? 'held_at'::text)))),
    CONSTRAINT ck_hook_decisions_sequence CHECK ((sequence >= 0)),
    CONSTRAINT ck_hook_decisions_warnings CHECK (((jsonb_typeof(warnings) = 'array'::text) AND (warnings <@ '["observe_only", "would_deny", "undeclared_host_tool", "implementation_mismatch", "pre_tool_call_missing", "executed_after_deny", "args_mismatch", "policy_audit", "policy_warn", "acs_escalation_plain_deny", "acs_evaluate_only_deny", "guardrail_redacted"]'::jsonb)))
);


--
-- Name: hook_run_coverage; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.hook_run_coverage (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    mode character varying(16) NOT NULL,
    status character varying(16) NOT NULL,
    run_ended_at timestamp with time zone NOT NULL,
    checked_at timestamp with time zone,
    facts jsonb,
    gaps jsonb,
    inputs_hash character varying(64),
    algorithm character varying(32) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_hook_run_coverage_algorithm CHECK (((algorithm)::text ~ '^coverage/[1-9][0-9]*$'::text)),
    CONSTRAINT ck_hook_run_coverage_facts CHECK (((facts IS NULL) OR (jsonb_typeof(facts) = 'object'::text))),
    CONSTRAINT ck_hook_run_coverage_gaps CHECK (((gaps IS NULL) OR ((jsonb_typeof(gaps) = 'object'::text) AND ((gaps - ARRAY['sequence_gap'::text, 'pre_without_post'::text, 'post_without_pre'::text, 'args_mismatch'::text, 'executed_after_deny'::text, 'unhooked_run'::text, 'no_shutdown'::text, 'unhooked_tool_call'::text, 'routed_claim_unmatched'::text, 'undeclared_host_tool'::text, 'local_verdict_disagreement'::text, 'delegate_not_hooked'::text]) = '{}'::jsonb)))),
    CONSTRAINT ck_hook_run_coverage_hash CHECK (((inputs_hash IS NULL) OR ((inputs_hash)::text ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT ck_hook_run_coverage_mode CHECK (((mode)::text = ANY ((ARRAY['off'::character varying, 'observe'::character varying, 'enforce'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_hook_run_coverage_result CHECK (((((status)::text = 'checking'::text) AND (checked_at IS NULL) AND (facts IS NULL) AND (gaps IS NULL) AND (inputs_hash IS NULL)) OR (((status)::text = 'checked'::text) AND (checked_at IS NOT NULL) AND (facts IS NOT NULL) AND (gaps IS NOT NULL) AND (inputs_hash IS NOT NULL)))),
    CONSTRAINT ck_hook_run_coverage_status CHECK (((status)::text = ANY ((ARRAY['checking'::character varying, 'checked'::character varying])::text[])))
);


--
-- Name: identity_detection_cursors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.identity_detection_cursors (
    tenant_id character varying(255) NOT NULL,
    sightings_cursor timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    logs_cursor timestamp with time zone NOT NULL,
    rescanned_at timestamp with time zone
);


--
-- Name: idp_servers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.idp_servers (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    issuer character varying(500) NOT NULL,
    type character varying(50) NOT NULL,
    well_known_url character varying(500),
    authorization_endpoint character varying(500),
    token_endpoint character varying(500),
    revocation_endpoint character varying(500),
    introspection_endpoint character varying(500),
    jwks_uri character varying(500),
    userinfo_endpoint character varying(500),
    registration_endpoint character varying(500),
    supports_pkce boolean NOT NULL,
    supports_refresh_tokens boolean NOT NULL,
    supports_client_credentials boolean NOT NULL,
    token_endpoint_auth_methods json NOT NULL,
    scopes_supported json NOT NULL,
    response_types_supported json NOT NULL,
    grant_types_supported json NOT NULL,
    cached_config json,
    last_discovered timestamp with time zone,
    discovery_cache_ttl integer NOT NULL,
    enabled boolean NOT NULL,
    verified boolean NOT NULL,
    description text,
    logo_url character varying(500),
    protocol character varying(20) DEFAULT 'oidc'::character varying NOT NULL,
    workload_audiences json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    workload_kind character varying(32),
    spiffe_trust_domain character varying(255),
    max_token_lifetime_s integer,
    aws_server_id character varying(255),
    dcr_mode character varying(32) DEFAULT 'disabled'::character varying NOT NULL,
    trust_bundle_grace_s integer DEFAULT 14400 NOT NULL,
    trust_bundle_quorum smallint DEFAULT 1 NOT NULL,
    certificate_revocation_mode character varying(16) DEFAULT 'if_published'::character varying NOT NULL,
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


--
-- Name: idp_trust_bundle_snapshots; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.idp_trust_bundle_snapshots (
    source_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    bundle_document text NOT NULL,
    sequence bigint,
    fetched_at timestamp with time zone NOT NULL,
    instance_id character varying(255) NOT NULL,
    CONSTRAINT ck_idp_trust_bundle_snapshots_document CHECK (((char_length(bundle_document) >= 2) AND (char_length(bundle_document) <= 1048576))),
    CONSTRAINT ck_idp_trust_bundle_snapshots_sequence CHECK (((sequence IS NULL) OR (sequence >= 0)))
);


--
-- Name: idp_trust_bundle_sources; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.idp_trust_bundle_sources (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    idp_server_id character varying(255) NOT NULL,
    kind character varying(16) NOT NULL,
    label character varying(100) NOT NULL,
    url text,
    endpoint_spiffe_id character varying(2048),
    bootstrap_pem text,
    pem text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_idp_trust_bundle_sources_bootstrap_pem CHECK (((bootstrap_pem IS NULL) OR (((char_length(bootstrap_pem) >= 1) AND (char_length(bootstrap_pem) <= 262144)) AND (POSITION(('-----BEGIN CERTIFICATE-----'::text) IN (bootstrap_pem)) > 0) AND (POSITION(('PRIVATE KEY'::text) IN (bootstrap_pem)) = 0)))),
    CONSTRAINT ck_idp_trust_bundle_sources_endpoint_id CHECK (((endpoint_spiffe_id IS NULL) OR ((endpoint_spiffe_id)::text ~ '^spiffe://[a-z0-9._-]{1,255}/[^\s?#]+$'::text))),
    CONSTRAINT ck_idp_trust_bundle_sources_kind CHECK (((kind)::text = ANY ((ARRAY['https_web'::character varying, 'https_spiffe'::character varying, 'pem'::character varying])::text[]))),
    CONSTRAINT ck_idp_trust_bundle_sources_label CHECK (((char_length((label)::text) >= 1) AND (char_length((label)::text) <= 100))),
    CONSTRAINT ck_idp_trust_bundle_sources_pem CHECK (((pem IS NULL) OR (((char_length(pem) >= 1) AND (char_length(pem) <= 262144)) AND (POSITION(('-----BEGIN CERTIFICATE-----'::text) IN (pem)) > 0) AND (POSITION(('PRIVATE KEY'::text) IN (pem)) = 0)))),
    CONSTRAINT ck_idp_trust_bundle_sources_shape CHECK (((((kind)::text = 'https_web'::text) AND (url IS NOT NULL) AND (endpoint_spiffe_id IS NULL) AND (bootstrap_pem IS NULL) AND (pem IS NULL)) OR (((kind)::text = 'https_spiffe'::text) AND (url IS NOT NULL) AND (endpoint_spiffe_id IS NOT NULL) AND (pem IS NULL)) OR (((kind)::text = 'pem'::text) AND (pem IS NOT NULL) AND (url IS NULL) AND (endpoint_spiffe_id IS NULL) AND (bootstrap_pem IS NULL)))),
    CONSTRAINT ck_idp_trust_bundle_sources_url CHECK (((url IS NULL) OR ((char_length(url) <= 2048) AND (url ~ '^https://[^\s?#@]+$'::text))))
);


--
-- Name: integration_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.integration_credentials (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    source_name character varying(32) NOT NULL,
    auth_method character varying(16) NOT NULL,
    key_hash character varying(64),
    key_prefix character varying(24),
    previous_key_hash character varying(64),
    previous_key_expires_at timestamp with time zone,
    oidc_idp_server_id character varying(255),
    oidc_subject character varying(512),
    oidc_audience character varying(255),
    mtls_idp_server_id character varying(255),
    mtls_spiffe_id character varying(2048),
    scope character varying(32) NOT NULL,
    created_by character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    rotated_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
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
    CONSTRAINT ck_integration_credentials_window CHECK (((expires_at > created_at) AND (expires_at <= (COALESCE(rotated_at, created_at) +
CASE auth_method
    WHEN 'secret'::text THEN '90 days'::interval
    ELSE '365 days'::interval
END))))
);


--
-- Name: integration_sources; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.integration_sources (
    tenant_id character varying(255) NOT NULL,
    source_name character varying(32) NOT NULL,
    display_name character varying(255),
    max_severity character varying(16) DEFAULT 'warning'::character varying NOT NULL,
    affects_health boolean DEFAULT false NOT NULL,
    allowed_kinds jsonb DEFAULT '["anomalous_usage", "bot_activity", "credential_compromise", "credential_leak", "other", "policy_violation"]'::jsonb NOT NULL,
    max_findings_per_hour_per_credential integer DEFAULT 300 NOT NULL,
    max_findings_per_hour_per_system integer DEFAULT 100 NOT NULL,
    burst_per_minute integer DEFAULT 60 NOT NULL,
    max_open_items integer DEFAULT 500 NOT NULL,
    suspend_on_abuse boolean DEFAULT true NOT NULL,
    updated_by character varying(255) NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_integration_sources_kinds CHECK (((jsonb_typeof(allowed_kinds) = 'array'::text) AND (jsonb_array_length(allowed_kinds) >= 1))),
    CONSTRAINT ck_integration_sources_limits CHECK ((((max_findings_per_hour_per_credential >= 1) AND (max_findings_per_hour_per_credential <= 10000)) AND ((max_findings_per_hour_per_system >= 1) AND (max_findings_per_hour_per_system <= 10000)) AND ((burst_per_minute >= 1) AND (burst_per_minute <= 600)) AND ((max_open_items >= 1) AND (max_open_items <= 5000)))),
    CONSTRAINT ck_integration_sources_severity CHECK (((max_severity)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[]))),
    CONSTRAINT ck_integration_sources_source_name CHECK (((source_name)::text ~ '^[a-z0-9][a-z0-9-]{1,31}$'::text))
);


--
-- Name: integration_token_uses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.integration_token_uses (
    tenant_id character varying(255) NOT NULL,
    credential_id character varying(64) NOT NULL,
    jti character varying(255) NOT NULL,
    expires_at timestamp with time zone NOT NULL
);


--
-- Name: iso42001_control_coverage; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.iso42001_control_coverage (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    control_id character varying(16) NOT NULL,
    status character varying(32) DEFAULT 'not_implemented'::character varying NOT NULL,
    owner character varying(255),
    evidence jsonb,
    notes text,
    last_reviewed timestamp with time zone,
    next_review timestamp with time zone,
    updated_by character varying(255),
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: iso42001_controls; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.iso42001_controls (
    control_id character varying(16) NOT NULL,
    clause character varying(16) NOT NULL,
    category character varying(255) NOT NULL,
    title character varying(255) NOT NULL,
    summary text,
    brutor_note text,
    brutor_capability character varying(16) DEFAULT 'org'::character varying NOT NULL,
    sort_order integer DEFAULT 0 NOT NULL
);


--
-- Name: issuer_signing_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.issuer_signing_keys (
    id character varying(64) NOT NULL,
    issuer character varying(32) NOT NULL,
    jose_typ character varying(32) NOT NULL,
    session_typ character varying(16),
    max_token_lifetime_secs integer NOT NULL,
    kid character varying(64) NOT NULL,
    algorithm character varying(8) NOT NULL,
    public_jwk jsonb NOT NULL,
    private_key_encrypted text,
    status character varying(16) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255) NOT NULL,
    activate_at timestamp with time zone,
    retire_after timestamp with time zone,
    retired_at timestamp with time zone,
    CONSTRAINT ck_issuer_signing_keys_algorithm CHECK (((algorithm)::text = 'ES256'::text)),
    CONSTRAINT ck_issuer_signing_keys_binding CHECK (((((issuer)::text = 'admin-session'::text) AND ((jose_typ)::text = 'brutor-admin+jwt'::text) AND ((session_typ)::text = 'admin'::text) AND (max_token_lifetime_secs = 28800)) OR (((issuer)::text = 'sign-in'::text) AND ((jose_typ)::text = 'brutor-sign-in+jwt'::text) AND (session_typ IS NULL) AND (max_token_lifetime_secs = 600)) OR (((issuer)::text = 'portal-session'::text) AND ((jose_typ)::text = 'brutor-portal+jwt'::text) AND ((session_typ)::text = 'portal'::text) AND (max_token_lifetime_secs = 86400)))),
    CONSTRAINT ck_issuer_signing_keys_status CHECK (((((status)::text = 'staged'::text) AND (activate_at IS NOT NULL) AND (retire_after IS NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'active'::text) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retiring'::text) AND (retire_after IS NOT NULL) AND (retired_at IS NULL) AND (private_key_encrypted IS NOT NULL)) OR (((status)::text = 'retired'::text) AND (retired_at IS NOT NULL) AND (private_key_encrypted IS NULL))))
);


--
-- Name: kb_acl_resync_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_acl_resync_requests (
    id bigint NOT NULL,
    tenant_id character varying(255) NOT NULL,
    connector_id character varying(255) NOT NULL,
    source_doc_key character varying(512) DEFAULT ''::character varying NOT NULL,
    reason character varying(32) NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text,
    lease_token uuid,
    lease_expires_at timestamp with time zone,
    CONSTRAINT ck_kb_acl_resync_requests_reason CHECK (((reason)::text = ANY ((ARRAY['event'::character varying, 'admin'::character varying, 'query_check'::character varying])::text[])))
);


--
-- Name: kb_acl_resync_requests_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.kb_acl_resync_requests_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: kb_acl_resync_requests_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.kb_acl_resync_requests_id_seq OWNED BY public.kb_acl_resync_requests.id;


--
-- Name: kb_change_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_change_events (
    seq bigint NOT NULL,
    tenant_id character varying(255) NOT NULL,
    collection_id character varying(255) NOT NULL,
    document_id character varying(255),
    kind character varying(16) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_kb_change_events_kind CHECK (((kind)::text = ANY ((ARRAY['content'::character varying, 'acl'::character varying, 'removed'::character varying, 'deleted'::character varying, 'collection'::character varying])::text[])))
);


--
-- Name: kb_change_events_seq_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.kb_change_events_seq_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: kb_change_events_seq_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.kb_change_events_seq_seq OWNED BY public.kb_change_events.seq;


--
-- Name: kb_chunks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_chunks (
    id character varying(255) NOT NULL,
    document_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    chunk_index integer NOT NULL,
    content text NOT NULL,
    token_count integer,
    qdrant_point_id character varying(255),
    metadata_json json,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: kb_collections; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_collections (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description character varying(1024),
    enabled boolean,
    top_k integer,
    similarity_threshold double precision,
    max_context_tokens integer,
    chunk_size_tokens integer DEFAULT 500 NOT NULL,
    chunk_overlap_tokens integer DEFAULT 50 NOT NULL,
    system_prompt_template text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying NOT NULL,
    acl_enforcement character varying(16) DEFAULT 'index'::character varying NOT NULL,
    CONSTRAINT ck_kb_collections_acl_enforcement CHECK (((acl_enforcement)::text = ANY ((ARRAY['index'::character varying, 'source'::character varying])::text[])))
);


--
-- Name: kb_connector_checkpoints; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_connector_checkpoints (
    connector_id character varying(255) NOT NULL,
    cursor json DEFAULT '{}'::json NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: kb_connector_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_connector_credentials (
    id character varying(255) NOT NULL,
    connector_id character varying(255) NOT NULL,
    credential_kind character varying(32) NOT NULL,
    encrypted_payload text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    status character varying(32) DEFAULT 'active'::character varying NOT NULL,
    access_expires_at timestamp with time zone,
    next_refresh_at timestamp with time zone,
    refresh_failures integer DEFAULT 0 NOT NULL,
    last_refreshed_at timestamp with time zone,
    last_refresh_error text,
    token_version integer DEFAULT 0 NOT NULL,
    connected_account character varying(512),
    granted_scopes text,
    refresh_lease_token uuid,
    refresh_lease_expires_at timestamp with time zone,
    CONSTRAINT ck_kb_connector_credentials_kind CHECK (((credential_kind)::text = ANY ((ARRAY['api_key'::character varying, 'oauth'::character varying, 'service_account'::character varying, 'client_credentials'::character varying, 'github_app'::character varying])::text[]))),
    CONSTRAINT ck_kb_connector_credentials_status CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'authorization_required'::character varying, 'reauthorization_required'::character varying, 'refresh_failing'::character varying])::text[])))
);


--
-- Name: kb_connector_identity_mappings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_connector_identity_mappings (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    end_user_id integer NOT NULL,
    connector_type character varying(64) NOT NULL,
    source_principal character varying(512) NOT NULL,
    mapping_source character varying(32) DEFAULT 'manual'::character varying NOT NULL,
    verified_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    CONSTRAINT ck_kb_identity_connector_type CHECK (((connector_type)::text = ANY ((ARRAY['confluence'::character varying, 'notion'::character varying, 'google_drive'::character varying, 'slack'::character varying, 'github'::character varying, 'web_crawler'::character varying, 'jira'::character varying, 'sharepoint'::character varying])::text[]))),
    CONSTRAINT ck_kb_identity_mapping_source CHECK (((mapping_source)::text = ANY ((ARRAY['manual'::character varying, 'self_link'::character varying])::text[])))
);


--
-- Name: kb_connector_run_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_connector_run_logs (
    id character varying(255) NOT NULL,
    connector_id character varying(255) NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    status character varying(32) NOT NULL,
    trigger character varying(32) DEFAULT 'schedule'::character varying NOT NULL,
    docs_seen integer DEFAULT 0 NOT NULL,
    docs_indexed integer DEFAULT 0 NOT NULL,
    docs_failed integer DEFAULT 0 NOT NULL,
    error_message text,
    CONSTRAINT ck_kb_connector_run_logs_status CHECK (((status)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'running'::character varying, 'cancelled'::character varying])::text[]))),
    CONSTRAINT ck_kb_connector_run_logs_trigger CHECK (((trigger)::text = ANY ((ARRAY['schedule'::character varying, 'manual'::character varying, 'initial'::character varying])::text[])))
);


--
-- Name: kb_connectors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_connectors (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description character varying(1024),
    connector_type character varying(64) NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    collection_id character varying(255),
    schedule_cron character varying(128),
    enabled boolean DEFAULT true NOT NULL,
    next_run_at timestamp with time zone,
    last_run_started_at timestamp with time zone,
    last_run_finished_at timestamp with time zone,
    last_run_status character varying(32),
    last_run_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    sync_lease_token uuid,
    sync_lease_expires_at timestamp with time zone,
    acl_sync_interval_seconds integer DEFAULT 3600 NOT NULL,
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
    acl_access_gaps jsonb DEFAULT '[]'::jsonb NOT NULL,
    sealed_event_secret text,
    CONSTRAINT ck_kb_connectors_acl_sync_interval CHECK (((acl_sync_interval_seconds >= 300) AND (acl_sync_interval_seconds <= 86400))),
    CONSTRAINT ck_kb_connectors_acl_sync_status CHECK (((last_acl_sync_status IS NULL) OR ((last_acl_sync_status)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'running'::character varying, 'incomplete'::character varying])::text[])))),
    CONSTRAINT ck_kb_connectors_status CHECK (((last_run_status IS NULL) OR ((last_run_status)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'running'::character varying])::text[])))),
    CONSTRAINT ck_kb_connectors_type CHECK (((connector_type)::text = ANY ((ARRAY['confluence'::character varying, 'notion'::character varying, 'google_drive'::character varying, 'slack'::character varying, 'github'::character varying, 'web_crawler'::character varying, 'jira'::character varying, 'sharepoint'::character varying])::text[])))
);


--
-- Name: kb_documents; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_documents (
    id character varying(255) NOT NULL,
    collection_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(512) NOT NULL,
    filename character varying(512) NOT NULL,
    version character varying(50),
    author character varying(255),
    content_type character varying(100) NOT NULL,
    file_size_bytes integer,
    raw_content bytea,
    original_content text,
    status character varying(20) NOT NULL,
    error_message text,
    chunk_count integer DEFAULT 0 NOT NULL,
    embedding_model character varying(255),
    source character varying(32) DEFAULT 'upload'::character varying NOT NULL,
    source_url character varying(2048),
    source_updated_at timestamp with time zone,
    connector_doc_key character varying(512),
    acl jsonb,
    metadata_json jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    acl_version bigint DEFAULT '0'::bigint NOT NULL,
    acl_indexed_version bigint DEFAULT '0'::bigint NOT NULL,
    acl_observed_at timestamp with time zone,
    processing_lease_expires_at timestamp with time zone,
    CONSTRAINT ck_kb_documents_source CHECK (((source)::text = ANY ((ARRAY['upload'::character varying, 'connector'::character varying])::text[])))
);


--
-- Name: kb_embedding_spaces; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_embedding_spaces (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    generation integer NOT NULL,
    qdrant_collection character varying(255) NOT NULL,
    embedding_model_id character varying(255),
    model_name character varying(255) NOT NULL,
    dimension integer,
    distance character varying(16) DEFAULT 'cosine'::character varying NOT NULL,
    state character varying(16) NOT NULL,
    documents_total integer DEFAULT 0 NOT NULL,
    failure_reason text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    activated_at timestamp with time zone,
    retired_at timestamp with time zone,
    vectors_dropped_at timestamp with time zone,
    CONSTRAINT ck_kb_embedding_spaces_collection CHECK (((qdrant_collection)::text = ((('brutor_kb_'::text || (tenant_id)::text) || '_g'::text) || generation))),
    CONSTRAINT ck_kb_embedding_spaces_generation CHECK ((generation >= 1)),
    CONSTRAINT ck_kb_embedding_spaces_state CHECK (((state)::text = ANY ((ARRAY['building'::character varying, 'active'::character varying, 'retired'::character varying, 'cancelled'::character varying, 'failed'::character varying])::text[])))
);


--
-- Name: kb_oauth_states; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_oauth_states (
    id character varying(64) NOT NULL,
    purpose character varying(32) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    connector_id character varying(255) NOT NULL,
    admin_id character varying(255),
    admin_type character varying(32),
    end_user_id integer,
    redirect_uri character varying(2048) NOT NULL,
    sealed_code_verifier text NOT NULL,
    nonce character varying(128),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_kb_oauth_states_actor CHECK (((((purpose)::text = 'connector_authorization'::text) AND (admin_id IS NOT NULL) AND (admin_type IS NOT NULL) AND (end_user_id IS NULL)) OR (((purpose)::text = 'identity_link'::text) AND (end_user_id IS NOT NULL) AND (admin_id IS NULL) AND (admin_type IS NULL)))),
    CONSTRAINT ck_kb_oauth_states_purpose CHECK (((purpose)::text = ANY ((ARRAY['connector_authorization'::character varying, 'identity_link'::character varying])::text[])))
);


--
-- Name: kb_reembed_items; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_reembed_items (
    space_id character varying(64) NOT NULL,
    document_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    status character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text,
    document_updated_at timestamp with time zone,
    lease_token uuid,
    lease_expires_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_kb_reembed_items_status CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'done'::character varying, 'skipped'::character varying, 'failed'::character varying])::text[])))
);


--
-- Name: kb_source_memberships; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kb_source_memberships (
    tenant_id character varying(255) NOT NULL,
    connector_id character varying(255) NOT NULL,
    principal character varying(512) NOT NULL,
    member character varying(512) NOT NULL,
    observed_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: keyring_reencryption_status; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.keyring_reencryption_status (
    store character varying(255) NOT NULL,
    encrypting_kid character varying(48) NOT NULL,
    finished_at timestamp with time zone DEFAULT now() NOT NULL,
    scanned integer NOT NULL,
    rewrapped integer NOT NULL,
    conflicts integer NOT NULL,
    failed integer NOT NULL,
    remaining jsonb NOT NULL,
    CONSTRAINT ck_keyring_reencryption_status_counts CHECK (((scanned >= 0) AND (rewrapped >= 0) AND (conflicts >= 0) AND (failed >= 0)))
);


--
-- Name: keyring_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.keyring_versions (
    kid character varying(48) NOT NULL,
    state character varying(16) NOT NULL,
    origin character varying(16) NOT NULL,
    backend character varying(32),
    key_ref character varying(512) NOT NULL,
    wrapped_root bytea,
    salt bytea NOT NULL,
    check_value bytea NOT NULL,
    created_at bigint NOT NULL,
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


--
-- Name: kubernetes_clusters; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kubernetes_clusters (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    context_name character varying(255) NOT NULL,
    api_server character varying(512),
    is_default boolean,
    created_at timestamp with time zone
);


--
-- Name: kubernetes_deployments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kubernetes_deployments (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    deployment_name character varying(255) NOT NULL,
    namespace character varying(255) NOT NULL,
    mcp_server_id character varying(255),
    mcp_server_name character varying(255),
    image_id integer,
    image_name character varying(512),
    deployment_uid character varying(255),
    pod_selector character varying(255),
    service_name character varying(255),
    replicas integer NOT NULL,
    container_port integer NOT NULL,
    service_port integer,
    service_type character varying(50) NOT NULL,
    cpu_request character varying(50),
    cpu_limit character varying(50),
    memory_request character varying(50),
    memory_limit character varying(50),
    github_repo character varying(512),
    deployed_by character varying(255),
    deployed_at timestamp with time zone NOT NULL,
    status character varying(50) NOT NULL,
    last_status_check timestamp with time zone,
    health_status character varying(50),
    ready_replicas integer,
    available_replicas integer,
    restart_count integer,
    last_restart_at timestamp with time zone
);


--
-- Name: llm_catalog; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.llm_catalog (
    id character varying(255) NOT NULL,
    provider_key character varying(64) NOT NULL,
    model_name character varying(200) NOT NULL,
    display_name character varying(255) NOT NULL,
    description text,
    mode character varying(32) NOT NULL,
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
    recommended boolean DEFAULT false NOT NULL,
    deprecated boolean DEFAULT false NOT NULL,
    source character varying(16) DEFAULT 'builtin'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    batch_cost_per_input_token double precision,
    batch_cost_per_output_token double precision
);


--
-- Name: llm_model; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.llm_model (
    id character varying(100) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(200) NOT NULL,
    description text,
    usage text,
    provider_id character varying(64) NOT NULL,
    model_name character varying(200) NOT NULL,
    mode character varying(20) NOT NULL,
    parameters double precision,
    tags json,
    api_url_auto_discovered boolean NOT NULL,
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
    thinking_enabled boolean DEFAULT false NOT NULL,
    routing_weight integer,
    rate_limit_rpm integer,
    rate_limit_tpm integer,
    routing_group_id character varying(100),
    cost_per_input_token double precision,
    cost_per_output_token double precision,
    cost_per_image double precision,
    supported_image_sizes jsonb,
    supported_image_qualities jsonb,
    max_images_per_request integer DEFAULT 1 NOT NULL,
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
    source character varying(16) DEFAULT 'manual'::character varying NOT NULL,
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
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying NOT NULL,
    batch_cost_per_input_token double precision,
    batch_cost_per_output_token double precision
);


--
-- Name: llm_provider_catalog; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.llm_provider_catalog (
    id character varying(64) NOT NULL,
    key character varying(64) NOT NULL,
    display_name character varying(255) NOT NULL,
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
    source character varying(16) DEFAULT 'builtin'::character varying NOT NULL,
    supports_usage_import boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: llm_providers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.llm_providers (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    key character varying(64) NOT NULL,
    display_name character varying(255) NOT NULL,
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
    enabled boolean DEFAULT true NOT NULL,
    is_system boolean DEFAULT false NOT NULL,
    region character varying(32),
    catalog_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying NOT NULL
);


--
-- Name: llm_routing_group; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.llm_routing_group (
    id character varying(100) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(200) NOT NULL,
    description text,
    routing_strategy character varying(50),
    complexity_config json,
    complexity_floor_tier character varying(20),
    mode character varying(20) DEFAULT 'chat'::character varying NOT NULL,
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
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying NOT NULL
);


--
-- Name: llm_routing_group_tier; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.llm_routing_group_tier (
    id character varying(36) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    routing_group_id character varying(36) NOT NULL,
    tier character varying(20) NOT NULL,
    llm_model_id character varying(36) NOT NULL,
    "position" integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now(),
    updated_at timestamp with time zone DEFAULT now()
);


--
-- Name: llm_runner_machines; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.llm_runner_machines (
    id character varying(100) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(200) NOT NULL,
    description text,
    host character varying(255) NOT NULL,
    port integer NOT NULL,
    adapter_type character varying(50) NOT NULL,
    kube_context character varying(255),
    kube_namespace character varying(255),
    hf_token_secret character varying(255),
    default_prefill_accelerator_type character varying(50),
    default_decode_accelerator_type character varying(50),
    prefill_nodepool_labels json,
    decode_nodepool_labels json,
    kv_cache_pool_config json,
    default_tensor_parallel integer,
    status character varying(20) NOT NULL,
    last_seen timestamp with time zone,
    last_error text,
    system_info json,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: mcp_capability_snapshots; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mcp_capability_snapshots (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    mcp_server_id character varying(255) NOT NULL,
    snapshot_at timestamp with time zone DEFAULT now() NOT NULL,
    capabilities json NOT NULL,
    trigger character varying(32),
    content_hash character varying(64),
    is_change boolean DEFAULT false NOT NULL
);


--
-- Name: mcp_catalog_entries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mcp_catalog_entries (
    id character varying(255) NOT NULL,
    tenant_id character varying(255),
    name character varying(200) NOT NULL,
    slug character varying(200) NOT NULL,
    short_description text,
    description text,
    icon_url character varying(500),
    icon_data bytea,
    icon_mime_type character varying(100),
    icon_size integer,
    icon_hash character varying(64),
    repo_url character varying(500),
    runtime character varying(20) NOT NULL,
    remote_config json,
    containerized_config json,
    env_vars json,
    tool_preview json,
    categories json,
    metadata_extra json,
    auth_pattern character varying(50) NOT NULL,
    source character varying(20) NOT NULL,
    enabled boolean NOT NULL,
    signature text,
    signature_algorithm character varying(50),
    signed_by character varying(50),
    signed_at timestamp with time zone,
    trust_tier character varying(20) DEFAULT 'unsigned'::character varying,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now()
);


--
-- Name: mcp_registry_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mcp_registry_configs (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    url character varying(500) NOT NULL,
    auth_type character varying(50) NOT NULL,
    auth_token text,
    description text,
    enabled boolean NOT NULL,
    verified boolean NOT NULL,
    timeout integer NOT NULL,
    is_default boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    last_sync timestamp with time zone
);


--
-- Name: mcp_server_tool_fact_trust; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mcp_server_tool_fact_trust (
    tenant_id character varying(255) NOT NULL,
    mcp_server_id character varying(255) NOT NULL,
    tool_name character varying(255) NOT NULL,
    trusted boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    CONSTRAINT ck_mcp_server_tool_fact_trust_tool CHECK (((length((tool_name)::text) >= 1) AND (length((tool_name)::text) <= 255)))
);


--
-- Name: mcp_servers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mcp_servers (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(200) NOT NULL,
    description text,
    base_url character varying(500) NOT NULL,
    mcp_endpoint_path character varying(200) NOT NULL,
    auth_type character varying(50),
    auth_token text,
    timeout double precision,
    max_concurrent_requests integer,
    retry_attempts integer,
    retry_after_ms integer,
    failure_threshold integer,
    recovery_timeout_secs integer,
    enabled boolean,
    mcp_apps_enabled boolean DEFAULT true NOT NULL,
    tenant_limits json,
    tenant_governance json,
    capabilities json,
    discovered_at timestamp with time zone,
    server_info json,
    protocol_version character varying(16),
    dialect character varying(16),
    wants_listener boolean DEFAULT true NOT NULL,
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
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying NOT NULL,
    service_oauth_client_id character varying(255),
    tool_pricing jsonb,
    trusted_fact_source boolean DEFAULT false NOT NULL,
    CONSTRAINT ck_mcp_servers_max_concurrent_requests_positive CHECK (((max_concurrent_requests IS NULL) OR (max_concurrent_requests > 0))),
    CONSTRAINT ck_mcp_servers_service_oauth_client CHECK ((((COALESCE(auth_type, 'none'::character varying))::text = 'oauth_client_credentials'::text) = (service_oauth_client_id IS NOT NULL))),
    CONSTRAINT ck_mcp_servers_tool_pricing CHECK (((tool_pricing IS NULL) OR (jsonb_typeof(tool_pricing) = 'object'::text)))
);


--
-- Name: mcp_service_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.mcp_service_tokens (
    mcp_server_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    oauth_client_id character varying(255) NOT NULL,
    client_fingerprint character varying(64) NOT NULL,
    encrypted_access_token text NOT NULL,
    token_type character varying(32) DEFAULT 'Bearer'::character varying NOT NULL,
    scope text,
    expires_at timestamp with time zone NOT NULL,
    obtained_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: media_files; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.media_files (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    kind character varying(40) NOT NULL,
    mime_type character varying(120) NOT NULL,
    size_bytes bigint NOT NULL,
    content_hash character varying(64),
    object_key character varying(1024) NOT NULL,
    storage_bucket_override character varying(255),
    chat_id character varying(64),
    model_id character varying(100),
    actor_id character varying(255),
    display_name character varying(500),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    deleted_at timestamp with time zone,
    access_count integer DEFAULT 0 NOT NULL,
    last_accessed_at timestamp with time zone
);


--
-- Name: network_bridge_enrolments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.network_bridge_enrolments (
    tenant_id character varying(255) NOT NULL,
    id character varying(32) NOT NULL,
    network_id character varying(32) NOT NULL,
    public_key character varying(43),
    spiffe_id character varying(2048),
    uses_left integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    created_by character varying(255) NOT NULL,
    CONSTRAINT ck_network_bridge_enrolments_proof CHECK (((public_key IS NULL) <> (spiffe_id IS NULL))),
    CONSTRAINT ck_network_bridge_enrolments_uses CHECK (((uses_left >= 0) AND (uses_left <= 5)))
);


--
-- Name: network_bridge_root_changes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.network_bridge_root_changes (
    new_root character varying(43) NOT NULL,
    until timestamp with time zone NOT NULL,
    old_root character varying(43) NOT NULL,
    statement character varying(1024) NOT NULL,
    stored_at timestamp with time zone NOT NULL
);


--
-- Name: network_bridges; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.network_bridges (
    tenant_id character varying(255) NOT NULL,
    id character varying(32) NOT NULL,
    network_id character varying(32) NOT NULL,
    name character varying(63) NOT NULL,
    public_key text NOT NULL,
    key_fingerprint character varying(64) NOT NULL,
    serial_newest character varying(40) NOT NULL,
    serial_newest_used boolean DEFAULT false NOT NULL,
    serial_before character varying(40),
    certificate_until timestamp with time zone NOT NULL,
    spiffe_id character varying(2048),
    state character varying(20) NOT NULL,
    token_by character varying(255) NOT NULL,
    confirmed_by character varying(255),
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    version character varying(50),
    last_address character varying(45),
    last_seen_at timestamp with time zone,
    seen_by jsonb,
    enrolled_at timestamp with time zone NOT NULL,
    serials_replaced jsonb,
    too_old_at timestamp with time zone,
    figures jsonb,
    CONSTRAINT ck_network_bridges_revoked CHECK ((((state)::text = 'revoked'::text) = (revoked_at IS NOT NULL))),
    CONSTRAINT ck_network_bridges_state CHECK (((state)::text = ANY ((ARRAY['waiting'::character varying, 'active'::character varying, 'revoked'::character varying])::text[])))
);


--
-- Name: notification_channels; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.notification_channels (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    kind character varying(32) NOT NULL,
    config_encrypted text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    consecutive_failures integer DEFAULT 0 NOT NULL,
    last_success_at timestamp with time zone,
    last_failure_at timestamp with time zone,
    last_error text,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_nchan_kind CHECK (((kind)::text = ANY ((ARRAY['slack_webhook'::character varying, 'webhook'::character varying])::text[])))
);


--
-- Name: notification_deliveries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.notification_deliveries (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    subscription_id character varying(64) NOT NULL,
    channel_id character varying(64) NOT NULL,
    inbox_event_id character varying(64) NOT NULL,
    inbox_item_id character varying(64) NOT NULL,
    fingerprint character varying(512) NOT NULL,
    status character varying(16) NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone,
    last_error text,
    sent_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_ndel_status CHECK (((status)::text = ANY ((ARRAY['sent'::character varying, 'failed'::character varying, 'coalesced'::character varying, 'skipped'::character varying, 'pending'::character varying])::text[])))
);


--
-- Name: notification_subscriptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.notification_subscriptions (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    channel_id character varying(64) NOT NULL,
    event_class character varying(32) NOT NULL,
    severity_floor character varying(16) DEFAULT 'warning'::character varying NOT NULL,
    categories jsonb,
    ai_system_id character varying(255),
    coalesce_seconds integer DEFAULT 900 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_nsub_event_class CHECK (((event_class)::text = ANY ((ARRAY['inbox_item_created'::character varying, 'inbox_item_reoccurred'::character varying, 'digest_weekly'::character varying])::text[]))),
    CONSTRAINT ck_nsub_severity_floor CHECK (((severity_floor)::text = ANY ((ARRAY['info'::character varying, 'warning'::character varying, 'critical'::character varying])::text[])))
);


--
-- Name: notifications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.notifications (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    user_id integer NOT NULL,
    notification_type character varying(50) NOT NULL,
    title character varying(500) NOT NULL,
    body text,
    metadata json,
    is_read boolean DEFAULT false NOT NULL,
    read_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone
);


--
-- Name: oauth_app_clients; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.oauth_app_clients (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    app_type character varying(50) NOT NULL,
    idp_id character varying(255) NOT NULL,
    client_id character varying(500) NOT NULL,
    encrypted_client_secret text,
    redirect_uri text NOT NULL,
    scopes json NOT NULL,
    client_type character varying(50) NOT NULL,
    supports_pkce boolean NOT NULL,
    allowed_grant_types json NOT NULL,
    description text,
    registered_at timestamp with time zone DEFAULT now() NOT NULL,
    registered_by character varying(50),
    last_used timestamp with time zone,
    is_active boolean DEFAULT true NOT NULL,
    auto_registered boolean DEFAULT false NOT NULL,
    registration_client_uri character varying(500),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    registration_access_token_sha256 character varying(64),
    registration_metadata json,
    token_audience text,
    CONSTRAINT ck_oauth_app_clients_redirect_uri CHECK (((redirect_uri !~ '[#[:space:]]'::text) AND ((redirect_uri ~ '^https?://[^/?]+'::text) OR (redirect_uri ~ '^[a-z][a-z0-9+-]*(\.[a-z0-9][a-z0-9+-]*)+:/([^/]|$)'::text))))
);


--
-- Name: oauth_cimd_clients; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.oauth_cimd_clients (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    idp_id character varying(255) NOT NULL,
    cimd_url character varying(2048) NOT NULL,
    idp_client_id character varying(512) NOT NULL,
    idp_client_secret_encrypted text,
    doc json,
    doc_fetched_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: oauth_facade_clients; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.oauth_facade_clients (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    idp_id character varying(255) NOT NULL,
    client_id character varying(512) NOT NULL,
    redirect_uris json NOT NULL,
    token_endpoint_auth_method character varying(64) NOT NULL,
    client_name character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: oauth_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.oauth_tokens (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    gateway_user_id character varying(255),
    idp_user_id character varying(255) NOT NULL,
    mcp_server_id character varying(255) NOT NULL,
    idp_id character varying(255) NOT NULL,
    client_id character varying(500),
    encrypted_client_secret text,
    encrypted_access_token text,
    encrypted_refresh_token text,
    token_type character varying(50) NOT NULL,
    expires_at timestamp without time zone NOT NULL,
    scopes text,
    issuer character varying(500),
    revoked boolean,
    revoked_at timestamp with time zone,
    created_at timestamp without time zone DEFAULT now() NOT NULL,
    last_refreshed_at timestamp without time zone,
    refresh_count integer NOT NULL,
    last_actor_agent_id character varying(255),
    last_used_by_agent_at timestamp with time zone,
    updated_at timestamp without time zone DEFAULT now() NOT NULL,
    credential_generation uuid DEFAULT gen_random_uuid() NOT NULL
);


--
-- Name: oauth_tokens_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.oauth_tokens_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: oauth_tokens_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.oauth_tokens_id_seq OWNED BY public.oauth_tokens.id;


--
-- Name: observed_agent_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.observed_agent_events (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    event_id character varying(255) NOT NULL,
    collector_id character varying(255),
    device_id character varying(128),
    device_name character varying(255),
    client character varying(64) NOT NULL,
    session_id character varying(255),
    tool_name character varying(255) NOT NULL,
    tool_kind character varying(16) DEFAULT 'builtin'::character varying NOT NULL,
    mcp_server character varying(255),
    phase character varying(8) NOT NULL,
    decision character varying(16),
    occurred_at timestamp with time zone NOT NULL,
    duration_ms integer,
    exit_status integer,
    project character varying(255),
    source character varying(32) DEFAULT 'endpoint'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: outbound_allowed_addresses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.outbound_allowed_addresses (
    id character varying(36) NOT NULL,
    address character varying(255) NOT NULL,
    reason character varying(500) NOT NULL,
    added_by character varying(255) NOT NULL,
    added_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone,
    CONSTRAINT ck_outbound_allowed_addresses_said CHECK (((length((address)::text) > 0) AND (length((reason)::text) > 0)))
);


--
-- Name: platform_measurement_changes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.platform_measurement_changes (
    id character varying(64) NOT NULL,
    metric_keys jsonb NOT NULL,
    bases jsonb NOT NULL,
    reason text NOT NULL,
    introduced_in_version character varying(32) NOT NULL,
    platform_version character varying(64),
    applied_at timestamp with time zone DEFAULT now() NOT NULL,
    epochs_written integer DEFAULT 0 NOT NULL
);


--
-- Name: platform_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.platform_settings (
    id character varying(32) NOT NULL,
    global_key_allowed_target_tenants json,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by character varying(255),
    system_admin_second_factor_required boolean
);


--
-- Name: policy_bundle_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.policy_bundle_versions (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    bundle_id character varying(255) NOT NULL,
    version integer NOT NULL,
    documents json NOT NULL,
    documents_digest character varying(80) NOT NULL,
    plan_digest character varying(80) NOT NULL,
    action character varying(16) NOT NULL,
    rollback_of integer,
    summary json NOT NULL,
    message text,
    source character varying(16) NOT NULL,
    source_ref character varying(500),
    applied_at timestamp with time zone NOT NULL,
    applied_by character varying(255) NOT NULL,
    channel character varying(32),
    CONSTRAINT ck_policy_bundle_versions_action CHECK (((action)::text = ANY ((ARRAY['apply'::character varying, 'rollback'::character varying])::text[]))),
    CONSTRAINT ck_policy_bundle_versions_rollback_of CHECK ((((action)::text = 'rollback'::text) = (rollback_of IS NOT NULL))),
    CONSTRAINT ck_policy_bundle_versions_source CHECK (((source)::text = ANY ((ARRAY['api'::character varying, 'ci_cd'::character varying, 'admin_ui'::character varying, 'cli'::character varying])::text[]))),
    CONSTRAINT ck_policy_bundle_versions_version CHECK ((version >= 1))
);


--
-- Name: policy_bundles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.policy_bundles (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(63) NOT NULL,
    description text,
    labels json,
    scope_group_id character varying(255),
    active_version integer,
    latest_version integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_policy_bundles_active_version CHECK (((active_version IS NULL) OR ((active_version >= 1) AND (active_version <= latest_version)))),
    CONSTRAINT ck_policy_bundles_latest_version CHECK ((latest_version >= 0))
);


--
-- Name: policy_templates; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.policy_templates (
    id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    category character varying(100) NOT NULL,
    tags json,
    is_system boolean NOT NULL,
    tenant_id character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    documents json NOT NULL,
    CONSTRAINT ck_policy_templates_category CHECK (((category)::text = ANY ((ARRAY['compliance'::character varying, 'security'::character varying, 'cost'::character varying, 'development'::character varying])::text[])))
);


--
-- Name: portal_email_outbox; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.portal_email_outbox (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    kind character varying(32) NOT NULL,
    to_email character varying(255) NOT NULL,
    sealed_token text,
    token_expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    sent_at timestamp with time zone,
    failed_at timestamp with time zone,
    last_error text,
    CONSTRAINT ck_portal_email_outbox_kind CHECK (((kind)::text = ANY ((ARRAY['verify_email'::character varying, 'account_exists'::character varying])::text[]))),
    CONSTRAINT ck_portal_email_outbox_link_expiry CHECK ((((kind)::text = 'verify_email'::text) = (token_expires_at IS NOT NULL))),
    CONSTRAINT ck_portal_email_outbox_token_cleared CHECK (((sealed_token IS NULL) OR ((sent_at IS NULL) AND (failed_at IS NULL)))),
    CONSTRAINT ck_portal_email_outbox_token_only_for_links CHECK ((((kind)::text = 'verify_email'::text) OR (sealed_token IS NULL)))
);


--
-- Name: portal_signup_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.portal_signup_tokens (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    purpose character varying(16) NOT NULL,
    token_sha256 character varying(64) NOT NULL,
    email character varying(255) NOT NULL,
    invited_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    revoked_at timestamp with time zone,
    end_user_id integer,
    grants jsonb DEFAULT '[]'::jsonb NOT NULL,
    CONSTRAINT ck_portal_signup_tokens_expiry CHECK ((expires_at > created_at)),
    CONSTRAINT ck_portal_signup_tokens_grants CHECK (((jsonb_typeof(grants) = 'array'::text) AND (((purpose)::text = 'invite'::text) OR (jsonb_array_length(grants) = 0)))),
    CONSTRAINT ck_portal_signup_tokens_invited_by CHECK ((((purpose)::text = 'invite'::text) = (invited_by IS NOT NULL))),
    CONSTRAINT ck_portal_signup_tokens_purpose CHECK (((purpose)::text = ANY ((ARRAY['verify_email'::character varying, 'invite'::character varying])::text[]))),
    CONSTRAINT ck_portal_signup_tokens_sha256 CHECK (((token_sha256)::text ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: private_network_addresses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.private_network_addresses (
    tenant_id character varying(255) NOT NULL,
    id character varying(32) NOT NULL,
    network_id character varying(32),
    address character varying(255) NOT NULL,
    ports integer[] NOT NULL,
    state character varying(20) DEFAULT 'open'::character varying NOT NULL,
    note character varying(500),
    changed_at timestamp with time zone NOT NULL,
    changed_by character varying(255) NOT NULL,
    CONSTRAINT ck_private_network_addresses_network CHECK (((network_id IS NOT NULL) OR ((state)::text = 'closed'::text))),
    CONSTRAINT ck_private_network_addresses_state CHECK (((state)::text = ANY ((ARRAY['open'::character varying, 'closed'::character varying])::text[])))
);


--
-- Name: private_networks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.private_networks (
    tenant_id character varying(255) NOT NULL,
    id character varying(32) NOT NULL,
    name character varying(100) NOT NULL,
    way character varying(20) DEFAULT 'bridge'::character varying NOT NULL,
    state character varying(20) DEFAULT 'active'::character varying NOT NULL,
    ca_certificates text,
    second_person boolean DEFAULT false NOT NULL,
    renew_within_days integer DEFAULT 30 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    created_by character varying(255) NOT NULL,
    CONSTRAINT ck_private_networks_name CHECK ((length((name)::text) > 0)),
    CONSTRAINT ck_private_networks_renew CHECK (((renew_within_days >= 1) AND (renew_within_days <= 90))),
    CONSTRAINT ck_private_networks_state CHECK (((state)::text = ANY ((ARRAY['active'::character varying, 'deleting'::character varying])::text[]))),
    CONSTRAINT ck_private_networks_way CHECK (((way)::text = ANY ((ARRAY['bridge'::character varying, 'private_link'::character varying])::text[])))
);


--
-- Name: prompt_cache_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.prompt_cache_policies (
    id character varying(50) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    enabled boolean DEFAULT true NOT NULL,
    strategy character varying(40) DEFAULT 'tools_and_system'::character varying NOT NULL,
    ttl_seconds integer DEFAULT 300 NOT NULL,
    min_request_tokens integer DEFAULT 1024 NOT NULL,
    sticky_routing boolean DEFAULT true NOT NULL,
    volatile_patterns json DEFAULT '[]'::json NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: proxy_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.proxy_logs (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    proxy_type character varying(20) NOT NULL,
    proxy_subtype character varying(50),
    skill_id character varying(255),
    skill_execution_id character varying(255),
    correlation_id character varying(255),
    parent_request_id character varying(255),
    request_id character varying(255),
    trace_root_kind character varying(32),
    trace_continuity character varying(32),
    source character varying(16) DEFAULT 'gateway'::character varying NOT NULL,
    record_id character varying(64),
    run_end_state character varying(24),
    outcome_id character varying(128),
    region_routed_to character varying(32),
    residency_class character varying(32),
    compliance_tags jsonb,
    guardrail_blocked boolean DEFAULT false NOT NULL,
    argument_policy_denied boolean DEFAULT false NOT NULL,
    pii_detected boolean DEFAULT false NOT NULL,
    is_auth_event boolean DEFAULT false NOT NULL,
    gateway_user_id character varying(255),
    gateway_user_username character varying(255),
    idp_user_id character varying(255),
    idp_user_username character varying(255),
    idp_user_email character varying(255),
    end_user_session_id character varying(255) NOT NULL,
    resource_group_id character varying(255),
    api_key_id character varying(255),
    api_key_name character varying(255),
    client_ip character varying(45),
    user_agent text,
    server_id character varying(255),
    idp_server_id character varying(255),
    http_method character varying(10) NOT NULL,
    endpoint text NOT NULL,
    target_url text,
    request_size_bytes integer,
    request_headers text,
    request_body_preview text,
    http_status_code integer,
    response_size_bytes integer,
    response_headers text,
    response_body_preview text,
    success boolean NOT NULL,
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
    created_at timestamp with time zone DEFAULT now() NOT NULL,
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


--
-- Name: proxy_metrics; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.proxy_metrics (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    "timestamp" timestamp with time zone NOT NULL,
    proxy_type character varying(20) NOT NULL,
    source character varying(40) DEFAULT 'gateway'::character varying NOT NULL,
    request_id character varying(255) NOT NULL,
    correlation_id character varying(255),
    end_user_type character varying(20) NOT NULL,
    end_user_username character varying(255),
    gateway_user_id character varying(255),
    gateway_username character varying(255),
    client_ip character varying(45),
    user_agent_hash character varying(64),
    server_id character varying(255),
    virtual_server_id character varying(255),
    server_url text,
    http_method character varying(10) NOT NULL,
    endpoint text,
    endpoint_category character varying(50),
    total_duration_ms double precision NOT NULL,
    connect_time_ms double precision,
    handshake_time_ms double precision,
    processing_time_ms double precision,
    response_time_ms double precision,
    request_size_bytes integer,
    response_size_bytes integer,
    request_headers_count integer,
    response_headers_count integer,
    http_status_code integer,
    success boolean NOT NULL,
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
    request_hour integer NOT NULL,
    request_day_of_week integer NOT NULL,
    timezone_offset integer
);


--
-- Name: resource_group_agent_cards; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_agent_cards (
    id character varying(255) NOT NULL,
    resource_group_id character varying(255) NOT NULL,
    agent_card_id character varying(255) NOT NULL,
    limits json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255)
);


--
-- Name: resource_group_agent_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_agent_members (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    agent_id character varying(255) NOT NULL,
    group_id character varying(255) NOT NULL,
    role character varying(50),
    added_by character varying(255),
    joined_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: resource_group_agent_members_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.resource_group_agent_members_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: resource_group_agent_members_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.resource_group_agent_members_id_seq OWNED BY public.resource_group_agent_members.id;


--
-- Name: resource_group_agent_skills; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_agent_skills (
    id character varying(255) NOT NULL,
    resource_group_id character varying(255) NOT NULL,
    agent_skill_id character varying(255) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    created_by character varying(255),
    limits json,
    governance json,
    version_pinned boolean DEFAULT false NOT NULL,
    pinned_skill_name character varying(255),
    CONSTRAINT ck_rgas_pinned_name CHECK ((version_pinned = (pinned_skill_name IS NOT NULL)))
);


--
-- Name: resource_group_argument_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_argument_policies (
    resource_group_id character varying(255) NOT NULL,
    argument_policy_id character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: resource_group_cache_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_cache_configs (
    resource_group_id character varying(255) NOT NULL,
    cache_config_id character varying(255) NOT NULL
);


--
-- Name: resource_group_deployment_machines; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_deployment_machines (
    id character varying(255) NOT NULL,
    resource_group_id character varying(255) NOT NULL,
    machine_id character varying(100) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    created_by character varying(255)
);


--
-- Name: resource_group_end_user_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_end_user_groups (
    resource_group_id character varying(255) NOT NULL,
    end_user_group_id character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255)
);


--
-- Name: resource_group_guardrails; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_guardrails (
    resource_group_id character varying(255) NOT NULL,
    guardrail_config_id character varying(255) NOT NULL
);


--
-- Name: resource_group_kb_collections; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_kb_collections (
    resource_group_id character varying(255) NOT NULL,
    kb_collection_id character varying(255) NOT NULL
);


--
-- Name: resource_group_kb_connectors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_kb_connectors (
    resource_group_id character varying(255) NOT NULL,
    kb_connector_id character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: resource_group_llm_governance; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_llm_governance (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    resource_group_id character varying(255) NOT NULL,
    llm_model_id character varying(255) NOT NULL,
    governance json NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    created_by character varying(255)
);


--
-- Name: resource_group_llm_models; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_llm_models (
    id character varying(255) NOT NULL,
    resource_group_id character varying(255) NOT NULL,
    llm_model_id character varying(255) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    created_by character varying(255),
    limits json,
    portal_visible boolean DEFAULT true NOT NULL,
    auto_bound boolean DEFAULT false NOT NULL,
    bound_via_routing_group_id character varying(100),
    CONSTRAINT ck_rg_llm_models_derived CHECK (((bound_via_routing_group_id IS NULL) OR ((auto_bound = false) AND (portal_visible = false))))
);


--
-- Name: resource_group_mcp_capabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_mcp_capabilities (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    resource_group_id character varying(255) NOT NULL,
    server_config_id character varying(255) NOT NULL,
    capability_type character varying(50) NOT NULL,
    capability_name character varying(500) NOT NULL,
    access character varying(20) NOT NULL,
    approval_timeout_seconds integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    created_by character varying(255)
);


--
-- Name: resource_group_memberships; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_memberships (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    user_id integer NOT NULL,
    group_id character varying(255) NOT NULL,
    role character varying(50),
    added_by character varying(50),
    joined_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: resource_group_memberships_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.resource_group_memberships_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: resource_group_memberships_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.resource_group_memberships_id_seq OWNED BY public.resource_group_memberships.id;


--
-- Name: resource_group_prompt_cache_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_prompt_cache_policies (
    id integer NOT NULL,
    resource_group_id character varying(50) NOT NULL,
    prompt_cache_policy_id character varying(50) NOT NULL,
    model_id character varying(50)
);


--
-- Name: resource_group_prompt_cache_policies_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.resource_group_prompt_cache_policies_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: resource_group_prompt_cache_policies_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.resource_group_prompt_cache_policies_id_seq OWNED BY public.resource_group_prompt_cache_policies.id;


--
-- Name: resource_group_semantic_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_semantic_policies (
    resource_group_id character varying(255) NOT NULL,
    semantic_policy_id character varying(255) NOT NULL
);


--
-- Name: resource_group_server_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_group_server_configs (
    id character varying(255) NOT NULL,
    resource_group_id character varying(255) NOT NULL,
    server_config_id character varying(255) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    created_by character varying(255),
    limits json
);


--
-- Name: resource_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_groups (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    parent_group_id character varying(255),
    hierarchy_level integer NOT NULL,
    hierarchy_path character varying(1000),
    inherit_from_parent boolean NOT NULL,
    name character varying(255) NOT NULL,
    display_name character varying(255),
    description text,
    icon character varying(100),
    color character varying(50),
    group_type public.grouptype,
    system_kind character varying(24),
    baseline_opt_out boolean DEFAULT false NOT NULL,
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
    enforce_accepted_callers boolean DEFAULT false NOT NULL,
    lifecycle_stage character varying(32),
    rollup_exclusion jsonb,
    successor_system_id character varying(255),
    no_successor_declared boolean,
    is_active boolean NOT NULL,
    is_system boolean NOT NULL,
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
    phi_resource boolean DEFAULT false NOT NULL,
    sensitive_data boolean DEFAULT false NOT NULL,
    source character varying(16) DEFAULT 'manual'::character varying NOT NULL,
    source_external_id character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    version character varying(50) DEFAULT '1.0'::character varying NOT NULL,
    identity_policy jsonb,
    run_continuity character varying(32) DEFAULT 'optional'::character varying NOT NULL,
    approval_reminder_percent smallint,
    approval_escalation_percent smallint,
    delegate_basis_health boolean DEFAULT false NOT NULL,
    a2a_pending_timeout_seconds integer,
    enforce_declared_skills boolean DEFAULT false NOT NULL,
    skill_activation character varying(16) DEFAULT 'optional'::character varying NOT NULL,
    skill_activation_ttl_secs integer DEFAULT 1800 NOT NULL,
    paused_by_plan boolean,
    plan_keep_order integer,
    CONSTRAINT ck_resource_groups_a2a_pending_timeout CHECK (((a2a_pending_timeout_seconds IS NULL) OR ((a2a_pending_timeout_seconds >= 60) AND (a2a_pending_timeout_seconds <= 86400)))),
    CONSTRAINT ck_resource_groups_ai_system_lifecycle_stage CHECK (((group_type IS NULL) OR (group_type <> 'AI_SYSTEM'::public.grouptype) OR (lifecycle_stage IS NOT NULL))),
    CONSTRAINT ck_resource_groups_approval_escalation CHECK (((approval_escalation_percent IS NULL) OR ((approval_escalation_percent >= 0) AND (approval_escalation_percent <= 99)))),
    CONSTRAINT ck_resource_groups_approval_escalation_after_reminder CHECK (((approval_reminder_percent IS NULL) OR (approval_escalation_percent IS NULL) OR (approval_reminder_percent = 0) OR (approval_escalation_percent = 0) OR (approval_escalation_percent > approval_reminder_percent))),
    CONSTRAINT ck_resource_groups_approval_reminder CHECK (((approval_reminder_percent IS NULL) OR ((approval_reminder_percent >= 0) AND (approval_reminder_percent <= 99)))),
    CONSTRAINT ck_resource_groups_approval_window CHECK (((approval_window_seconds IS NULL) OR ((approval_window_seconds >= 60) AND (approval_window_seconds <= 604800)))),
    CONSTRAINT ck_resource_groups_run_continuity CHECK (((run_continuity)::text = ANY ((ARRAY['optional'::character varying, 'required_for_protected'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_resource_groups_skill_activation CHECK (((skill_activation)::text = ANY ((ARRAY['optional'::character varying, 'required'::character varying])::text[]))),
    CONSTRAINT ck_resource_groups_skill_activation_needs_continuity CHECK ((((skill_activation)::text <> 'required'::text) OR ((run_continuity)::text = 'required'::text))),
    CONSTRAINT ck_resource_groups_skill_activation_ttl_secs CHECK (((skill_activation_ttl_secs >= 60) AND (skill_activation_ttl_secs <= 86400)))
);


--
-- Name: router_cache_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.router_cache_configs (
    tenant_id character varying(64) NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    ttl_secs integer DEFAULT 300 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT router_cache_configs_ttl_range CHECK (((ttl_secs >= 0) AND (ttl_secs <= 86400)))
);


--
-- Name: run_event_facts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.run_event_facts (
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    seq integer NOT NULL,
    proxy_log_id character varying(255) NOT NULL,
    decided_at timestamp with time zone NOT NULL,
    durability character varying(8) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    action character varying(512) NOT NULL,
    decision character varying(16) NOT NULL,
    phase character varying(16) NOT NULL,
    provenance character varying(24) NOT NULL,
    occurred_at timestamp with time zone NOT NULL,
    inputs jsonb,
    facts jsonb,
    facts_state character varying(16) NOT NULL,
    inputs_hmac_kid character varying(48),
    facts_hmac_kid character varying(48),
    final_reason character varying(32),
    activation_ids text[] DEFAULT '{}'::text[] NOT NULL,
    CONSTRAINT ck_run_event_facts_decision CHECK (((decision)::text = ANY ((ARRAY['allowed'::character varying, 'refused'::character varying, 'held'::character varying])::text[]))),
    CONSTRAINT ck_run_event_facts_delegate CHECK ((((provenance)::text <> 'delegate_reported'::text) OR COALESCE((((action)::text ~ '^a2a:.+$'::text) AND ((decision)::text = 'allowed'::text) AND (inputs IS NULL) AND (inputs_hmac_kid IS NULL) AND (facts_hmac_kid IS NULL) AND ((facts IS NULL) OR ((jsonb_typeof((facts -> 'dependency_id'::text)) = 'string'::text) AND ((length((facts ->> 'dependency_id'::text)) >= 1) AND (length((facts ->> 'dependency_id'::text)) <= 255)) AND (jsonb_typeof((facts -> 'delegate_system_id'::text)) = 'string'::text) AND ((length((facts ->> 'delegate_system_id'::text)) >= 1) AND (length((facts ->> 'delegate_system_id'::text)) <= 255)) AND ((facts - ARRAY['dependency_id'::text, 'delegate_system_id'::text, 'outcome_id'::text, 'outcome_conformance'::text, 'basis_conformance'::text, 'records'::text, 'as_of'::text, 'ruleset'::text, 'expires'::text]) = '{}'::jsonb) AND
CASE
    WHEN ((facts_state)::text = 'none'::text) THEN ((facts - ARRAY['dependency_id'::text, 'delegate_system_id'::text]) = '{}'::jsonb)
    ELSE ((jsonb_typeof((facts -> 'outcome_id'::text)) = 'string'::text) AND ((length((facts ->> 'outcome_id'::text)) >= 1) AND (length((facts ->> 'outcome_id'::text)) <= 128)) AND (jsonb_typeof((facts -> 'outcome_conformance'::text)) = 'string'::text) AND ((facts ->> 'outcome_conformance'::text) = ANY (ARRAY['declared'::text, 'undeclared'::text])) AND ((facts ? 'basis_conformance'::text) = ((facts ->> 'outcome_conformance'::text) = 'declared'::text)) AND ((NOT (facts ? 'basis_conformance'::text)) OR ((jsonb_typeof((facts -> 'basis_conformance'::text)) = 'string'::text) AND ((facts ->> 'basis_conformance'::text) = ANY (ARRAY['none'::text, 'ok'::text, 'capped'::text, 'missing'::text, 'invalid'::text])))) AND ((NOT (facts ? 'records'::text)) OR ((jsonb_typeof((facts -> 'records'::text)) = 'array'::text) AND ((facts ->> 'basis_conformance'::text) IS DISTINCT FROM 'invalid'::text))) AND ((NOT (facts ? 'ruleset'::text)) OR ((jsonb_typeof((facts -> 'ruleset'::text)) = 'string'::text) AND ((facts ->> 'ruleset'::text) ~ '^[A-Za-z0-9._:-]{1,64}@[A-Za-z0-9._:+-]{1,64}$'::text))) AND ((NOT (facts ? 'as_of'::text)) OR (jsonb_typeof((facts -> 'as_of'::text)) = 'object'::text)) AND ((NOT (facts ? 'expires'::text)) OR (jsonb_typeof((facts -> 'expires'::text)) = 'object'::text)))
END))), false))),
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


--
-- Name: run_fact_extractors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.run_fact_extractors (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    group_id character varying(255) NOT NULL,
    action character varying(512) NOT NULL,
    phase character varying(16) NOT NULL,
    facts jsonb NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    name character varying(64) NOT NULL,
    CONSTRAINT ck_run_fact_extractors_action CHECK (((action)::text ~ '^(mcp:[^/]+/.+|skill:.+|a2a:.+|host:.+)$'::text)),
    CONSTRAINT ck_run_fact_extractors_facts CHECK (((jsonb_typeof(facts) = 'array'::text) AND ((jsonb_array_length(facts) >= 1) AND (jsonb_array_length(facts) <= 16)))),
    CONSTRAINT ck_run_fact_extractors_name CHECK (((name)::text ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'::text)),
    CONSTRAINT ck_run_fact_extractors_phase CHECK (((phase)::text = ANY ((ARRAY['response'::character varying, 'error'::character varying])::text[]))),
    CONSTRAINT ck_run_fact_extractors_version CHECK ((version >= 1))
);


--
-- Name: run_interventions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.run_interventions (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    action character varying(16) DEFAULT 'abort'::character varying NOT NULL,
    reason text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    first_blocked_at timestamp with time zone,
    steps_blocked integer DEFAULT 0 NOT NULL,
    status character varying(16) DEFAULT 'requested'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    hold_principal boolean DEFAULT false NOT NULL,
    held_principal_ref character varying(512),
    principal_restored_at timestamp with time zone,
    principal_restored_by character varying(255),
    CONSTRAINT ck_run_interventions_hold_principal CHECK (((hold_principal = (held_principal_ref IS NOT NULL)) AND ((principal_restored_at IS NULL) OR hold_principal) AND ((principal_restored_at IS NULL) = (principal_restored_by IS NULL))))
);


--
-- Name: run_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.run_policies (
    tenant_id character varying(255) NOT NULL,
    group_id character varying(255) NOT NULL,
    id character varying(64) NOT NULL,
    kind character varying(24) NOT NULL,
    definition jsonb NOT NULL,
    effect character varying(24) NOT NULL,
    mode character varying(8) DEFAULT 'audit'::character varying NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255),
    CONSTRAINT ck_run_policies_definition CHECK ((jsonb_typeof(definition) = 'object'::text)),
    CONSTRAINT ck_run_policies_effect CHECK (((effect)::text = ANY ((ARRAY['deny'::character varying, 'approval_required'::character varying, 'warn'::character varying])::text[]))),
    CONSTRAINT ck_run_policies_id CHECK (((id)::text ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'::text)),
    CONSTRAINT ck_run_policies_kind CHECK (((kind)::text = ANY ((ARRAY['requires'::character varying, 'forbids_after'::character varying, 'at_most'::character varying, 'sum_at_most'::character varying, 'exclusive'::character varying, 'once_per'::character varying, 'consumes'::character varying, 'confines'::character varying])::text[]))),
    CONSTRAINT ck_run_policies_mode CHECK (((mode)::text = ANY ((ARRAY['audit'::character varying, 'enforce'::character varying])::text[]))),
    CONSTRAINT ck_run_policies_version CHECK ((version >= 1))
);


--
-- Name: run_policy_decisions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.run_policy_decisions (
    tenant_id character varying(255) NOT NULL,
    root_task_id character varying(255) NOT NULL,
    seq integer NOT NULL,
    proxy_log_id character varying(255) NOT NULL,
    ai_system_id character varying(255) NOT NULL,
    policy_id character varying(64) NOT NULL,
    policy_version integer NOT NULL,
    kind character varying(24) NOT NULL,
    verdict character varying(24) NOT NULL,
    mode character varying(8) NOT NULL,
    reason character varying(32),
    relied_on_seqs integer[] NOT NULL,
    correlation_ref character varying(512),
    decided_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_run_policy_decisions_kind CHECK (((kind)::text = ANY ((ARRAY['requires'::character varying, 'forbids_after'::character varying, 'at_most'::character varying, 'sum_at_most'::character varying, 'exclusive'::character varying, 'once_per'::character varying, 'consumes'::character varying, 'confines'::character varying])::text[]))),
    CONSTRAINT ck_run_policy_decisions_mode CHECK (((mode)::text = ANY ((ARRAY['audit'::character varying, 'enforce'::character varying])::text[]))),
    CONSTRAINT ck_run_policy_decisions_policy_id CHECK (((policy_id)::text ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'::text)),
    CONSTRAINT ck_run_policy_decisions_policy_version CHECK ((policy_version >= 1)),
    CONSTRAINT ck_run_policy_decisions_reason CHECK (((reason IS NULL) OR ((reason)::text ~ '^[a-z_]{1,32}$'::text))),
    CONSTRAINT ck_run_policy_decisions_relied CHECK (((cardinality(relied_on_seqs) <= 64) AND (1 <= ALL (relied_on_seqs)) AND (100000 >= ALL (relied_on_seqs)))),
    CONSTRAINT ck_run_policy_decisions_seq CHECK (((seq >= 1) AND (seq <= 100000))),
    CONSTRAINT ck_run_policy_decisions_verdict CHECK (((verdict)::text = ANY ((ARRAY['pass'::character varying, 'deny'::character varying, 'approval_required'::character varying, 'warn'::character varying])::text[])))
);


--
-- Name: run_policy_named_actions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.run_policy_named_actions (
    tenant_id character varying(255) NOT NULL,
    group_id character varying(255) NOT NULL,
    pattern character varying(512) NOT NULL,
    named_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_run_policy_named_actions_pattern CHECK (((length((pattern)::text) >= 1) AND (length((pattern)::text) <= 512)))
);


--
-- Name: runtime_log_levels; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.runtime_log_levels (
    module character varying(255) NOT NULL,
    level character varying(16) NOT NULL,
    set_by character varying(255),
    set_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_runtime_log_levels_level CHECK (((level)::text = ANY ((ARRAY['trace'::character varying, 'debug'::character varying, 'info'::character varying, 'warn'::character varying, 'error'::character varying])::text[])))
);


--
-- Name: saved_log_views; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.saved_log_views (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    scope character varying(32) NOT NULL,
    owner_admin_id character varying(255),
    name character varying(255) NOT NULL,
    description text,
    filters jsonb NOT NULL,
    is_shared boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_saved_log_views_scope CHECK (((scope)::text = ANY ((ARRAY['proxy_logs'::character varying, 'admin_audit_logs'::character varying])::text[])))
);


--
-- Name: scheduler_runtime_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scheduler_runtime_state (
    scheduler_name character varying(64) NOT NULL,
    paused boolean DEFAULT false NOT NULL,
    paused_at timestamp with time zone,
    paused_by character varying(255),
    pause_reason text,
    resumed_at timestamp with time zone,
    resumed_by character varying(255),
    last_beacon_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: schema_version; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.schema_version (
    id integer NOT NULL,
    schema_version character varying(50) NOT NULL,
    app_version character varying(50) NOT NULL,
    schema_created_at timestamp with time zone DEFAULT now() NOT NULL,
    app_started_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: search_provider_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.search_provider_configs (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    provider character varying(50) NOT NULL,
    enabled boolean NOT NULL,
    api_key_encrypted text,
    google_cx_id character varying(255),
    searxng_base_url character varying(500),
    max_results_per_query integer NOT NULL,
    safe_search boolean NOT NULL,
    daily_query_limit integer,
    allowed_domains json,
    blocked_domains json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: search_provider_configs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.search_provider_configs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: search_provider_configs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.search_provider_configs_id_seq OWNED BY public.search_provider_configs.id;


--
-- Name: semantic_cache_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.semantic_cache_configs (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description character varying(1024),
    enabled boolean,
    exact_match_enabled boolean,
    cache_key_mode character varying(20) DEFAULT 'last_user_turn'::character varying NOT NULL,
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
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now(),
    created_by character varying(255)
);


--
-- Name: semantic_cache_tool_rules; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.semantic_cache_tool_rules (
    id integer NOT NULL,
    cache_config_id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    server_config_id character varying(255),
    capability_type character varying(20),
    capability_name character varying(500),
    cacheable boolean NOT NULL,
    priority integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now()
);


--
-- Name: semantic_cache_tool_rules_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.semantic_cache_tool_rules_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: semantic_cache_tool_rules_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.semantic_cache_tool_rules_id_seq OWNED BY public.semantic_cache_tool_rules.id;


--
-- Name: semantic_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.semantic_policies (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    constraint_text text NOT NULL,
    action character varying(16) DEFAULT 'block'::character varying NOT NULL,
    mode character varying(16) DEFAULT 'shadow'::character varying NOT NULL,
    surfaces jsonb,
    judge_model_id character varying(255),
    fail_open boolean DEFAULT false NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: server_configs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.server_configs (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    mcp_server_id character varying(255),
    virtual_server_id character varying(255),
    oauth_client_id character varying(255),
    name character varying(255) NOT NULL,
    description text,
    priority integer NOT NULL,
    is_default boolean NOT NULL,
    enabled boolean NOT NULL,
    display_name character varying(255),
    display_description text,
    icon_url character varying(512),
    usage_count integer NOT NULL,
    last_used timestamp without time zone,
    created_at timestamp without time zone DEFAULT now() NOT NULL,
    updated_at timestamp without time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255)
);


--
-- Name: service_account_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.service_account_tokens (
    id character varying(36) NOT NULL,
    service_account_id character varying(50) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(100) NOT NULL,
    token_prefix character varying(16) NOT NULL,
    token_sha256 character varying(64) NOT NULL,
    permissions json,
    expires_at timestamp with time zone NOT NULL,
    created_by character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    last_used_ip character varying(45),
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    CONSTRAINT ck_service_account_tokens_expiry CHECK ((expires_at > created_at))
);


--
-- Name: service_accounts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.service_accounts (
    id character varying(50) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(100) NOT NULL,
    description text,
    permissions json NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_by character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone
);


--
-- Name: session_budget_resets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.session_budget_resets (
    tenant_id character varying(255) NOT NULL,
    session_id character varying(255) NOT NULL,
    reset_at timestamp with time zone DEFAULT now() NOT NULL,
    reset_by character varying(255),
    reason text
);


--
-- Name: sighting_gaps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sighting_gaps (
    id character varying(64) NOT NULL,
    tenant_id character varying(255),
    reason character varying(16) NOT NULL,
    window_from timestamp with time zone NOT NULL,
    window_to timestamp with time zone NOT NULL,
    dropped bigint DEFAULT 0 NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    rescanned_at timestamp with time zone,
    CONSTRAINT ck_sighting_gaps_reason CHECK (((reason)::text = ANY ((ARRAY['channel_full'::character varying, 'pending_full'::character varying, 'writer'::character varying, 'writer_exit'::character varying])::text[]))),
    CONSTRAINT ck_sighting_gaps_tenant CHECK (((tenant_id IS NULL) = ((reason)::text = 'writer'::text))),
    CONSTRAINT ck_sighting_gaps_window CHECK (((window_to >= window_from) AND (dropped >= 0)))
);


--
-- Name: skill_sources; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.skill_sources (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    repo_url character varying(1024) NOT NULL,
    git_ref character varying(255) DEFAULT 'main'::character varying NOT NULL,
    subpath character varying(512),
    enabled boolean DEFAULT true NOT NULL,
    sync_interval_seconds integer DEFAULT 3600 NOT NULL,
    auto_publish boolean DEFAULT false NOT NULL,
    status character varying(50) DEFAULT 'idle'::character varying NOT NULL,
    last_synced_at timestamp with time zone,
    last_attempted_at timestamp with time zone,
    last_commit_sha character varying(64),
    sync_error text,
    discovered_skill_count integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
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


--
-- Name: support_grants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.support_grants (
    id character varying(40) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    mode character varying(20) NOT NULL,
    area character varying(20) NOT NULL,
    note character varying(500),
    given_by character varying(50) NOT NULL,
    given_by_name character varying(255) NOT NULL,
    starts_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    ended_at timestamp with time zone,
    ended_by character varying(20),
    ended_by_name character varying(255),
    notices jsonb NOT NULL,
    try_at timestamp with time zone,
    claimed_until timestamp with time zone,
    CONSTRAINT ck_support_grants_area CHECK (((area)::text = ANY ((ARRAY['all'::character varying, 'logs'::character varying, 'configuration'::character varying])::text[]))),
    CONSTRAINT ck_support_grants_ended CHECK (((ended_at IS NULL) = (ended_by IS NULL))),
    CONSTRAINT ck_support_grants_ended_by CHECK (((ended_by IS NULL) OR ((ended_by)::text = ANY ((ARRAY['time'::character varying, 'customer'::character varying, 'brutor'::character varying, 'state'::character varying])::text[])))),
    CONSTRAINT ck_support_grants_mode CHECK (((mode)::text = ANY ((ARRAY['read'::character varying, 'read_and_change'::character varying])::text[]))),
    CONSTRAINT ck_support_grants_time CHECK ((ends_at > starts_at))
);


--
-- Name: system_admin_audit_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.system_admin_audit_logs (
    id character varying(50) NOT NULL,
    admin_id character varying(50),
    action character varying(100) NOT NULL,
    resource_type character varying(50),
    resource_id character varying(100),
    affected_tenant_id character varying(255),
    ip_address character varying(45),
    user_agent text,
    request_method character varying(10),
    request_path character varying(500),
    success boolean NOT NULL,
    details json,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    channel character varying(20) NOT NULL,
    client character varying(128),
    CONSTRAINT ck_system_admin_audit_logs_channel CHECK (((channel)::text = ANY ((ARRAY['api_token'::character varying, 'cli'::character varying, 'console'::character varying, 'service_account'::character varying, 'system'::character varying, 'unrecorded'::character varying])::text[]))),
    CONSTRAINT ck_system_admin_audit_logs_client CHECK (((client)::text ~ '^[A-Za-z0-9._:/;=()+,-]+( [A-Za-z0-9._:/;=()+,-]+)*$'::text))
);


--
-- Name: system_admin_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.system_admin_sessions (
    id character varying(50) NOT NULL,
    admin_id character varying(50) NOT NULL,
    token_hash character varying(255) NOT NULL,
    ip_address character varying(45),
    user_agent text,
    risk_score double precision NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    last_activity timestamp with time zone DEFAULT now() NOT NULL,
    is_active boolean NOT NULL,
    deactivated_at timestamp with time zone,
    deactivation_reason character varying(100),
    kind character varying(16) DEFAULT 'console'::character varying NOT NULL,
    scope json,
    client character varying(128),
    host_label character varying(128),
    second_factor character varying(16),
    CONSTRAINT ck_system_admin_sessions_kind CHECK (((kind)::text = ANY ((ARRAY['cli'::character varying, 'console'::character varying])::text[])))
);


--
-- Name: system_admins; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.system_admins (
    id character varying(50) NOT NULL,
    username character varying(100) NOT NULL,
    email character varying(255) NOT NULL,
    password_hash character varying(255) NOT NULL,
    full_name character varying(200),
    is_active boolean NOT NULL,
    failed_login_attempts integer NOT NULL,
    permissions json NOT NULL,
    last_login timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(50),
    totp_secret text,
    totp_enabled boolean DEFAULT false NOT NULL,
    totp_verified_at timestamp with time zone,
    totp_last_step bigint
);


--
-- Name: system_alerts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.system_alerts (
    id character varying(64) NOT NULL,
    tenant_id character varying(255),
    severity character varying(16) NOT NULL,
    category character varying(32) NOT NULL,
    source character varying(255) NOT NULL,
    resource_type character varying(32),
    resource_id character varying(255),
    resource_name character varying(255),
    error_code character varying(64),
    title character varying(255) NOT NULL,
    message text NOT NULL,
    context jsonb,
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    occurrence_count integer DEFAULT 1 NOT NULL,
    acknowledged_at timestamp with time zone,
    acknowledged_by character varying(255),
    resolved_at timestamp with time zone,
    resolved_by character varying(255),
    resolution_note text,
    dedup_key character varying(512) NOT NULL,
    CONSTRAINT ck_system_alerts_category CHECK (((category)::text = ANY ((ARRAY['downstream_provider'::character varying, 'downstream_idp'::character varying, 'downstream_cache'::character varying, 'downstream_vector_db'::character varying, 'resource_health'::character varying, 'infrastructure_threshold'::character varying, 'internal_error'::character varying, 'ai_system_liveness'::character varying, 'ai_system_behaviour'::character varying, 'ai_system_cost'::character varying, 'ai_system_dependency'::character varying])::text[]))),
    CONSTRAINT ck_system_alerts_severity CHECK (((severity)::text = ANY ((ARRAY['critical'::character varying, 'high'::character varying, 'medium'::character varying, 'low'::character varying])::text[]))),
    CONSTRAINT ck_system_alerts_status CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'acknowledged'::character varying, 'resolved'::character varying])::text[])))
);


--
-- Name: system_operation_log; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.system_operation_log (
    id character varying(64) NOT NULL,
    tenant_id character varying(255),
    actor_admin_id character varying(255) NOT NULL,
    actor_type character varying(32) NOT NULL,
    action character varying(64) NOT NULL,
    scope_kind character varying(32),
    scope_id character varying(255),
    payload jsonb,
    before_state jsonb,
    after_state jsonb,
    ip inet,
    user_agent text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_system_operation_log_actor_type CHECK (((actor_type)::text = ANY ((ARRAY['system_admin'::character varying, 'tenant_admin'::character varying, 'system'::character varying])::text[])))
);


--
-- Name: tenant_a2a_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_a2a_settings (
    tenant_id character varying(255) NOT NULL,
    require_signed_cards boolean DEFAULT false NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by character varying(255)
);


--
-- Name: tenant_addresses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_addresses (
    name character varying(40) NOT NULL,
    customer_id character varying(40) NOT NULL,
    tenant_id character varying(255),
    role character varying(20) NOT NULL,
    fold character varying(40) NOT NULL,
    fold_version integer NOT NULL,
    similar_allowed boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_at timestamp with time zone,
    CONSTRAINT ck_tenant_addresses_retired_at CHECK ((((role)::text = 'retired'::text) = (retired_at IS NOT NULL))),
    CONSTRAINT ck_tenant_addresses_role CHECK (((role)::text = ANY ((ARRAY['main'::character varying, 'kept'::character varying, 'retired'::character varying])::text[])))
);


--
-- Name: tenant_admin_audit_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_admin_audit_logs (
    id character varying(50) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    admin_id character varying(50),
    action character varying(100) NOT NULL,
    resource_type character varying(50),
    resource_id character varying(100),
    ip_address character varying(45),
    user_agent text,
    request_method character varying(10),
    request_path character varying(500),
    success boolean NOT NULL,
    details json,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    channel character varying(20) NOT NULL,
    client character varying(128),
    CONSTRAINT ck_tenant_admin_audit_logs_channel CHECK (((channel)::text = ANY ((ARRAY['api_token'::character varying, 'cli'::character varying, 'console'::character varying, 'service_account'::character varying, 'system'::character varying, 'unrecorded'::character varying])::text[]))),
    CONSTRAINT ck_tenant_admin_audit_logs_client CHECK (((client)::text ~ '^[A-Za-z0-9._:/;=()+,-]+( [A-Za-z0-9._:/;=()+,-]+)*$'::text))
);


--
-- Name: tenant_admin_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_admin_sessions (
    id character varying(50) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    admin_id character varying(50) NOT NULL,
    token_hash character varying(255) NOT NULL,
    ip_address character varying(45),
    user_agent text,
    risk_score double precision NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    last_activity timestamp with time zone DEFAULT now() NOT NULL,
    is_active boolean NOT NULL,
    deactivated_at timestamp with time zone,
    deactivation_reason character varying(100),
    kind character varying(16) DEFAULT 'console'::character varying NOT NULL,
    scope json,
    client character varying(128),
    host_label character varying(128),
    second_factor character varying(16),
    second_factor_at timestamp with time zone,
    CONSTRAINT ck_tenant_admin_sessions_kind CHECK (((kind)::text = ANY ((ARRAY['cli'::character varying, 'console'::character varying])::text[])))
);


--
-- Name: tenant_admins; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_admins (
    id character varying(50) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    role_id character varying(50) NOT NULL,
    username character varying(100) NOT NULL,
    email character varying(255) NOT NULL,
    password_hash character varying(255) NOT NULL,
    full_name character varying(200),
    is_active boolean NOT NULL,
    failed_login_attempts integer NOT NULL,
    last_login timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(50),
    avatar_url character varying(500),
    photo_data bytea,
    photo_mime_type character varying(100),
    photo_size integer,
    photo_hash character varying(64),
    totp_secret text,
    totp_enabled boolean NOT NULL,
    totp_verified_at timestamp with time zone,
    password_change_required boolean DEFAULT false NOT NULL,
    idp_server_id character varying(255),
    idp_subject character varying(512),
    totp_last_step bigint
);


--
-- Name: tenant_call_counts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_call_counts (
    tenant_id character varying(255) NOT NULL,
    kind character varying(20) NOT NULL,
    period_start date NOT NULL,
    calls bigint NOT NULL,
    counted_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_tenant_call_counts_calls CHECK ((calls >= 0)),
    CONSTRAINT ck_tenant_call_counts_kind CHECK (((kind)::text = ANY ((ARRAY['governed'::character varying, 'test'::character varying, 'refused'::character varying])::text[])))
);


--
-- Name: tenant_role_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_role_permissions (
    id character varying(50) NOT NULL,
    role_id character varying(50) NOT NULL,
    permission character varying(100) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: tenant_roles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenant_roles (
    id character varying(50) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(100) NOT NULL,
    description text,
    is_system boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(50)
);


--
-- Name: tenants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenants (
    id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    display_name character varying(255) NOT NULL,
    organization_name character varying(500),
    domain character varying(255),
    primary_contact_email character varying(255) NOT NULL,
    primary_contact_name character varying(255),
    is_active boolean NOT NULL,
    is_default boolean NOT NULL,
    is_trial boolean NOT NULL,
    trial_ends_at timestamp with time zone,
    suspended boolean NOT NULL,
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
    features json NOT NULL,
    settings json NOT NULL,
    ai_system_gate_policy json,
    assurance_capture_interval_hours integer,
    default_approval_window_seconds integer,
    mfa_policy character varying(20) DEFAULT 'optional'::character varying NOT NULL,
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
    maintenance_mode character varying(16) DEFAULT 'off'::character varying NOT NULL,
    maintenance_mode_at timestamp with time zone,
    maintenance_mode_by character varying(255),
    drain_grace_secs integer,
    data_residency jsonb,
    data_retention jsonb,
    compliance_profile jsonb DEFAULT '{"frameworks": []}'::jsonb NOT NULL,
    created_by character varying(50),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    last_active_at timestamp with time zone,
    identity_policy_default jsonb,
    network_bound_keys_in_production jsonb,
    portal_self_registration character varying(20) DEFAULT 'off'::character varying NOT NULL,
    portal_registration_domains jsonb DEFAULT '[]'::jsonb NOT NULL,
    default_approval_reminder_percent smallint,
    default_approval_escalation_percent smallint,
    max_price_per_call_micros bigint DEFAULT 1000000000 NOT NULL,
    acs_response_hold_tenant_bytes bigint,
    skills_mcp_extension boolean DEFAULT false NOT NULL,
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


--
-- Name: tool_approval_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tool_approval_requests (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    server_config_id character varying(255),
    server_name character varying(500),
    capability_type character varying(50) NOT NULL,
    capability_name character varying(500) NOT NULL,
    requester_type character varying(20) NOT NULL,
    requester_user_id character varying(255),
    requester_api_key_id character varying(255),
    requester_group_id character varying(255) NOT NULL,
    requester_display character varying(500),
    call_arguments json,
    request_metadata json,
    status character varying(20) NOT NULL,
    approval_token character varying(128),
    token_used character varying(1) DEFAULT 'N'::character varying NOT NULL,
    timeout_seconds integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    resolved_by character varying(255),
    resolved_at timestamp with time zone,
    resolution_note text,
    originating_trace_root_id character varying(64),
    originating_parent_task_id character varying(64),
    originating_trace_root_kind character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    originating_delegation_depth integer NOT NULL,
    reminded_at timestamp with time zone,
    escalated_at timestamp with time zone,
    CONSTRAINT ck_tool_approval_requests_delegation_depth CHECK ((originating_delegation_depth >= 0))
);


--
-- Name: tool_metadata_reviews; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tool_metadata_reviews (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    resource_type character varying(32) NOT NULL,
    resource_id character varying(255) NOT NULL,
    metadata_hash character varying(64) NOT NULL,
    findings json NOT NULL,
    reason text NOT NULL,
    reviewed_by character varying(255) NOT NULL,
    reviewed_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: usage_alerts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usage_alerts (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    resource_type character varying(20) NOT NULL,
    group_id character varying(255) NOT NULL,
    group_name character varying(255),
    alert_type character varying(20) NOT NULL,
    metric character varying(50) NOT NULL,
    threshold_pct integer NOT NULL,
    current_value bigint NOT NULL,
    current_value_float double precision,
    limit_value bigint NOT NULL,
    limit_value_float double precision,
    utilization_pct double precision NOT NULL,
    period character varying(20) NOT NULL,
    period_start timestamp with time zone NOT NULL,
    status character varying(20) NOT NULL,
    notified_at timestamp with time zone,
    acknowledged_by character varying(255),
    acknowledged_at timestamp with time zone,
    resolved_at timestamp with time zone,
    resolution_note text,
    triggered_by_request_id character varying(255),
    message text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: usage_import_checkpoints; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usage_import_checkpoints (
    connector_id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    last_imported_through timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: usage_import_connectors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usage_import_connectors (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    provider_id character varying(64) NOT NULL,
    import_api character varying(64) NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    credentials_encrypted text,
    endpoint_override character varying(512),
    scope json,
    mapping_policy json,
    schedule_cron character varying(128),
    next_run_at timestamp with time zone,
    backfill_through date,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: usage_import_run_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usage_import_run_logs (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    provider_id character varying(64) NOT NULL,
    import_api character varying(64),
    trigger character varying(16) NOT NULL,
    status character varying(16) NOT NULL,
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    rows_ingested integer DEFAULT 0 NOT NULL,
    users_created integer DEFAULT 0 NOT NULL,
    groups_created integer DEFAULT 0 NOT NULL,
    models_created integer DEFAULT 0 NOT NULL,
    memberships_created integer DEFAULT 0 NOT NULL,
    model_links_created integer DEFAULT 0 NOT NULL,
    cost_imported double precision DEFAULT '0'::double precision NOT NULL,
    currency character varying(10) DEFAULT 'USD'::character varying NOT NULL,
    error_message text,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    connector_id character varying(64),
    rows_superseded integer DEFAULT 0 NOT NULL
);


--
-- Name: usage_import_supersessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usage_import_supersessions (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    connector_id character varying(64),
    run_id character varying(64) NOT NULL,
    superseded_run_id character varying(64),
    request_id character varying(255) NOT NULL,
    period_start timestamp with time zone NOT NULL,
    period_end timestamp with time zone,
    before json NOT NULL,
    after json NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: usage_log_dead_letters; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usage_log_dead_letters (
    id character varying(64) NOT NULL,
    tenant_id character varying(255),
    request_id character varying(255),
    usage_row jsonb NOT NULL,
    error text NOT NULL,
    attempts integer NOT NULL,
    first_failed_at timestamp with time zone NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL,
    resolution character varying(32),
    resolved_at timestamp with time zone,
    resolved_by character varying(255),
    resolved_row jsonb,
    last_reinsert_error text,
    last_reinsert_at timestamp with time zone,
    CONSTRAINT ck_usage_log_dead_letters_resolution CHECK (((resolution IS NULL) OR ((resolution)::text = ANY ((ARRAY['reinserted'::character varying, 'already_in_ledger'::character varying])::text[]))))
);


--
-- Name: usage_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.usage_logs (
    id integer NOT NULL,
    tenant_id character varying(255) NOT NULL,
    user_id integer,
    group_id character varying(255),
    ancestry_path character varying(1000),
    group_name character varying(255),
    resource_type character varying(50) NOT NULL,
    resource_id character varying(255) NOT NULL,
    resource_name character varying(255),
    is_inherited boolean NOT NULL,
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
    request_id character varying(255) NOT NULL,
    status_code integer,
    error_message text,
    response_time_ms integer,
    http_method character varying(10),
    endpoint character varying(255),
    client_ip character varying(45),
    user_agent character varying(255),
    source character varying(40) DEFAULT 'gateway'::character varying NOT NULL,
    ingest_grain character varying(16),
    import_run_id character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: usage_logs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.usage_logs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: usage_logs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.usage_logs_id_seq OWNED BY public.usage_logs.id;


--
-- Name: video_generation_jobs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.video_generation_jobs (
    id character varying(64) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    model_id character varying(100),
    actor_id character varying(255),
    prompt text NOT NULL,
    resolution character varying(40),
    duration_seconds integer,
    chat_id character varying(64),
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    provider_request_id character varying(255),
    output_file_id character varying(64),
    error text,
    cost_usd double precision,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    claimed_by character varying(64),
    claim_expires_at timestamp with time zone,
    submit_started_at timestamp with time zone,
    submit_input jsonb,
    resource_group_id character varying(255)
);


--
-- Name: virtual_servers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.virtual_servers (
    id character varying(255) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    capabilities json NOT NULL,
    owner character varying(50) NOT NULL,
    enabled boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: whole_exports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.whole_exports (
    id character varying(40) NOT NULL,
    tenant_id character varying(255) NOT NULL,
    asked_at timestamp with time zone NOT NULL,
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
    permits jsonb DEFAULT '[]'::jsonb NOT NULL,
    downloads integer DEFAULT 0 NOT NULL,
    notices jsonb DEFAULT '[]'::jsonb NOT NULL,
    try_at timestamp with time zone,
    claimed_until timestamp with time zone,
    CONSTRAINT ck_whole_exports_ended CHECK (((ended_at IS NULL) = (ended_by IS NULL))),
    CONSTRAINT ck_whole_exports_ended_by CHECK (((ended_by IS NULL) OR ((ended_by)::text = ANY ((ARRAY['expired'::character varying, 'replaced'::character varying, 'customer'::character varying, 'failed'::character varying, 'stopped'::character varying])::text[])))),
    CONSTRAINT ck_whole_exports_key CHECK (((ended_at IS NULL) OR (sealed_key IS NULL))),
    CONSTRAINT ck_whole_exports_ready CHECK (((ready_at IS NULL) OR ((archive_bytes IS NOT NULL) AND (archive_sha256 IS NOT NULL) AND (available_until IS NOT NULL))))
);


--
-- Name: witnesses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.witnesses (
    id character varying(64) NOT NULL,
    scope character varying(16) NOT NULL,
    tenant_id character varying(255),
    kind character varying(16) NOT NULL,
    url text NOT NULL,
    operator_label character varying(255) NOT NULL,
    pinned_key text,
    enabled boolean DEFAULT true NOT NULL,
    same_operator boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by character varying(255),
    updated_by character varying(255)
);


--
-- Name: cost_rollup_daily id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_daily ALTER COLUMN id SET DEFAULT nextval('public.cost_rollup_daily_id_seq'::regclass);


--
-- Name: cost_rollup_pruned_daily id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_pruned_daily ALTER COLUMN id SET DEFAULT nextval('public.cost_rollup_pruned_daily_id_seq'::regclass);


--
-- Name: docker_deployments id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments ALTER COLUMN id SET DEFAULT nextval('public.docker_deployments_id_seq'::regclass);


--
-- Name: docker_images id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_images ALTER COLUMN id SET DEFAULT nextval('public.docker_images_id_seq'::regclass);


--
-- Name: end_users id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users ALTER COLUMN id SET DEFAULT nextval('public.end_users_id_seq'::regclass);


--
-- Name: kb_acl_resync_requests id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_acl_resync_requests ALTER COLUMN id SET DEFAULT nextval('public.kb_acl_resync_requests_id_seq'::regclass);


--
-- Name: kb_change_events seq; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_change_events ALTER COLUMN seq SET DEFAULT nextval('public.kb_change_events_seq_seq'::regclass);


--
-- Name: oauth_tokens id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_tokens ALTER COLUMN id SET DEFAULT nextval('public.oauth_tokens_id_seq'::regclass);


--
-- Name: resource_group_agent_members id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_members ALTER COLUMN id SET DEFAULT nextval('public.resource_group_agent_members_id_seq'::regclass);


--
-- Name: resource_group_memberships id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_memberships ALTER COLUMN id SET DEFAULT nextval('public.resource_group_memberships_id_seq'::regclass);


--
-- Name: resource_group_prompt_cache_policies id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_prompt_cache_policies ALTER COLUMN id SET DEFAULT nextval('public.resource_group_prompt_cache_policies_id_seq'::regclass);


--
-- Name: search_provider_configs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.search_provider_configs ALTER COLUMN id SET DEFAULT nextval('public.search_provider_configs_id_seq'::regclass);


--
-- Name: semantic_cache_tool_rules id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_tool_rules ALTER COLUMN id SET DEFAULT nextval('public.semantic_cache_tool_rules_id_seq'::regclass);


--
-- Name: usage_logs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_logs ALTER COLUMN id SET DEFAULT nextval('public.usage_logs_id_seq'::regclass);


--
-- Name: a2a_card_signing_keys a2a_card_signing_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_card_signing_keys
    ADD CONSTRAINT a2a_card_signing_keys_pkey PRIMARY KEY (id);


--
-- Name: a2a_push_notification_configs a2a_push_notification_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_push_notification_configs
    ADD CONSTRAINT a2a_push_notification_configs_pkey PRIMARY KEY (id);


--
-- Name: a2a_tasks a2a_tasks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_tasks
    ADD CONSTRAINT a2a_tasks_pkey PRIMARY KEY (id);


--
-- Name: acs_policy_attachments acs_policy_attachments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.acs_policy_attachments
    ADD CONSTRAINT acs_policy_attachments_pkey PRIMARY KEY (id);


--
-- Name: action_records action_records_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.action_records
    ADD CONSTRAINT action_records_pkey PRIMARY KEY (record_id);


--
-- Name: admin_device_authorizations admin_device_authorizations_device_code_sha256_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_device_authorizations
    ADD CONSTRAINT admin_device_authorizations_device_code_sha256_key UNIQUE (device_code_sha256);


--
-- Name: admin_device_authorizations admin_device_authorizations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_device_authorizations
    ADD CONSTRAINT admin_device_authorizations_pkey PRIMARY KEY (id);


--
-- Name: admin_invitations admin_invitations_job_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_invitations
    ADD CONSTRAINT admin_invitations_job_id_key UNIQUE (job_id);


--
-- Name: admin_invitations admin_invitations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_invitations
    ADD CONSTRAINT admin_invitations_pkey PRIMARY KEY (id);


--
-- Name: admin_invitations admin_invitations_secret_sha256_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_invitations
    ADD CONSTRAINT admin_invitations_secret_sha256_key UNIQUE (secret_sha256);


--
-- Name: admin_mfa_resets admin_mfa_resets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_mfa_resets
    ADD CONSTRAINT admin_mfa_resets_pkey PRIMARY KEY (id);


--
-- Name: admin_passkey_challenges admin_passkey_challenges_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_passkey_challenges
    ADD CONSTRAINT admin_passkey_challenges_pkey PRIMARY KEY (sha256);


--
-- Name: admin_passkeys admin_passkeys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_passkeys
    ADD CONSTRAINT admin_passkeys_pkey PRIMARY KEY (id);


--
-- Name: admin_recovery_codes admin_recovery_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_recovery_codes
    ADD CONSTRAINT admin_recovery_codes_pkey PRIMARY KEY (id);


--
-- Name: admin_stream_tickets admin_stream_tickets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_stream_tickets
    ADD CONSTRAINT admin_stream_tickets_pkey PRIMARY KEY (ticket_hash);


--
-- Name: agent_card_capabilities agent_card_capabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_card_capabilities
    ADD CONSTRAINT agent_card_capabilities_pkey PRIMARY KEY (id);


--
-- Name: agent_cards agent_cards_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_cards
    ADD CONSTRAINT agent_cards_pkey PRIMARY KEY (id);


--
-- Name: agent_certificate_denials agent_certificate_denials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_certificate_denials
    ADD CONSTRAINT agent_certificate_denials_pkey PRIMARY KEY (id);


--
-- Name: agent_grants agent_grants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_grants
    ADD CONSTRAINT agent_grants_pkey PRIMARY KEY (id);


--
-- Name: agent_identities agent_identities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identities
    ADD CONSTRAINT agent_identities_pkey PRIMARY KEY (id);


--
-- Name: agent_identity_approval_history agent_identity_approval_history_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identity_approval_history
    ADD CONSTRAINT agent_identity_approval_history_pkey PRIMARY KEY (id);


--
-- Name: agent_implementation_releases agent_implementation_releases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_implementation_releases
    ADD CONSTRAINT agent_implementation_releases_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_activations agent_skill_activations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_activations
    ADD CONSTRAINT agent_skill_activations_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_active_versions agent_skill_active_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_active_versions
    ADD CONSTRAINT agent_skill_active_versions_pkey PRIMARY KEY (tenant_id, skill_name);


--
-- Name: agent_skill_admission_exceptions agent_skill_admission_exceptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_admission_exceptions
    ADD CONSTRAINT agent_skill_admission_exceptions_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_admission_policies agent_skill_admission_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_admission_policies
    ADD CONSTRAINT agent_skill_admission_policies_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_assets agent_skill_assets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_assets
    ADD CONSTRAINT agent_skill_assets_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_blocks agent_skill_blocks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_blocks
    ADD CONSTRAINT agent_skill_blocks_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_dependencies agent_skill_dependencies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependencies
    ADD CONSTRAINT agent_skill_dependencies_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_dependency_inventories agent_skill_dependency_inventories_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependency_inventories
    ADD CONSTRAINT agent_skill_dependency_inventories_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_distribution_clearances agent_skill_distribution_clearances_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_distribution_clearances
    ADD CONSTRAINT agent_skill_distribution_clearances_pkey PRIMARY KEY (skill_id);


--
-- Name: agent_skill_executions agent_skill_executions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_executions
    ADD CONSTRAINT agent_skill_executions_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_inventory_dependencies agent_skill_inventory_dependencies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_inventory_dependencies
    ADD CONSTRAINT agent_skill_inventory_dependencies_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_rescan_results agent_skill_rescan_results_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_rescan_results
    ADD CONSTRAINT agent_skill_rescan_results_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_resources agent_skill_resources_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_resources
    ADD CONSTRAINT agent_skill_resources_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_scan_evidence agent_skill_scan_evidence_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_evidence
    ADD CONSTRAINT agent_skill_scan_evidence_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_scan_requests agent_skill_scan_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_requests
    ADD CONSTRAINT agent_skill_scan_requests_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_scripts agent_skill_scripts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scripts
    ADD CONSTRAINT agent_skill_scripts_pkey PRIMARY KEY (id);


--
-- Name: agent_skills agent_skills_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skills
    ADD CONSTRAINT agent_skills_pkey PRIMARY KEY (id);


--
-- Name: ai_asset_factsheets ai_asset_factsheets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_asset_factsheets
    ADD CONSTRAINT ai_asset_factsheets_pkey PRIMARY KEY (id);


--
-- Name: ai_assets ai_assets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_assets
    ADD CONSTRAINT ai_assets_pkey PRIMARY KEY (id);


--
-- Name: ai_system_assurance_reports ai_system_assurance_reports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_assurance_reports
    ADD CONSTRAINT ai_system_assurance_reports_pkey PRIMARY KEY (id);


--
-- Name: ai_system_baseline_epochs ai_system_baseline_epochs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baseline_epochs
    ADD CONSTRAINT ai_system_baseline_epochs_pkey PRIMARY KEY (id);


--
-- Name: ai_system_baselines ai_system_baselines_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baselines
    ADD CONSTRAINT ai_system_baselines_pkey PRIMARY KEY (id);


--
-- Name: ai_system_change_previews ai_system_change_previews_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_change_previews
    ADD CONSTRAINT ai_system_change_previews_pkey PRIMARY KEY (id);


--
-- Name: ai_system_compliance_profiles ai_system_compliance_profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_compliance_profiles
    ADD CONSTRAINT ai_system_compliance_profiles_pkey PRIMARY KEY (ai_system_id);


--
-- Name: ai_system_contracts ai_system_contracts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_contracts
    ADD CONSTRAINT ai_system_contracts_pkey PRIMARY KEY (id);


--
-- Name: ai_system_data_scopes ai_system_data_scopes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_data_scopes
    ADD CONSTRAINT ai_system_data_scopes_pkey PRIMARY KEY (id);


--
-- Name: ai_system_dependencies ai_system_dependencies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT ai_system_dependencies_pkey PRIMARY KEY (id);


--
-- Name: ai_system_drift_events ai_system_drift_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_drift_events
    ADD CONSTRAINT ai_system_drift_events_pkey PRIMARY KEY (id);


--
-- Name: ai_system_evidence ai_system_evidence_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_evidence
    ADD CONSTRAINT ai_system_evidence_pkey PRIMARY KEY (id);


--
-- Name: ai_system_gate_exceptions ai_system_gate_exceptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_gate_exceptions
    ADD CONSTRAINT ai_system_gate_exceptions_pkey PRIMARY KEY (id);


--
-- Name: ai_system_health ai_system_health_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_health
    ADD CONSTRAINT ai_system_health_pkey PRIMARY KEY (id);


--
-- Name: ai_system_incident_window_findings ai_system_incident_window_findings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_window_findings
    ADD CONSTRAINT ai_system_incident_window_findings_pkey PRIMARY KEY (incident_window_id, drift_event_id);


--
-- Name: ai_system_incident_windows ai_system_incident_windows_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_windows
    ADD CONSTRAINT ai_system_incident_windows_pkey PRIMARY KEY (id);


--
-- Name: ai_system_lifecycle_events ai_system_lifecycle_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_lifecycle_events
    ADD CONSTRAINT ai_system_lifecycle_events_pkey PRIMARY KEY (id);


--
-- Name: ai_system_liveness_expectations ai_system_liveness_expectations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_liveness_expectations
    ADD CONSTRAINT ai_system_liveness_expectations_pkey PRIMARY KEY (id);


--
-- Name: ai_system_reach_rules ai_system_reach_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_reach_rules
    ADD CONSTRAINT ai_system_reach_rules_pkey PRIMARY KEY (id);


--
-- Name: ai_system_record_access ai_system_record_access_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_record_access
    ADD CONSTRAINT ai_system_record_access_pkey PRIMARY KEY (id);


--
-- Name: ai_system_replay_cases ai_system_replay_cases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_cases
    ADD CONSTRAINT ai_system_replay_cases_pkey PRIMARY KEY (id);


--
-- Name: ai_system_replay_runs ai_system_replay_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_runs
    ADD CONSTRAINT ai_system_replay_runs_pkey PRIMARY KEY (id);


--
-- Name: ai_system_replay_suites ai_system_replay_suites_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_suites
    ADD CONSTRAINT ai_system_replay_suites_pkey PRIMARY KEY (id);


--
-- Name: ai_system_response_policies ai_system_response_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_response_policies
    ADD CONSTRAINT ai_system_response_policies_pkey PRIMARY KEY (id);


--
-- Name: ai_system_run_feedback ai_system_run_feedback_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_feedback
    ADD CONSTRAINT ai_system_run_feedback_pkey PRIMARY KEY (id);


--
-- Name: ai_system_run_scopes ai_system_run_scopes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_scopes
    ADD CONSTRAINT ai_system_run_scopes_pkey PRIMARY KEY (id);


--
-- Name: ai_system_run_segments ai_system_run_segments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_segments
    ADD CONSTRAINT ai_system_run_segments_pkey PRIMARY KEY (id);


--
-- Name: ai_system_runs ai_system_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runs
    ADD CONSTRAINT ai_system_runs_pkey PRIMARY KEY (id);


--
-- Name: ai_system_runtime_hooks ai_system_runtime_hooks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runtime_hooks
    ADD CONSTRAINT ai_system_runtime_hooks_pkey PRIMARY KEY (id);


--
-- Name: api_keys api_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_pkey PRIMARY KEY (id);


--
-- Name: argument_policies argument_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.argument_policies
    ADD CONSTRAINT argument_policies_pkey PRIMARY KEY (id);


--
-- Name: assurance_check_results assurance_check_results_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_results
    ADD CONSTRAINT assurance_check_results_pkey PRIMARY KEY (id);


--
-- Name: assurance_check_reviews assurance_check_reviews_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_reviews
    ADD CONSTRAINT assurance_check_reviews_pkey PRIMARY KEY (id);


--
-- Name: assurance_check_rubrics assurance_check_rubrics_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_rubrics
    ADD CONSTRAINT assurance_check_rubrics_pkey PRIMARY KEY (id);


--
-- Name: assurance_check_versions assurance_check_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_versions
    ADD CONSTRAINT assurance_check_versions_pkey PRIMARY KEY (id);


--
-- Name: assurance_checks assurance_checks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_checks
    ADD CONSTRAINT assurance_checks_pkey PRIMARY KEY (id);


--
-- Name: assurance_digests assurance_digests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_digests
    ADD CONSTRAINT assurance_digests_pkey PRIMARY KEY (id);


--
-- Name: assurance_inbox_events assurance_inbox_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_inbox_events
    ADD CONSTRAINT assurance_inbox_events_pkey PRIMARY KEY (id);


--
-- Name: assurance_inbox_items assurance_inbox_items_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_inbox_items
    ADD CONSTRAINT assurance_inbox_items_pkey PRIMARY KEY (id);


--
-- Name: audit_chain_checkpoints audit_chain_checkpoints_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_chain_checkpoints
    ADD CONSTRAINT audit_chain_checkpoints_pkey PRIMARY KEY (id);


--
-- Name: audit_chain_prunes audit_chain_prunes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_chain_prunes
    ADD CONSTRAINT audit_chain_prunes_pkey PRIMARY KEY (id);


--
-- Name: audit_export_destinations audit_export_destinations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_export_destinations
    ADD CONSTRAINT audit_export_destinations_pkey PRIMARY KEY (id);


--
-- Name: batch_jobs batch_jobs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_jobs
    ADD CONSTRAINT batch_jobs_pkey PRIMARY KEY (id);


--
-- Name: batch_requests batch_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_requests
    ADD CONSTRAINT batch_requests_pkey PRIMARY KEY (id);


--
-- Name: brutor_token_keys brutor_token_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.brutor_token_keys
    ADD CONSTRAINT brutor_token_keys_pkey PRIMARY KEY (id);


--
-- Name: cloud_entra_applications cloud_entra_applications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_entra_applications
    ADD CONSTRAINT cloud_entra_applications_pkey PRIMARY KEY (application);


--
-- Name: cloud_idempotency_keys cloud_idempotency_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_idempotency_keys
    ADD CONSTRAINT cloud_idempotency_keys_pkey PRIMARY KEY (key);


--
-- Name: cloud_jobs cloud_jobs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_jobs
    ADD CONSTRAINT cloud_jobs_pkey PRIMARY KEY (id);


--
-- Name: cloud_tenants cloud_tenants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_tenants
    ADD CONSTRAINT cloud_tenants_pkey PRIMARY KEY (customer_id);


--
-- Name: cloud_tenants cloud_tenants_tenant_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_tenants
    ADD CONSTRAINT cloud_tenants_tenant_id_key UNIQUE (tenant_id);


--
-- Name: cloud_token_uses cloud_token_uses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_token_uses
    ADD CONSTRAINT cloud_token_uses_pkey PRIMARY KEY (jti);


--
-- Name: cloud_usage_days cloud_usage_days_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_usage_days
    ADD CONSTRAINT cloud_usage_days_pkey PRIMARY KEY (customer_id, day);


--
-- Name: collector_keys collector_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.collector_keys
    ADD CONSTRAINT collector_keys_pkey PRIMARY KEY (tenant_id, key_id);


--
-- Name: compliance_documentation_exports compliance_documentation_exports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_documentation_exports
    ADD CONSTRAINT compliance_documentation_exports_pkey PRIMARY KEY (id);


--
-- Name: compliance_frameworks compliance_frameworks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_frameworks
    ADD CONSTRAINT compliance_frameworks_pkey PRIMARY KEY (id);


--
-- Name: compliance_incident_events compliance_incident_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_incident_events
    ADD CONSTRAINT compliance_incident_events_pkey PRIMARY KEY (id);


--
-- Name: compliance_incidents compliance_incidents_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_incidents
    ADD CONSTRAINT compliance_incidents_pkey PRIMARY KEY (id);


--
-- Name: compliance_notice_configs compliance_notice_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_notice_configs
    ADD CONSTRAINT compliance_notice_configs_pkey PRIMARY KEY (id);


--
-- Name: compliance_reports compliance_reports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_reports
    ADD CONSTRAINT compliance_reports_pkey PRIMARY KEY (id);


--
-- Name: config_ownership config_ownership_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.config_ownership
    ADD CONSTRAINT config_ownership_pkey PRIMARY KEY (id);


--
-- Name: config_stacks config_stacks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.config_stacks
    ADD CONSTRAINT config_stacks_pkey PRIMARY KEY (id);


--
-- Name: cost_rollup_daily cost_rollup_daily_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_daily
    ADD CONSTRAINT cost_rollup_daily_pkey PRIMARY KEY (id);


--
-- Name: cost_rollup_pruned_daily cost_rollup_pruned_daily_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_pruned_daily
    ADD CONSTRAINT cost_rollup_pruned_daily_pkey PRIMARY KEY (id);


--
-- Name: currency_rates currency_rates_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.currency_rates
    ADD CONSTRAINT currency_rates_pkey PRIMARY KEY (id);


--
-- Name: data_erasure_events data_erasure_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.data_erasure_events
    ADD CONSTRAINT data_erasure_events_pkey PRIMARY KEY (id);


--
-- Name: dcr_initial_access_tokens dcr_initial_access_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.dcr_initial_access_tokens
    ADD CONSTRAINT dcr_initial_access_tokens_pkey PRIMARY KEY (id);


--
-- Name: disclosure_records disclosure_records_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.disclosure_records
    ADD CONSTRAINT disclosure_records_pkey PRIMARY KEY (id);


--
-- Name: discovered_assets discovered_assets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT discovered_assets_pkey PRIMARY KEY (id);


--
-- Name: discovery_events discovery_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovery_events
    ADD CONSTRAINT discovery_events_pkey PRIMARY KEY (event_id, tenant_id);


--
-- Name: discovery_evidence discovery_evidence_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovery_evidence
    ADD CONSTRAINT discovery_evidence_pkey PRIMARY KEY (id);


--
-- Name: docker_deployments docker_deployments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments
    ADD CONSTRAINT docker_deployments_pkey PRIMARY KEY (id);


--
-- Name: docker_images docker_images_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_images
    ADD CONSTRAINT docker_images_pkey PRIMARY KEY (id);


--
-- Name: ecs_deployments ecs_deployments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ecs_deployments
    ADD CONSTRAINT ecs_deployments_pkey PRIMARY KEY (id);


--
-- Name: edition_marker edition_marker_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.edition_marker
    ADD CONSTRAINT edition_marker_pkey PRIMARY KEY (id);


--
-- Name: end_user_group_members end_user_group_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_group_members
    ADD CONSTRAINT end_user_group_members_pkey PRIMARY KEY (end_user_group_id, end_user_id);


--
-- Name: end_user_groups end_user_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_groups
    ADD CONSTRAINT end_user_groups_pkey PRIMARY KEY (id);


--
-- Name: end_user_idp_links end_user_idp_links_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_idp_links
    ADD CONSTRAINT end_user_idp_links_pkey PRIMARY KEY (id);


--
-- Name: end_user_mfa_resets end_user_mfa_resets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_mfa_resets
    ADD CONSTRAINT end_user_mfa_resets_pkey PRIMARY KEY (id);


--
-- Name: end_user_recovery_codes end_user_recovery_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_recovery_codes
    ADD CONSTRAINT end_user_recovery_codes_pkey PRIMARY KEY (id);


--
-- Name: end_user_revoked_tokens end_user_revoked_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_revoked_tokens
    ADD CONSTRAINT end_user_revoked_tokens_pkey PRIMARY KEY (jti);


--
-- Name: end_users end_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users
    ADD CONSTRAINT end_users_pkey PRIMARY KEY (id);


--
-- Name: evidence_bundles evidence_bundles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_bundles
    ADD CONSTRAINT evidence_bundles_pkey PRIMARY KEY (id);


--
-- Name: evidence_logs evidence_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_logs
    ADD CONSTRAINT evidence_logs_pkey PRIMARY KEY (log_id);


--
-- Name: evidence_logs evidence_logs_tenant_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_logs
    ADD CONSTRAINT evidence_logs_tenant_id_key UNIQUE (tenant_id);


--
-- Name: evidence_receipts evidence_receipts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_receipts
    ADD CONSTRAINT evidence_receipts_pkey PRIMARY KEY (id);


--
-- Name: evidence_settings evidence_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_settings
    ADD CONSTRAINT evidence_settings_pkey PRIMARY KEY (tenant_id);


--
-- Name: evidence_signing_keys evidence_signing_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_signing_keys
    ADD CONSTRAINT evidence_signing_keys_pkey PRIMARY KEY (kid);


--
-- Name: evidence_tree_heads evidence_tree_heads_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_tree_heads
    ADD CONSTRAINT evidence_tree_heads_pkey PRIMARY KEY (id);


--
-- Name: external_findings external_findings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.external_findings
    ADD CONSTRAINT external_findings_pkey PRIMARY KEY (id);


--
-- Name: guardrail_break_glass guardrail_break_glass_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guardrail_break_glass
    ADD CONSTRAINT guardrail_break_glass_pkey PRIMARY KEY (id);


--
-- Name: guardrail_configs guardrail_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guardrail_configs
    ADD CONSTRAINT guardrail_configs_pkey PRIMARY KEY (id);


--
-- Name: health_check_configs health_check_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.health_check_configs
    ADD CONSTRAINT health_check_configs_pkey PRIMARY KEY (id);


--
-- Name: hook_decisions hook_decisions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.hook_decisions
    ADD CONSTRAINT hook_decisions_pkey PRIMARY KEY (id);


--
-- Name: hook_run_coverage hook_run_coverage_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.hook_run_coverage
    ADD CONSTRAINT hook_run_coverage_pkey PRIMARY KEY (id);


--
-- Name: identity_detection_cursors identity_detection_cursors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_detection_cursors
    ADD CONSTRAINT identity_detection_cursors_pkey PRIMARY KEY (tenant_id);


--
-- Name: idp_servers idp_servers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_servers
    ADD CONSTRAINT idp_servers_pkey PRIMARY KEY (id);


--
-- Name: idp_trust_bundle_snapshots idp_trust_bundle_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_trust_bundle_snapshots
    ADD CONSTRAINT idp_trust_bundle_snapshots_pkey PRIMARY KEY (source_id);


--
-- Name: idp_trust_bundle_sources idp_trust_bundle_sources_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_trust_bundle_sources
    ADD CONSTRAINT idp_trust_bundle_sources_pkey PRIMARY KEY (id);


--
-- Name: integration_credentials integration_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT integration_credentials_pkey PRIMARY KEY (id);


--
-- Name: iso42001_control_coverage iso42001_control_coverage_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.iso42001_control_coverage
    ADD CONSTRAINT iso42001_control_coverage_pkey PRIMARY KEY (id);


--
-- Name: iso42001_controls iso42001_controls_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.iso42001_controls
    ADD CONSTRAINT iso42001_controls_pkey PRIMARY KEY (control_id);


--
-- Name: issuer_signing_keys issuer_signing_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.issuer_signing_keys
    ADD CONSTRAINT issuer_signing_keys_pkey PRIMARY KEY (id);


--
-- Name: kb_acl_resync_requests kb_acl_resync_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_acl_resync_requests
    ADD CONSTRAINT kb_acl_resync_requests_pkey PRIMARY KEY (id);


--
-- Name: kb_change_events kb_change_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_change_events
    ADD CONSTRAINT kb_change_events_pkey PRIMARY KEY (seq);


--
-- Name: kb_chunks kb_chunks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_chunks
    ADD CONSTRAINT kb_chunks_pkey PRIMARY KEY (id);


--
-- Name: kb_collections kb_collections_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_collections
    ADD CONSTRAINT kb_collections_pkey PRIMARY KEY (id);


--
-- Name: kb_connector_checkpoints kb_connector_checkpoints_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_checkpoints
    ADD CONSTRAINT kb_connector_checkpoints_pkey PRIMARY KEY (connector_id);


--
-- Name: kb_connector_credentials kb_connector_credentials_connector_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_credentials
    ADD CONSTRAINT kb_connector_credentials_connector_id_key UNIQUE (connector_id);


--
-- Name: kb_connector_credentials kb_connector_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_credentials
    ADD CONSTRAINT kb_connector_credentials_pkey PRIMARY KEY (id);


--
-- Name: kb_connector_identity_mappings kb_connector_identity_mappings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_identity_mappings
    ADD CONSTRAINT kb_connector_identity_mappings_pkey PRIMARY KEY (id);


--
-- Name: kb_connector_run_logs kb_connector_run_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_run_logs
    ADD CONSTRAINT kb_connector_run_logs_pkey PRIMARY KEY (id);


--
-- Name: kb_connectors kb_connectors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connectors
    ADD CONSTRAINT kb_connectors_pkey PRIMARY KEY (id);


--
-- Name: kb_documents kb_documents_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_documents
    ADD CONSTRAINT kb_documents_pkey PRIMARY KEY (id);


--
-- Name: kb_embedding_spaces kb_embedding_spaces_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_embedding_spaces
    ADD CONSTRAINT kb_embedding_spaces_pkey PRIMARY KEY (id);


--
-- Name: kb_embedding_spaces kb_embedding_spaces_qdrant_collection_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_embedding_spaces
    ADD CONSTRAINT kb_embedding_spaces_qdrant_collection_key UNIQUE (qdrant_collection);


--
-- Name: kb_oauth_states kb_oauth_states_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_oauth_states
    ADD CONSTRAINT kb_oauth_states_pkey PRIMARY KEY (id);


--
-- Name: kb_source_memberships kb_source_memberships_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_source_memberships
    ADD CONSTRAINT kb_source_memberships_pkey PRIMARY KEY (connector_id, principal, member);


--
-- Name: keyring_reencryption_status keyring_reencryption_status_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.keyring_reencryption_status
    ADD CONSTRAINT keyring_reencryption_status_pkey PRIMARY KEY (store);


--
-- Name: keyring_versions keyring_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.keyring_versions
    ADD CONSTRAINT keyring_versions_pkey PRIMARY KEY (kid);


--
-- Name: kubernetes_clusters kubernetes_clusters_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kubernetes_clusters
    ADD CONSTRAINT kubernetes_clusters_pkey PRIMARY KEY (id);


--
-- Name: kubernetes_deployments kubernetes_deployments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kubernetes_deployments
    ADD CONSTRAINT kubernetes_deployments_pkey PRIMARY KEY (id);


--
-- Name: llm_catalog llm_catalog_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_catalog
    ADD CONSTRAINT llm_catalog_pkey PRIMARY KEY (id);


--
-- Name: llm_model llm_model_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_model
    ADD CONSTRAINT llm_model_pkey PRIMARY KEY (id);


--
-- Name: llm_provider_catalog llm_provider_catalog_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_provider_catalog
    ADD CONSTRAINT llm_provider_catalog_key_key UNIQUE (key);


--
-- Name: llm_provider_catalog llm_provider_catalog_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_provider_catalog
    ADD CONSTRAINT llm_provider_catalog_pkey PRIMARY KEY (id);


--
-- Name: llm_providers llm_providers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_providers
    ADD CONSTRAINT llm_providers_pkey PRIMARY KEY (id);


--
-- Name: llm_routing_group llm_routing_group_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_routing_group
    ADD CONSTRAINT llm_routing_group_pkey PRIMARY KEY (tenant_id, id);


--
-- Name: llm_routing_group_tier llm_routing_group_tier_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_routing_group_tier
    ADD CONSTRAINT llm_routing_group_tier_pkey PRIMARY KEY (id);


--
-- Name: llm_runner_machines llm_runner_machines_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_runner_machines
    ADD CONSTRAINT llm_runner_machines_pkey PRIMARY KEY (id);


--
-- Name: mcp_capability_snapshots mcp_capability_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_capability_snapshots
    ADD CONSTRAINT mcp_capability_snapshots_pkey PRIMARY KEY (id);


--
-- Name: mcp_catalog_entries mcp_catalog_entries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_catalog_entries
    ADD CONSTRAINT mcp_catalog_entries_pkey PRIMARY KEY (id);


--
-- Name: mcp_registry_configs mcp_registry_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_registry_configs
    ADD CONSTRAINT mcp_registry_configs_pkey PRIMARY KEY (id);


--
-- Name: mcp_servers mcp_servers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_pkey PRIMARY KEY (id);


--
-- Name: mcp_service_tokens mcp_service_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_service_tokens
    ADD CONSTRAINT mcp_service_tokens_pkey PRIMARY KEY (mcp_server_id);


--
-- Name: media_files media_files_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.media_files
    ADD CONSTRAINT media_files_pkey PRIMARY KEY (id);


--
-- Name: network_bridge_enrolments network_bridge_enrolments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_bridge_enrolments
    ADD CONSTRAINT network_bridge_enrolments_pkey PRIMARY KEY (tenant_id, id);


--
-- Name: network_bridge_root_changes network_bridge_root_changes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_bridge_root_changes
    ADD CONSTRAINT network_bridge_root_changes_pkey PRIMARY KEY (new_root, until);


--
-- Name: network_bridges network_bridges_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_bridges
    ADD CONSTRAINT network_bridges_pkey PRIMARY KEY (tenant_id, id);


--
-- Name: notification_channels notification_channels_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_channels
    ADD CONSTRAINT notification_channels_pkey PRIMARY KEY (id);


--
-- Name: notification_deliveries notification_deliveries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_deliveries
    ADD CONSTRAINT notification_deliveries_pkey PRIMARY KEY (id);


--
-- Name: notification_subscriptions notification_subscriptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_subscriptions
    ADD CONSTRAINT notification_subscriptions_pkey PRIMARY KEY (id);


--
-- Name: notifications notifications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT notifications_pkey PRIMARY KEY (id);


--
-- Name: oauth_app_clients oauth_app_clients_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_app_clients
    ADD CONSTRAINT oauth_app_clients_pkey PRIMARY KEY (id);


--
-- Name: oauth_cimd_clients oauth_cimd_clients_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_cimd_clients
    ADD CONSTRAINT oauth_cimd_clients_pkey PRIMARY KEY (id);


--
-- Name: oauth_facade_clients oauth_facade_clients_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_facade_clients
    ADD CONSTRAINT oauth_facade_clients_pkey PRIMARY KEY (id);


--
-- Name: oauth_tokens oauth_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_tokens
    ADD CONSTRAINT oauth_tokens_pkey PRIMARY KEY (id);


--
-- Name: observed_agent_events observed_agent_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.observed_agent_events
    ADD CONSTRAINT observed_agent_events_pkey PRIMARY KEY (id);


--
-- Name: outbound_allowed_addresses outbound_allowed_addresses_address_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.outbound_allowed_addresses
    ADD CONSTRAINT outbound_allowed_addresses_address_key UNIQUE (address);


--
-- Name: outbound_allowed_addresses outbound_allowed_addresses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.outbound_allowed_addresses
    ADD CONSTRAINT outbound_allowed_addresses_pkey PRIMARY KEY (id);


--
-- Name: cost_rollup_days pk_cost_rollup_days; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_days
    ADD CONSTRAINT pk_cost_rollup_days PRIMARY KEY (tenant_id, day);


--
-- Name: credential_client_sightings pk_credential_client_sightings; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_client_sightings
    ADD CONSTRAINT pk_credential_client_sightings PRIMARY KEY (tenant_id, credential_ref, client_label);


--
-- Name: credential_network_sightings pk_credential_network_sightings; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_network_sightings
    ADD CONSTRAINT pk_credential_network_sightings PRIMARY KEY (tenant_id, credential_ref, source_network);


--
-- Name: evidence_log_entries pk_evidence_log_entries; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_log_entries
    ADD CONSTRAINT pk_evidence_log_entries PRIMARY KEY (log_id, seq);


--
-- Name: evidence_log_nodes pk_evidence_log_nodes; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_log_nodes
    ADD CONSTRAINT pk_evidence_log_nodes PRIMARY KEY (log_id, level, index);


--
-- Name: integration_sources pk_integration_sources; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_sources
    ADD CONSTRAINT pk_integration_sources PRIMARY KEY (tenant_id, source_name);


--
-- Name: integration_token_uses pk_integration_token_uses; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_token_uses
    ADD CONSTRAINT pk_integration_token_uses PRIMARY KEY (tenant_id, credential_id, jti);


--
-- Name: kb_reembed_items pk_kb_reembed_items; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_reembed_items
    ADD CONSTRAINT pk_kb_reembed_items PRIMARY KEY (space_id, document_id);


--
-- Name: mcp_server_tool_fact_trust pk_mcp_server_tool_fact_trust; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_server_tool_fact_trust
    ADD CONSTRAINT pk_mcp_server_tool_fact_trust PRIMARY KEY (tenant_id, mcp_server_id, tool_name);


--
-- Name: run_event_facts pk_run_event_facts; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_event_facts
    ADD CONSTRAINT pk_run_event_facts PRIMARY KEY (tenant_id, root_task_id, seq);


--
-- Name: run_policies pk_run_policies; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_policies
    ADD CONSTRAINT pk_run_policies PRIMARY KEY (tenant_id, group_id, id);


--
-- Name: run_policy_decisions pk_run_policy_decisions; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_policy_decisions
    ADD CONSTRAINT pk_run_policy_decisions PRIMARY KEY (tenant_id, root_task_id, seq, policy_id);


--
-- Name: run_policy_named_actions pk_run_policy_named_actions; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_policy_named_actions
    ADD CONSTRAINT pk_run_policy_named_actions PRIMARY KEY (tenant_id, group_id, pattern);


--
-- Name: platform_measurement_changes platform_measurement_changes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.platform_measurement_changes
    ADD CONSTRAINT platform_measurement_changes_pkey PRIMARY KEY (id);


--
-- Name: platform_settings platform_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.platform_settings
    ADD CONSTRAINT platform_settings_pkey PRIMARY KEY (id);


--
-- Name: policy_bundle_versions policy_bundle_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundle_versions
    ADD CONSTRAINT policy_bundle_versions_pkey PRIMARY KEY (id);


--
-- Name: policy_bundles policy_bundles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundles
    ADD CONSTRAINT policy_bundles_pkey PRIMARY KEY (id);


--
-- Name: policy_templates policy_templates_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_templates
    ADD CONSTRAINT policy_templates_pkey PRIMARY KEY (id);


--
-- Name: portal_email_outbox portal_email_outbox_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.portal_email_outbox
    ADD CONSTRAINT portal_email_outbox_pkey PRIMARY KEY (id);


--
-- Name: portal_signup_tokens portal_signup_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.portal_signup_tokens
    ADD CONSTRAINT portal_signup_tokens_pkey PRIMARY KEY (id);


--
-- Name: private_network_addresses private_network_addresses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.private_network_addresses
    ADD CONSTRAINT private_network_addresses_pkey PRIMARY KEY (tenant_id, id);


--
-- Name: private_networks private_networks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.private_networks
    ADD CONSTRAINT private_networks_pkey PRIMARY KEY (tenant_id, id);


--
-- Name: prompt_cache_policies prompt_cache_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_cache_policies
    ADD CONSTRAINT prompt_cache_policies_pkey PRIMARY KEY (id);


--
-- Name: proxy_logs proxy_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.proxy_logs
    ADD CONSTRAINT proxy_logs_pkey PRIMARY KEY (id);


--
-- Name: proxy_metrics proxy_metrics_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.proxy_metrics
    ADD CONSTRAINT proxy_metrics_pkey PRIMARY KEY (id);


--
-- Name: resource_group_agent_cards resource_group_agent_cards_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_cards
    ADD CONSTRAINT resource_group_agent_cards_pkey PRIMARY KEY (id);


--
-- Name: resource_group_agent_members resource_group_agent_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_members
    ADD CONSTRAINT resource_group_agent_members_pkey PRIMARY KEY (id);


--
-- Name: resource_group_agent_skills resource_group_agent_skills_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_skills
    ADD CONSTRAINT resource_group_agent_skills_pkey PRIMARY KEY (id);


--
-- Name: resource_group_argument_policies resource_group_argument_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_argument_policies
    ADD CONSTRAINT resource_group_argument_policies_pkey PRIMARY KEY (resource_group_id, argument_policy_id);


--
-- Name: resource_group_cache_configs resource_group_cache_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_cache_configs
    ADD CONSTRAINT resource_group_cache_configs_pkey PRIMARY KEY (resource_group_id, cache_config_id);


--
-- Name: resource_group_deployment_machines resource_group_deployment_machines_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_deployment_machines
    ADD CONSTRAINT resource_group_deployment_machines_pkey PRIMARY KEY (id);


--
-- Name: resource_group_end_user_groups resource_group_end_user_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_end_user_groups
    ADD CONSTRAINT resource_group_end_user_groups_pkey PRIMARY KEY (resource_group_id, end_user_group_id);


--
-- Name: resource_group_guardrails resource_group_guardrails_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_guardrails
    ADD CONSTRAINT resource_group_guardrails_pkey PRIMARY KEY (resource_group_id, guardrail_config_id);


--
-- Name: resource_group_kb_collections resource_group_kb_collections_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_kb_collections
    ADD CONSTRAINT resource_group_kb_collections_pkey PRIMARY KEY (resource_group_id, kb_collection_id);


--
-- Name: resource_group_kb_connectors resource_group_kb_connectors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_kb_connectors
    ADD CONSTRAINT resource_group_kb_connectors_pkey PRIMARY KEY (resource_group_id, kb_connector_id);


--
-- Name: resource_group_llm_governance resource_group_llm_governance_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_governance
    ADD CONSTRAINT resource_group_llm_governance_pkey PRIMARY KEY (id);


--
-- Name: resource_group_llm_models resource_group_llm_models_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_models
    ADD CONSTRAINT resource_group_llm_models_pkey PRIMARY KEY (id);


--
-- Name: resource_group_mcp_capabilities resource_group_mcp_capabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_mcp_capabilities
    ADD CONSTRAINT resource_group_mcp_capabilities_pkey PRIMARY KEY (id);


--
-- Name: resource_group_memberships resource_group_memberships_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_memberships
    ADD CONSTRAINT resource_group_memberships_pkey PRIMARY KEY (id);


--
-- Name: resource_group_prompt_cache_policies resource_group_prompt_cache_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_prompt_cache_policies
    ADD CONSTRAINT resource_group_prompt_cache_policies_pkey PRIMARY KEY (id);


--
-- Name: resource_group_semantic_policies resource_group_semantic_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_semantic_policies
    ADD CONSTRAINT resource_group_semantic_policies_pkey PRIMARY KEY (resource_group_id, semantic_policy_id);


--
-- Name: resource_group_server_configs resource_group_server_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_server_configs
    ADD CONSTRAINT resource_group_server_configs_pkey PRIMARY KEY (id);


--
-- Name: resource_groups resource_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_groups
    ADD CONSTRAINT resource_groups_pkey PRIMARY KEY (id);


--
-- Name: router_cache_configs router_cache_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.router_cache_configs
    ADD CONSTRAINT router_cache_configs_pkey PRIMARY KEY (tenant_id);


--
-- Name: run_fact_extractors run_fact_extractors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_fact_extractors
    ADD CONSTRAINT run_fact_extractors_pkey PRIMARY KEY (id);


--
-- Name: run_interventions run_interventions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_interventions
    ADD CONSTRAINT run_interventions_pkey PRIMARY KEY (id);


--
-- Name: runtime_log_levels runtime_log_levels_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.runtime_log_levels
    ADD CONSTRAINT runtime_log_levels_pkey PRIMARY KEY (module);


--
-- Name: saved_log_views saved_log_views_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.saved_log_views
    ADD CONSTRAINT saved_log_views_pkey PRIMARY KEY (id);


--
-- Name: scheduler_runtime_state scheduler_runtime_state_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduler_runtime_state
    ADD CONSTRAINT scheduler_runtime_state_pkey PRIMARY KEY (scheduler_name);


--
-- Name: schema_version schema_version_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.schema_version
    ADD CONSTRAINT schema_version_pkey PRIMARY KEY (id);


--
-- Name: search_provider_configs search_provider_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.search_provider_configs
    ADD CONSTRAINT search_provider_configs_pkey PRIMARY KEY (id);


--
-- Name: search_provider_configs search_provider_configs_tenant_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.search_provider_configs
    ADD CONSTRAINT search_provider_configs_tenant_id_key UNIQUE (tenant_id);


--
-- Name: semantic_cache_configs semantic_cache_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_configs
    ADD CONSTRAINT semantic_cache_configs_pkey PRIMARY KEY (id);


--
-- Name: semantic_cache_tool_rules semantic_cache_tool_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_tool_rules
    ADD CONSTRAINT semantic_cache_tool_rules_pkey PRIMARY KEY (id);


--
-- Name: semantic_policies semantic_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_policies
    ADD CONSTRAINT semantic_policies_pkey PRIMARY KEY (id);


--
-- Name: server_configs server_configs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_configs
    ADD CONSTRAINT server_configs_pkey PRIMARY KEY (id);


--
-- Name: service_account_tokens service_account_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.service_account_tokens
    ADD CONSTRAINT service_account_tokens_pkey PRIMARY KEY (id);


--
-- Name: service_accounts service_accounts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.service_accounts
    ADD CONSTRAINT service_accounts_pkey PRIMARY KEY (id);


--
-- Name: session_budget_resets session_budget_resets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.session_budget_resets
    ADD CONSTRAINT session_budget_resets_pkey PRIMARY KEY (tenant_id, session_id);


--
-- Name: sighting_gaps sighting_gaps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sighting_gaps
    ADD CONSTRAINT sighting_gaps_pkey PRIMARY KEY (id);


--
-- Name: skill_sources skill_sources_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.skill_sources
    ADD CONSTRAINT skill_sources_pkey PRIMARY KEY (id);


--
-- Name: support_grants support_grants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.support_grants
    ADD CONSTRAINT support_grants_pkey PRIMARY KEY (id);


--
-- Name: system_admin_audit_logs system_admin_audit_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_admin_audit_logs
    ADD CONSTRAINT system_admin_audit_logs_pkey PRIMARY KEY (id);


--
-- Name: system_admin_sessions system_admin_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_admin_sessions
    ADD CONSTRAINT system_admin_sessions_pkey PRIMARY KEY (id);


--
-- Name: system_admins system_admins_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_admins
    ADD CONSTRAINT system_admins_pkey PRIMARY KEY (id);


--
-- Name: system_alerts system_alerts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_alerts
    ADD CONSTRAINT system_alerts_pkey PRIMARY KEY (id);


--
-- Name: system_operation_log system_operation_log_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_operation_log
    ADD CONSTRAINT system_operation_log_pkey PRIMARY KEY (id);


--
-- Name: tenant_a2a_settings tenant_a2a_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_a2a_settings
    ADD CONSTRAINT tenant_a2a_settings_pkey PRIMARY KEY (tenant_id);


--
-- Name: tenant_addresses tenant_addresses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_addresses
    ADD CONSTRAINT tenant_addresses_pkey PRIMARY KEY (name);


--
-- Name: tenant_admin_audit_logs tenant_admin_audit_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admin_audit_logs
    ADD CONSTRAINT tenant_admin_audit_logs_pkey PRIMARY KEY (id);


--
-- Name: tenant_admin_sessions tenant_admin_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admin_sessions
    ADD CONSTRAINT tenant_admin_sessions_pkey PRIMARY KEY (id);


--
-- Name: tenant_admins tenant_admins_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admins
    ADD CONSTRAINT tenant_admins_pkey PRIMARY KEY (id);


--
-- Name: tenant_call_counts tenant_call_counts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_call_counts
    ADD CONSTRAINT tenant_call_counts_pkey PRIMARY KEY (tenant_id, kind, period_start);


--
-- Name: tenant_role_permissions tenant_role_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_role_permissions
    ADD CONSTRAINT tenant_role_permissions_pkey PRIMARY KEY (id);


--
-- Name: tenant_roles tenant_roles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_roles
    ADD CONSTRAINT tenant_roles_pkey PRIMARY KEY (id);


--
-- Name: tenants tenants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_pkey PRIMARY KEY (id);


--
-- Name: tool_approval_requests tool_approval_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tool_approval_requests
    ADD CONSTRAINT tool_approval_requests_pkey PRIMARY KEY (id);


--
-- Name: tool_metadata_reviews tool_metadata_reviews_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tool_metadata_reviews
    ADD CONSTRAINT tool_metadata_reviews_pkey PRIMARY KEY (id);


--
-- Name: agent_card_capabilities uix_agent_card_caps_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_card_capabilities
    ADD CONSTRAINT uix_agent_card_caps_name UNIQUE (agent_card_id, capability_name);


--
-- Name: agent_cards uix_agent_cards_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_cards
    ADD CONSTRAINT uix_agent_cards_tenant_name UNIQUE (tenant_id, name);


--
-- Name: agent_skill_assets uix_agent_skill_assets_skill_filename; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_assets
    ADD CONSTRAINT uix_agent_skill_assets_skill_filename UNIQUE (skill_id, filename);


--
-- Name: agent_skill_dependencies uix_agent_skill_deps_tenant_parent_dependency; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependencies
    ADD CONSTRAINT uix_agent_skill_deps_tenant_parent_dependency UNIQUE (tenant_id, parent_skill_id, dependency_skill_id);


--
-- Name: agent_skill_resources uix_agent_skill_resources_skill_filename; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_resources
    ADD CONSTRAINT uix_agent_skill_resources_skill_filename UNIQUE (skill_id, filename);


--
-- Name: agent_skill_scripts uix_agent_skill_scripts_skill_filename; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scripts
    ADD CONSTRAINT uix_agent_skill_scripts_skill_filename UNIQUE (skill_id, filename);


--
-- Name: agent_skills uix_agent_skills_tenant_name_version; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skills
    ADD CONSTRAINT uix_agent_skills_tenant_name_version UNIQUE (tenant_id, name, version);


--
-- Name: ai_assets uix_ai_assets_tenant_kind_ref; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_assets
    ADD CONSTRAINT uix_ai_assets_tenant_kind_ref UNIQUE (tenant_id, asset_kind, ref_id);


--
-- Name: audit_export_destinations uix_audit_export_dest_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_export_destinations
    ADD CONSTRAINT uix_audit_export_dest_tenant_name UNIQUE (tenant_id, name);


--
-- Name: semantic_cache_tool_rules uix_cache_tool_rule; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_tool_rules
    ADD CONSTRAINT uix_cache_tool_rule UNIQUE (cache_config_id, server_config_id, capability_type, capability_name);


--
-- Name: discovered_assets uix_discovered_assets_tenant_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT uix_discovered_assets_tenant_key UNIQUE (tenant_id, asset_key);


--
-- Name: docker_deployments uix_docker_deployments_tenant_container_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments
    ADD CONSTRAINT uix_docker_deployments_tenant_container_id UNIQUE (tenant_id, container_id);


--
-- Name: docker_deployments uix_docker_deployments_tenant_container_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments
    ADD CONSTRAINT uix_docker_deployments_tenant_container_name UNIQUE (tenant_id, container_name);


--
-- Name: docker_deployments uix_docker_deployments_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments
    ADD CONSTRAINT uix_docker_deployments_tenant_name UNIQUE (tenant_id, deployment_name);


--
-- Name: docker_images uix_docker_images_tenant_image_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_images
    ADD CONSTRAINT uix_docker_images_tenant_image_id UNIQUE (tenant_id, image_id);


--
-- Name: iso42001_control_coverage uix_iso42001_coverage_tenant_control; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.iso42001_control_coverage
    ADD CONSTRAINT uix_iso42001_coverage_tenant_control UNIQUE (tenant_id, control_id);


--
-- Name: llm_catalog uix_llm_catalog_provider_model; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_catalog
    ADD CONSTRAINT uix_llm_catalog_provider_model UNIQUE (provider_key, model_name);


--
-- Name: oauth_app_clients uix_oauth_app_clients_tenant_idp_client; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_app_clients
    ADD CONSTRAINT uix_oauth_app_clients_tenant_idp_client UNIQUE (tenant_id, idp_id, client_id);


--
-- Name: observed_agent_events uix_observed_agent_events_tenant_event; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.observed_agent_events
    ADD CONSTRAINT uix_observed_agent_events_tenant_event UNIQUE (tenant_id, event_id);


--
-- Name: resource_group_memberships uix_resource_group_memberships_tenant_resouce_group; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_memberships
    ADD CONSTRAINT uix_resource_group_memberships_tenant_resouce_group UNIQUE (tenant_id, user_id, group_id);


--
-- Name: resource_group_agent_members uix_rg_agent_member; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_members
    ADD CONSTRAINT uix_rg_agent_member UNIQUE (tenant_id, agent_id, group_id);


--
-- Name: saved_log_views uix_saved_log_views_tenant_scope_owner_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.saved_log_views
    ADD CONSTRAINT uix_saved_log_views_tenant_scope_owner_name UNIQUE (tenant_id, scope, owner_admin_id, name);


--
-- Name: tenant_role_permissions uix_tenant_role_permissions_role_permission; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_role_permissions
    ADD CONSTRAINT uix_tenant_role_permissions_role_permission UNIQUE (role_id, permission);


--
-- Name: tenant_roles uix_tenant_roles_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_roles
    ADD CONSTRAINT uix_tenant_roles_tenant_name UNIQUE (tenant_id, name);


--
-- Name: tenants uix_tenants_domain; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT uix_tenants_domain UNIQUE (domain);


--
-- Name: tenants uix_tenants_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT uix_tenants_name UNIQUE (name);


--
-- Name: a2a_card_signing_keys uq_a2a_card_signing_keys_kid; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_card_signing_keys
    ADD CONSTRAINT uq_a2a_card_signing_keys_kid UNIQUE (tenant_id, kid);


--
-- Name: a2a_tasks uq_a2a_tasks_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_tasks
    ADD CONSTRAINT uq_a2a_tasks_tenant_row UNIQUE (tenant_id, id);


--
-- Name: acs_policy_attachments uq_acs_policy_attachments_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.acs_policy_attachments
    ADD CONSTRAINT uq_acs_policy_attachments_name UNIQUE (tenant_id, group_id, name);


--
-- Name: acs_policy_attachments uq_acs_policy_attachments_position; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.acs_policy_attachments
    ADD CONSTRAINT uq_acs_policy_attachments_position UNIQUE (tenant_id, group_id, "position") DEFERRABLE INITIALLY DEFERRED;


--
-- Name: agent_cards uq_agent_cards_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_cards
    ADD CONSTRAINT uq_agent_cards_tenant_row UNIQUE (tenant_id, id);


--
-- Name: agent_certificate_denials uq_agent_certificate_denials_x5t; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_certificate_denials
    ADD CONSTRAINT uq_agent_certificate_denials_x5t UNIQUE (tenant_id, x5t_s256);


--
-- Name: agent_identities uq_agent_identities_tenant_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identities
    ADD CONSTRAINT uq_agent_identities_tenant_id UNIQUE (tenant_id, id);


--
-- Name: agent_implementation_releases uq_agent_implementation_releases_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_implementation_releases
    ADD CONSTRAINT uq_agent_implementation_releases_key UNIQUE (tenant_id, agent_id, name, version, build);


--
-- Name: agent_skill_activations uq_agent_skill_activations_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_activations
    ADD CONSTRAINT uq_agent_skill_activations_tenant_row UNIQUE (tenant_id, id);


--
-- Name: agent_skill_dependency_inventories uq_agent_skill_dependency_inventories_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependency_inventories
    ADD CONSTRAINT uq_agent_skill_dependency_inventories_tenant_row UNIQUE (tenant_id, id);


--
-- Name: agent_skill_executions uq_agent_skill_executions_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_executions
    ADD CONSTRAINT uq_agent_skill_executions_tenant_row UNIQUE (tenant_id, id);


--
-- Name: agent_skill_scan_evidence uq_agent_skill_scan_evidence_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_evidence
    ADD CONSTRAINT uq_agent_skill_scan_evidence_tenant_row UNIQUE (tenant_id, id);


--
-- Name: agent_skills uq_agent_skills_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skills
    ADD CONSTRAINT uq_agent_skills_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_assets uq_ai_assets_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_assets
    ADD CONSTRAINT uq_ai_assets_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_baseline_epochs uq_ai_system_baseline_epochs_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baseline_epochs
    ADD CONSTRAINT uq_ai_system_baseline_epochs_key UNIQUE (tenant_id, ai_system_id, metric_key, basis, caller_system_id, bucket, starts_at);


--
-- Name: ai_system_baselines uq_ai_system_baselines_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baselines
    ADD CONSTRAINT uq_ai_system_baselines_key UNIQUE (tenant_id, ai_system_id, metric_key, bucket, actor_id, basis, caller_system_id);


--
-- Name: ai_system_change_previews uq_ai_system_change_previews_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_change_previews
    ADD CONSTRAINT uq_ai_system_change_previews_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_contracts uq_ai_system_contracts_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_contracts
    ADD CONSTRAINT uq_ai_system_contracts_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_contracts uq_ai_system_contracts_version; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_contracts
    ADD CONSTRAINT uq_ai_system_contracts_version UNIQUE (tenant_id, ai_system_id, version);


--
-- Name: ai_system_data_scopes uq_ai_system_data_scopes_system; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_data_scopes
    ADD CONSTRAINT uq_ai_system_data_scopes_system UNIQUE (tenant_id, ai_system_id);


--
-- Name: ai_system_dependencies uq_ai_system_dependencies_system_card; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT uq_ai_system_dependencies_system_card UNIQUE (tenant_id, ai_system_id, agent_card_id);


--
-- Name: ai_system_dependencies uq_ai_system_dependencies_system_target; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT uq_ai_system_dependencies_system_target UNIQUE (tenant_id, ai_system_id, depends_on_system_id);


--
-- Name: ai_system_dependencies uq_ai_system_dependencies_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT uq_ai_system_dependencies_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_drift_events uq_ai_system_drift_events_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_drift_events
    ADD CONSTRAINT uq_ai_system_drift_events_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_health uq_ai_system_health_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_health
    ADD CONSTRAINT uq_ai_system_health_key UNIQUE (tenant_id, ai_system_id);


--
-- Name: ai_system_incident_windows uq_ai_system_incident_windows_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_windows
    ADD CONSTRAINT uq_ai_system_incident_windows_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_liveness_expectations uq_ai_system_liveness_system; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_liveness_expectations
    ADD CONSTRAINT uq_ai_system_liveness_system UNIQUE (tenant_id, ai_system_id);


--
-- Name: ai_system_replay_suites uq_ai_system_replay_suites_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_suites
    ADD CONSTRAINT uq_ai_system_replay_suites_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_run_feedback uq_ai_system_run_feedback_user; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_feedback
    ADD CONSTRAINT uq_ai_system_run_feedback_user UNIQUE (tenant_id, root_task_id, user_id);


--
-- Name: ai_system_run_scopes uq_ai_system_run_scopes_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_scopes
    ADD CONSTRAINT uq_ai_system_run_scopes_key UNIQUE (tenant_id, root_task_id, scope_key);


--
-- Name: ai_system_run_segments uq_ai_system_run_segments_run_system; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_segments
    ADD CONSTRAINT uq_ai_system_run_segments_run_system UNIQUE (tenant_id, run_id, segment_system_id);


--
-- Name: ai_system_runs uq_ai_system_runs_root; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runs
    ADD CONSTRAINT uq_ai_system_runs_root UNIQUE (tenant_id, root_task_id);


--
-- Name: ai_system_runs uq_ai_system_runs_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runs
    ADD CONSTRAINT uq_ai_system_runs_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_runtime_hooks uq_ai_system_runtime_hooks_group; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runtime_hooks
    ADD CONSTRAINT uq_ai_system_runtime_hooks_group UNIQUE (tenant_id, group_id);


--
-- Name: api_keys uq_api_keys_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT uq_api_keys_tenant_row UNIQUE (tenant_id, id);


--
-- Name: argument_policies uq_argument_policies_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.argument_policies
    ADD CONSTRAINT uq_argument_policies_tenant_name UNIQUE (tenant_id, name);


--
-- Name: assurance_checks uq_assurance_checks_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_checks
    ADD CONSTRAINT uq_assurance_checks_tenant_row UNIQUE (tenant_id, id);


--
-- Name: assurance_inbox_items uq_assurance_inbox_items_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_inbox_items
    ADD CONSTRAINT uq_assurance_inbox_items_tenant_row UNIQUE (tenant_id, id);


--
-- Name: batch_jobs uq_batch_jobs_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_jobs
    ADD CONSTRAINT uq_batch_jobs_tenant_row UNIQUE (tenant_id, id);


--
-- Name: batch_requests uq_batch_req_job_custom_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_requests
    ADD CONSTRAINT uq_batch_req_job_custom_id UNIQUE (batch_job_id, custom_id);


--
-- Name: brutor_token_keys uq_brutor_token_keys_kid; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.brutor_token_keys
    ADD CONSTRAINT uq_brutor_token_keys_kid UNIQUE (tenant_id, kid);


--
-- Name: compliance_incidents uq_compliance_incidents_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_incidents
    ADD CONSTRAINT uq_compliance_incidents_tenant_row UNIQUE (tenant_id, id);


--
-- Name: config_ownership uq_config_ownership_resource; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.config_ownership
    ADD CONSTRAINT uq_config_ownership_resource UNIQUE (tenant_id, kind, resource_id);


--
-- Name: config_stacks uq_config_stacks_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.config_stacks
    ADD CONSTRAINT uq_config_stacks_tenant_name UNIQUE (tenant_id, name);


--
-- Name: cost_rollup_daily uq_cost_rollup_daily_grain; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_daily
    ADD CONSTRAINT uq_cost_rollup_daily_grain UNIQUE NULLS NOT DISTINCT (tenant_id, day, cost_kind, provider, model_name, target_id, target_name, capability_name, group_id, user_id, list_currency, list_unit_price, fx_rate);


--
-- Name: cost_rollup_pruned_daily uq_cost_rollup_pruned_daily_grain; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_pruned_daily
    ADD CONSTRAINT uq_cost_rollup_pruned_daily_grain UNIQUE NULLS NOT DISTINCT (tenant_id, day, cost_kind, provider, model_name, target_id, target_name, capability_name, group_id, user_id, list_currency, list_unit_price, fx_rate);


--
-- Name: currency_rates uq_currency_rates_effective; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.currency_rates
    ADD CONSTRAINT uq_currency_rates_effective UNIQUE (tenant_id, currency, effective_at);


--
-- Name: discovered_assets uq_discovered_assets_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT uq_discovered_assets_tenant_row UNIQUE (tenant_id, id);


--
-- Name: docker_images uq_docker_images_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_images
    ADD CONSTRAINT uq_docker_images_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ecs_deployments uq_ecs_deployments_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ecs_deployments
    ADD CONSTRAINT uq_ecs_deployments_tenant_name UNIQUE (tenant_id, deployment_name);


--
-- Name: end_user_groups uq_end_user_groups_tenant_idp_external; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_groups
    ADD CONSTRAINT uq_end_user_groups_tenant_idp_external UNIQUE (tenant_id, idp_server_id, source_external_id);


--
-- Name: end_user_groups uq_end_user_groups_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_groups
    ADD CONSTRAINT uq_end_user_groups_tenant_name UNIQUE (tenant_id, name);


--
-- Name: end_user_idp_links uq_end_user_idp_links_person_idp; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_idp_links
    ADD CONSTRAINT uq_end_user_idp_links_person_idp UNIQUE (end_user_id, idp_server_id);


--
-- Name: end_user_idp_links uq_end_user_idp_links_tenant_idp_subject; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_idp_links
    ADD CONSTRAINT uq_end_user_idp_links_tenant_idp_subject UNIQUE (tenant_id, idp_server_id, idp_subject);


--
-- Name: end_users uq_end_users_tenant_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users
    ADD CONSTRAINT uq_end_users_tenant_id UNIQUE (tenant_id, id);


--
-- Name: external_findings uq_external_findings_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.external_findings
    ADD CONSTRAINT uq_external_findings_id UNIQUE (tenant_id, source, external_id);


--
-- Name: resource_group_agent_cards uq_group_agent_card; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_cards
    ADD CONSTRAINT uq_group_agent_card UNIQUE (resource_group_id, agent_card_id);


--
-- Name: resource_group_agent_skills uq_group_agent_skill; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_skills
    ADD CONSTRAINT uq_group_agent_skill UNIQUE (resource_group_id, agent_skill_id);


--
-- Name: resource_group_deployment_machines uq_group_deployment_machine; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_deployment_machines
    ADD CONSTRAINT uq_group_deployment_machine UNIQUE (resource_group_id, machine_id);


--
-- Name: resource_group_llm_governance uq_group_llm_governance; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_governance
    ADD CONSTRAINT uq_group_llm_governance UNIQUE (resource_group_id, llm_model_id);


--
-- Name: resource_group_llm_models uq_group_llm_model; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_models
    ADD CONSTRAINT uq_group_llm_model UNIQUE (resource_group_id, llm_model_id);


--
-- Name: resource_group_mcp_capabilities uq_group_server_capability; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_mcp_capabilities
    ADD CONSTRAINT uq_group_server_capability UNIQUE (resource_group_id, server_config_id, capability_type, capability_name);


--
-- Name: resource_group_server_configs uq_group_server_config; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_server_configs
    ADD CONSTRAINT uq_group_server_config UNIQUE (resource_group_id, server_config_id);


--
-- Name: hook_decisions uq_hook_decisions_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.hook_decisions
    ADD CONSTRAINT uq_hook_decisions_key UNIQUE (tenant_id, principal_ref, session_id, sequence);


--
-- Name: hook_run_coverage uq_hook_run_coverage_segment; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.hook_run_coverage
    ADD CONSTRAINT uq_hook_run_coverage_segment UNIQUE (tenant_id, root_task_id, ai_system_id);


--
-- Name: idp_servers uq_idp_servers_tenant_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_servers
    ADD CONSTRAINT uq_idp_servers_tenant_id UNIQUE (tenant_id, id);


--
-- Name: idp_trust_bundle_sources uq_idp_trust_bundle_sources_tenant_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_trust_bundle_sources
    ADD CONSTRAINT uq_idp_trust_bundle_sources_tenant_id UNIQUE (tenant_id, id);


--
-- Name: integration_credentials uq_integration_credentials_key_hash; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT uq_integration_credentials_key_hash UNIQUE (key_hash);


--
-- Name: integration_credentials uq_integration_credentials_mtls; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT uq_integration_credentials_mtls UNIQUE (tenant_id, mtls_spiffe_id);


--
-- Name: integration_credentials uq_integration_credentials_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT uq_integration_credentials_name UNIQUE (tenant_id, name);


--
-- Name: integration_credentials uq_integration_credentials_oidc; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT uq_integration_credentials_oidc UNIQUE (tenant_id, oidc_idp_server_id, oidc_subject, oidc_audience);


--
-- Name: integration_credentials uq_integration_credentials_previous_key_hash; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT uq_integration_credentials_previous_key_hash UNIQUE (previous_key_hash);


--
-- Name: integration_credentials uq_integration_credentials_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT uq_integration_credentials_tenant_row UNIQUE (tenant_id, id);


--
-- Name: issuer_signing_keys uq_issuer_signing_keys_kid; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.issuer_signing_keys
    ADD CONSTRAINT uq_issuer_signing_keys_kid UNIQUE (issuer, kid);


--
-- Name: kb_acl_resync_requests uq_kb_acl_resync_requests_doc; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_acl_resync_requests
    ADD CONSTRAINT uq_kb_acl_resync_requests_doc UNIQUE (connector_id, source_doc_key);


--
-- Name: kb_collections uq_kb_collections_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_collections
    ADD CONSTRAINT uq_kb_collections_tenant_row UNIQUE (tenant_id, id);


--
-- Name: kb_connectors uq_kb_connectors_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connectors
    ADD CONSTRAINT uq_kb_connectors_tenant_name UNIQUE (tenant_id, name);


--
-- Name: kb_connectors uq_kb_connectors_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connectors
    ADD CONSTRAINT uq_kb_connectors_tenant_row UNIQUE (tenant_id, id);


--
-- Name: kb_documents uq_kb_documents_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_documents
    ADD CONSTRAINT uq_kb_documents_tenant_row UNIQUE (tenant_id, id);


--
-- Name: kb_embedding_spaces uq_kb_embedding_spaces_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_embedding_spaces
    ADD CONSTRAINT uq_kb_embedding_spaces_tenant_row UNIQUE (tenant_id, id);


--
-- Name: kb_connector_identity_mappings uq_kb_identity_user_type_principal; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_identity_mappings
    ADD CONSTRAINT uq_kb_identity_user_type_principal UNIQUE (end_user_id, connector_type, source_principal);


--
-- Name: llm_model uq_llm_model_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_model
    ADD CONSTRAINT uq_llm_model_tenant_row UNIQUE (tenant_id, id);


--
-- Name: llm_providers uq_llm_providers_tenant_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_providers
    ADD CONSTRAINT uq_llm_providers_tenant_key UNIQUE (tenant_id, key);


--
-- Name: llm_providers uq_llm_providers_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_providers
    ADD CONSTRAINT uq_llm_providers_tenant_row UNIQUE (tenant_id, id);


--
-- Name: mcp_catalog_entries uq_mcp_catalog_tenant_slug; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_catalog_entries
    ADD CONSTRAINT uq_mcp_catalog_tenant_slug UNIQUE (tenant_id, slug);


--
-- Name: mcp_servers uq_mcp_servers_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT uq_mcp_servers_tenant_row UNIQUE (tenant_id, id);


--
-- Name: media_files uq_media_files_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.media_files
    ADD CONSTRAINT uq_media_files_tenant_row UNIQUE (tenant_id, id);


--
-- Name: notification_channels uq_notification_channels_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_channels
    ADD CONSTRAINT uq_notification_channels_tenant_row UNIQUE (tenant_id, id);


--
-- Name: notification_subscriptions uq_notification_subscriptions_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_subscriptions
    ADD CONSTRAINT uq_notification_subscriptions_tenant_row UNIQUE (tenant_id, id);


--
-- Name: oauth_app_clients uq_oauth_app_clients_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_app_clients
    ADD CONSTRAINT uq_oauth_app_clients_tenant_row UNIQUE (tenant_id, id);


--
-- Name: oauth_cimd_clients uq_oauth_cimd_clients_scope; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_cimd_clients
    ADD CONSTRAINT uq_oauth_cimd_clients_scope UNIQUE (tenant_id, idp_id, cimd_url);


--
-- Name: oauth_facade_clients uq_oauth_facade_clients_scope; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_facade_clients
    ADD CONSTRAINT uq_oauth_facade_clients_scope UNIQUE (tenant_id, idp_id, client_id);


--
-- Name: oauth_tokens uq_oauth_tokens_tenant_idp_user_server; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_tokens
    ADD CONSTRAINT uq_oauth_tokens_tenant_idp_user_server UNIQUE (tenant_id, idp_id, idp_user_id, mcp_server_id);


--
-- Name: policy_bundle_versions uq_policy_bundle_versions_version; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundle_versions
    ADD CONSTRAINT uq_policy_bundle_versions_version UNIQUE (bundle_id, version);


--
-- Name: policy_bundles uq_policy_bundles_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundles
    ADD CONSTRAINT uq_policy_bundles_tenant_name UNIQUE (tenant_id, name);


--
-- Name: policy_bundles uq_policy_bundles_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundles
    ADD CONSTRAINT uq_policy_bundles_tenant_row UNIQUE (tenant_id, id);


--
-- Name: policy_templates uq_policy_template_name_tenant; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_templates
    ADD CONSTRAINT uq_policy_template_name_tenant UNIQUE (name, tenant_id);


--
-- Name: prompt_cache_policies uq_prompt_cache_policies_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_cache_policies
    ADD CONSTRAINT uq_prompt_cache_policies_tenant_name UNIQUE (tenant_id, name);


--
-- Name: ai_system_replay_suites uq_replay_suites_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_suites
    ADD CONSTRAINT uq_replay_suites_name UNIQUE (tenant_id, ai_system_id, name);


--
-- Name: resource_groups uq_resource_groups_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_groups
    ADD CONSTRAINT uq_resource_groups_tenant_name UNIQUE (tenant_id, name);


--
-- Name: resource_groups uq_resource_groups_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_groups
    ADD CONSTRAINT uq_resource_groups_tenant_row UNIQUE (tenant_id, id);


--
-- Name: ai_system_response_policies uq_response_policies_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_response_policies
    ADD CONSTRAINT uq_response_policies_name UNIQUE (tenant_id, ai_system_id, name);


--
-- Name: run_fact_extractors uq_run_fact_extractors_action; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_fact_extractors
    ADD CONSTRAINT uq_run_fact_extractors_action UNIQUE (tenant_id, group_id, action, phase);


--
-- Name: run_fact_extractors uq_run_fact_extractors_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_fact_extractors
    ADD CONSTRAINT uq_run_fact_extractors_name UNIQUE (tenant_id, group_id, name);


--
-- Name: run_interventions uq_run_interventions_run; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_interventions
    ADD CONSTRAINT uq_run_interventions_run UNIQUE (tenant_id, root_task_id);


--
-- Name: semantic_cache_configs uq_semantic_cache_configs_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_configs
    ADD CONSTRAINT uq_semantic_cache_configs_tenant_row UNIQUE (tenant_id, id);


--
-- Name: semantic_policies uq_semantic_policies_tenant_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_policies
    ADD CONSTRAINT uq_semantic_policies_tenant_name UNIQUE (tenant_id, name);


--
-- Name: server_configs uq_server_configs_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_configs
    ADD CONSTRAINT uq_server_configs_tenant_row UNIQUE (tenant_id, id);


--
-- Name: service_accounts uq_service_accounts_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.service_accounts
    ADD CONSTRAINT uq_service_accounts_tenant_row UNIQUE (tenant_id, id);


--
-- Name: agent_skill_admission_policies uq_skill_admission_policy_version; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_admission_policies
    ADD CONSTRAINT uq_skill_admission_policy_version UNIQUE (tenant_id, version);


--
-- Name: agent_skill_dependency_inventories uq_skill_dependency_inventory; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependency_inventories
    ADD CONSTRAINT uq_skill_dependency_inventory UNIQUE (skill_id, content_hash, format_version);


--
-- Name: agent_skill_inventory_dependencies uq_skill_inventory_dependency_position; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_inventory_dependencies
    ADD CONSTRAINT uq_skill_inventory_dependency_position UNIQUE (inventory_id, "position");


--
-- Name: agent_skill_rescan_results uq_skill_rescan_result_evidence; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_rescan_results
    ADD CONSTRAINT uq_skill_rescan_result_evidence UNIQUE (evidence_id);


--
-- Name: agent_skill_scan_evidence uq_skill_scan_evidence_request; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_evidence
    ADD CONSTRAINT uq_skill_scan_evidence_request UNIQUE (scan_request_id);


--
-- Name: agent_skill_scan_requests uq_skill_scan_request_binding; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_requests
    ADD CONSTRAINT uq_skill_scan_request_binding UNIQUE (id, tenant_id, skill_id, content_hash, scanner_id);


--
-- Name: skill_sources uq_skill_source_tenant_repo_ref; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.skill_sources
    ADD CONSTRAINT uq_skill_source_tenant_repo_ref UNIQUE (tenant_id, repo_url, git_ref);


--
-- Name: skill_sources uq_skill_sources_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.skill_sources
    ADD CONSTRAINT uq_skill_sources_tenant_row UNIQUE (tenant_id, id);


--
-- Name: tenant_admins uq_tenant_admins_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admins
    ADD CONSTRAINT uq_tenant_admins_tenant_row UNIQUE (tenant_id, id);


--
-- Name: tenant_roles uq_tenant_roles_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_roles
    ADD CONSTRAINT uq_tenant_roles_tenant_row UNIQUE (tenant_id, id);


--
-- Name: tool_metadata_reviews uq_tool_metadata_reviews_metadata; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tool_metadata_reviews
    ADD CONSTRAINT uq_tool_metadata_reviews_metadata UNIQUE (tenant_id, resource_type, resource_id, metadata_hash);


--
-- Name: usage_alerts uq_usage_alert_per_period; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_alerts
    ADD CONSTRAINT uq_usage_alert_per_period UNIQUE (tenant_id, resource_type, group_id, metric, threshold_pct, period_start);


--
-- Name: usage_import_connectors uq_usage_import_connectors_provider_api; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_connectors
    ADD CONSTRAINT uq_usage_import_connectors_provider_api UNIQUE (provider_id, import_api);


--
-- Name: usage_import_connectors uq_usage_import_connectors_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_connectors
    ADD CONSTRAINT uq_usage_import_connectors_tenant_row UNIQUE (tenant_id, id);


--
-- Name: virtual_servers uq_virtual_servers_tenant_row; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.virtual_servers
    ADD CONSTRAINT uq_virtual_servers_tenant_row UNIQUE (tenant_id, id);


--
-- Name: usage_alerts usage_alerts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_alerts
    ADD CONSTRAINT usage_alerts_pkey PRIMARY KEY (id);


--
-- Name: usage_import_checkpoints usage_import_checkpoints_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_checkpoints
    ADD CONSTRAINT usage_import_checkpoints_pkey PRIMARY KEY (connector_id);


--
-- Name: usage_import_connectors usage_import_connectors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_connectors
    ADD CONSTRAINT usage_import_connectors_pkey PRIMARY KEY (id);


--
-- Name: usage_import_run_logs usage_import_run_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_run_logs
    ADD CONSTRAINT usage_import_run_logs_pkey PRIMARY KEY (id);


--
-- Name: usage_import_supersessions usage_import_supersessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_supersessions
    ADD CONSTRAINT usage_import_supersessions_pkey PRIMARY KEY (id);


--
-- Name: usage_log_dead_letters usage_log_dead_letters_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_log_dead_letters
    ADD CONSTRAINT usage_log_dead_letters_pkey PRIMARY KEY (id);


--
-- Name: usage_logs usage_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_logs
    ADD CONSTRAINT usage_logs_pkey PRIMARY KEY (id);


--
-- Name: usage_logs usage_logs_request_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_logs
    ADD CONSTRAINT usage_logs_request_id_key UNIQUE (request_id);


--
-- Name: video_generation_jobs video_generation_jobs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.video_generation_jobs
    ADD CONSTRAINT video_generation_jobs_pkey PRIMARY KEY (id);


--
-- Name: virtual_servers virtual_servers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.virtual_servers
    ADD CONSTRAINT virtual_servers_pkey PRIMARY KEY (id);


--
-- Name: whole_exports whole_exports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.whole_exports
    ADD CONSTRAINT whole_exports_pkey PRIMARY KEY (id);


--
-- Name: witnesses witnesses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.witnesses
    ADD CONSTRAINT witnesses_pkey PRIMARY KEY (id);


--
-- Name: ix_a2a_push_configs_task; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_push_configs_task ON public.a2a_push_notification_configs USING btree (task_id);


--
-- Name: ix_a2a_push_configs_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_push_configs_tenant ON public.a2a_push_notification_configs USING btree (tenant_id);


--
-- Name: ix_a2a_tasks_tenant_actor_agent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_actor_agent_id ON public.a2a_tasks USING btree (tenant_id, actor_agent_id);


--
-- Name: ix_a2a_tasks_tenant_api_key_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_api_key_id ON public.a2a_tasks USING btree (tenant_id, api_key_id);


--
-- Name: ix_a2a_tasks_tenant_context; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_context ON public.a2a_tasks USING btree (tenant_id, context_id, status_timestamp);


--
-- Name: ix_a2a_tasks_tenant_gateway_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_gateway_user_id ON public.a2a_tasks USING btree (tenant_id, gateway_user_id);


--
-- Name: ix_a2a_tasks_tenant_idp_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_idp_user_id ON public.a2a_tasks USING btree (tenant_id, idp_user_id);


--
-- Name: ix_a2a_tasks_tenant_state; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_state ON public.a2a_tasks USING btree (tenant_id, state, status_timestamp);


--
-- Name: ix_a2a_tasks_tenant_status_ts; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_status_ts ON public.a2a_tasks USING btree (tenant_id, status_timestamp);


--
-- Name: ix_a2a_tasks_tenant_subject_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_a2a_tasks_tenant_subject_id ON public.a2a_tasks USING btree (tenant_id, subject_id);


--
-- Name: ix_acs_policy_attachments_bindings; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_acs_policy_attachments_bindings ON public.acs_policy_attachments USING gin (annotator_bindings jsonb_path_ops);


--
-- Name: ix_acs_policy_attachments_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_acs_policy_attachments_group ON public.acs_policy_attachments USING btree (tenant_id, group_id, enabled, "position");


--
-- Name: ix_action_records_action_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_action_records_action_id ON public.action_records USING btree (tenant_id, ((record ->> 'action_id'::text)));


--
-- Name: ix_action_records_chain_parent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_action_records_chain_parent ON public.action_records USING btree (chain_parent_record_id) INCLUDE (record_id, chain_relation, tenant_id, "timestamp") WHERE (chain_parent_record_id IS NOT NULL);


--
-- Name: ix_action_records_human_disposed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_action_records_human_disposed ON public.action_records USING btree (tenant_id, "timestamp") WHERE human_disposed;


--
-- Name: ix_action_records_run; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_action_records_run ON public.action_records USING btree (tenant_id, root_task_id);


--
-- Name: ix_action_records_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_action_records_system ON public.action_records USING btree (tenant_id, ai_system_id, "timestamp");


--
-- Name: ix_action_records_tenant_ts; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_action_records_tenant_ts ON public.action_records USING btree (tenant_id, "timestamp");


--
-- Name: ix_action_records_verdict; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_action_records_verdict ON public.action_records USING btree (tenant_id, verdict);


--
-- Name: ix_admin_device_authorizations_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_device_authorizations_expires_at ON public.admin_device_authorizations USING btree (expires_at);


--
-- Name: ix_admin_invitations_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_invitations_tenant ON public.admin_invitations USING btree (tenant_id, created_at);


--
-- Name: ix_admin_invitations_try_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_invitations_try_at ON public.admin_invitations USING btree (try_at);


--
-- Name: ix_admin_mfa_resets_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_mfa_resets_tenant ON public.admin_mfa_resets USING btree (tenant_id, requested_at);


--
-- Name: ix_admin_passkey_challenges_ends; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_passkey_challenges_ends ON public.admin_passkey_challenges USING btree (ends_at);


--
-- Name: ix_admin_passkeys_admin; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_passkeys_admin ON public.admin_passkeys USING btree (principal, admin_id);


--
-- Name: ix_admin_passkeys_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_passkeys_tenant ON public.admin_passkeys USING btree (tenant_id);


--
-- Name: ix_admin_recovery_codes_admin; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_recovery_codes_admin ON public.admin_recovery_codes USING btree (principal, admin_id);


--
-- Name: ix_admin_stream_tickets_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_admin_stream_tickets_expires_at ON public.admin_stream_tickets USING btree (expires_at);


--
-- Name: ix_agent_card_caps_card; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_card_caps_card ON public.agent_card_capabilities USING btree (agent_card_id);


--
-- Name: ix_agent_card_caps_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_card_caps_name ON public.agent_card_capabilities USING btree (capability_name);


--
-- Name: ix_agent_cards_extensions_gin; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_cards_extensions_gin ON public.agent_cards USING gin (extensions);


--
-- Name: ix_agent_cards_health_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_cards_health_status ON public.agent_cards USING btree (tenant_id, health_status);


--
-- Name: ix_agent_cards_serving_agent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_cards_serving_agent ON public.agent_cards USING btree (tenant_id, serving_agent_id);


--
-- Name: ix_agent_cards_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_cards_tenant ON public.agent_cards USING btree (tenant_id);


--
-- Name: ix_agent_cards_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_cards_tenant_enabled ON public.agent_cards USING btree (tenant_id, enabled);


--
-- Name: ix_agent_cards_trust_tier; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_cards_trust_tier ON public.agent_cards USING btree (tenant_id, trust_tier);


--
-- Name: ix_agent_certificate_denials_agent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_certificate_denials_agent ON public.agent_certificate_denials USING btree (agent_id);


--
-- Name: ix_agent_grants_agent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_grants_agent ON public.agent_grants USING btree (agent_id);


--
-- Name: ix_agent_grants_tenant_agent_action; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_grants_tenant_agent_action ON public.agent_grants USING btree (tenant_id, agent_id, action_type);


--
-- Name: ix_agent_identities_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_identities_tenant ON public.agent_identities USING btree (tenant_id);


--
-- Name: ix_agent_identities_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_identities_tenant_status ON public.agent_identities USING btree (tenant_id, status);


--
-- Name: ix_agent_identity_approval_history_agent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_identity_approval_history_agent ON public.agent_identity_approval_history USING btree (tenant_id, agent_id, valid_from);


--
-- Name: ix_agent_implementation_releases_last_seen; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_implementation_releases_last_seen ON public.agent_implementation_releases USING btree (tenant_id, agent_id, last_seen_at);


--
-- Name: ix_agent_skill_activations_tenant_content; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_activations_tenant_content ON public.agent_skill_activations USING btree (tenant_id, content_hash, issued_at);


--
-- Name: ix_agent_skill_activations_tenant_run; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_activations_tenant_run ON public.agent_skill_activations USING btree (tenant_id, root_task_id);


--
-- Name: ix_agent_skill_activations_tenant_skill; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_activations_tenant_skill ON public.agent_skill_activations USING btree (tenant_id, skill_id);


--
-- Name: ix_agent_skill_active_versions_agent_skill_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_active_versions_agent_skill_id ON public.agent_skill_active_versions USING btree (agent_skill_id);


--
-- Name: ix_agent_skill_assets_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_assets_hash ON public.agent_skill_assets USING btree (content_hash);


--
-- Name: ix_agent_skill_assets_skill_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_assets_skill_type ON public.agent_skill_assets USING btree (skill_id, asset_type);


--
-- Name: ix_agent_skill_assets_tenant_skill; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_assets_tenant_skill ON public.agent_skill_assets USING btree (tenant_id, skill_id);


--
-- Name: ix_agent_skill_blocks_tenant_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_blocks_tenant_created ON public.agent_skill_blocks USING btree (tenant_id, created_at);


--
-- Name: ix_agent_skill_deps_parent_order; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_deps_parent_order ON public.agent_skill_dependencies USING btree (parent_skill_id, execution_order);


--
-- Name: ix_agent_skill_deps_tenant_dependency; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_deps_tenant_dependency ON public.agent_skill_dependencies USING btree (tenant_id, dependency_skill_id);


--
-- Name: ix_agent_skill_deps_tenant_parent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_deps_tenant_parent ON public.agent_skill_dependencies USING btree (tenant_id, parent_skill_id);


--
-- Name: ix_agent_skill_distribution_clearances_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_distribution_clearances_tenant_id ON public.agent_skill_distribution_clearances USING btree (tenant_id);


--
-- Name: ix_agent_skill_resources_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_resources_hash ON public.agent_skill_resources USING btree (content_hash);


--
-- Name: ix_agent_skill_resources_skill_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_resources_skill_type ON public.agent_skill_resources USING btree (skill_id, resource_type);


--
-- Name: ix_agent_skill_resources_tenant_skill; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_resources_tenant_skill ON public.agent_skill_resources USING btree (tenant_id, skill_id);


--
-- Name: ix_agent_skill_scripts_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_scripts_hash ON public.agent_skill_scripts USING btree (script_hash);


--
-- Name: ix_agent_skill_scripts_tenant_mode; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_scripts_tenant_mode ON public.agent_skill_scripts USING btree (tenant_id, execution_mode);


--
-- Name: ix_agent_skill_scripts_tenant_skill; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skill_scripts_tenant_skill ON public.agent_skill_scripts USING btree (tenant_id, skill_id);


--
-- Name: ix_agent_skills_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_hash ON public.agent_skills USING btree (skill_md_hash);


--
-- Name: ix_agent_skills_parent_version_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_parent_version_id ON public.agent_skills USING btree (parent_version_id);


--
-- Name: ix_agent_skills_source_repo_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_source_repo_id ON public.agent_skills USING btree (source_repo_id);


--
-- Name: ix_agent_skills_tenant_bundle_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_bundle_digest ON public.agent_skills USING btree (tenant_id, bundle_digest);


--
-- Name: ix_agent_skills_tenant_content_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_content_hash ON public.agent_skills USING btree (tenant_id, content_hash);


--
-- Name: ix_agent_skills_tenant_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_created ON public.agent_skills USING btree (tenant_id, created_at);


--
-- Name: ix_agent_skills_tenant_enabled_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_enabled_status ON public.agent_skills USING btree (tenant_id, enabled, status);


--
-- Name: ix_agent_skills_tenant_last_executed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_last_executed ON public.agent_skills USING btree (tenant_id, last_executed_at);


--
-- Name: ix_agent_skills_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_name ON public.agent_skills USING btree (tenant_id, name);


--
-- Name: ix_agent_skills_tenant_name_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_name_status ON public.agent_skills USING btree (tenant_id, name, status);


--
-- Name: ix_agent_skills_tenant_original_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_original_digest ON public.agent_skills USING btree (tenant_id, original_digest) WHERE (original_digest IS NOT NULL);


--
-- Name: ix_agent_skills_tenant_source_repository; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_agent_skills_tenant_source_repository ON public.agent_skills USING btree (tenant_id, source_repository text_pattern_ops) WHERE (source_repository IS NOT NULL);


--
-- Name: ix_ai_asset_factsheets_tenant_asset_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_asset_factsheets_tenant_asset_created ON public.ai_asset_factsheets USING btree (tenant_id, asset_id, created_at);


--
-- Name: ix_ai_assets_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_assets_tenant ON public.ai_assets USING btree (tenant_id);


--
-- Name: ix_ai_assets_tenant_kind; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_assets_tenant_kind ON public.ai_assets USING btree (tenant_id, asset_kind);


--
-- Name: ix_ai_assets_tenant_lifecycle; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_assets_tenant_lifecycle ON public.ai_assets USING btree (tenant_id, lifecycle_stage);


--
-- Name: ix_ai_assets_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_assets_tenant_status ON public.ai_assets USING btree (tenant_id, status);


--
-- Name: ix_ai_sys_compliance_profiles_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_sys_compliance_profiles_tenant ON public.ai_system_compliance_profiles USING btree (tenant_id);


--
-- Name: ix_ai_system_assurance_reports_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_assurance_reports_ai_system_id ON public.ai_system_assurance_reports USING btree (ai_system_id);


--
-- Name: ix_ai_system_assurance_reports_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_assurance_reports_tenant_id ON public.ai_system_assurance_reports USING btree (tenant_id);


--
-- Name: ix_ai_system_baselines_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_baselines_system ON public.ai_system_baselines USING btree (tenant_id, ai_system_id, state);


--
-- Name: ix_ai_system_change_previews_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_change_previews_ai_system_id ON public.ai_system_change_previews USING btree (ai_system_id);


--
-- Name: ix_ai_system_change_previews_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_change_previews_tenant_id ON public.ai_system_change_previews USING btree (tenant_id);


--
-- Name: ix_ai_system_contracts_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_contracts_ai_system_id ON public.ai_system_contracts USING btree (ai_system_id);


--
-- Name: ix_ai_system_contracts_system_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_contracts_system_status ON public.ai_system_contracts USING btree (tenant_id, ai_system_id, status);


--
-- Name: ix_ai_system_contracts_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_contracts_tenant_id ON public.ai_system_contracts USING btree (tenant_id);


--
-- Name: ix_ai_system_dependencies_target; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_dependencies_target ON public.ai_system_dependencies USING btree (tenant_id, depends_on_system_id);


--
-- Name: ix_ai_system_evidence_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_evidence_ai_system_id ON public.ai_system_evidence USING btree (ai_system_id);


--
-- Name: ix_ai_system_evidence_dependency; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_evidence_dependency ON public.ai_system_evidence USING btree (dependency_id);


--
-- Name: ix_ai_system_evidence_kind; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_evidence_kind ON public.ai_system_evidence USING btree (tenant_id, ai_system_id, kind);


--
-- Name: ix_ai_system_evidence_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_evidence_system ON public.ai_system_evidence USING btree (tenant_id, ai_system_id);


--
-- Name: ix_ai_system_evidence_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_evidence_tenant_id ON public.ai_system_evidence USING btree (tenant_id);


--
-- Name: ix_ai_system_health_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_health_ai_system_id ON public.ai_system_health USING btree (ai_system_id);


--
-- Name: ix_ai_system_health_state; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_health_state ON public.ai_system_health USING btree (tenant_id, health_state);


--
-- Name: ix_ai_system_health_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_health_tenant_id ON public.ai_system_health USING btree (tenant_id);


--
-- Name: ix_ai_system_incident_window_findings_event; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_incident_window_findings_event ON public.ai_system_incident_window_findings USING btree (drift_event_id);


--
-- Name: ix_ai_system_incident_windows_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_incident_windows_scope ON public.ai_system_incident_windows USING btree (tenant_id, ai_system_id, starts_at);


--
-- Name: ix_ai_system_lifecycle_events_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_lifecycle_events_system ON public.ai_system_lifecycle_events USING btree (tenant_id, ai_system_id, created_at);


--
-- Name: ix_ai_system_liveness_tenant_mode; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_liveness_tenant_mode ON public.ai_system_liveness_expectations USING btree (tenant_id, mode, enabled);


--
-- Name: ix_ai_system_reach_rules_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_reach_rules_system ON public.ai_system_reach_rules USING btree (tenant_id, ai_system_id);


--
-- Name: ix_ai_system_replay_cases_suite_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_replay_cases_suite_id ON public.ai_system_replay_cases USING btree (suite_id);


--
-- Name: ix_ai_system_replay_cases_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_replay_cases_tenant_id ON public.ai_system_replay_cases USING btree (tenant_id);


--
-- Name: ix_ai_system_replay_runs_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_replay_runs_ai_system_id ON public.ai_system_replay_runs USING btree (ai_system_id);


--
-- Name: ix_ai_system_replay_runs_suite_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_replay_runs_suite_id ON public.ai_system_replay_runs USING btree (suite_id);


--
-- Name: ix_ai_system_replay_runs_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_replay_runs_tenant_id ON public.ai_system_replay_runs USING btree (tenant_id);


--
-- Name: ix_ai_system_replay_suites_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_replay_suites_ai_system_id ON public.ai_system_replay_suites USING btree (ai_system_id);


--
-- Name: ix_ai_system_replay_suites_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_replay_suites_tenant_id ON public.ai_system_replay_suites USING btree (tenant_id);


--
-- Name: ix_ai_system_response_policies_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_response_policies_ai_system_id ON public.ai_system_response_policies USING btree (ai_system_id);


--
-- Name: ix_ai_system_response_policies_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_response_policies_tenant_id ON public.ai_system_response_policies USING btree (tenant_id);


--
-- Name: ix_ai_system_run_feedback_run; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_run_feedback_run ON public.ai_system_run_feedback USING btree (tenant_id, root_task_id);


--
-- Name: ix_ai_system_run_feedback_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_run_feedback_tenant_id ON public.ai_system_run_feedback USING btree (tenant_id);


--
-- Name: ix_ai_system_run_feedback_triage; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_run_feedback_triage ON public.ai_system_run_feedback USING btree (tenant_id, score, created_at);


--
-- Name: ix_ai_system_run_scopes_declared; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_run_scopes_declared ON public.ai_system_run_scopes USING btree (declared_at);


--
-- Name: ix_ai_system_run_segments_root_first; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_run_segments_root_first ON public.ai_system_run_segments USING btree (tenant_id, root_system_id, first_action_at);


--
-- Name: ix_ai_system_run_segments_system_caller; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_run_segments_system_caller ON public.ai_system_run_segments USING btree (tenant_id, segment_system_id, caller_system_id);


--
-- Name: ix_ai_system_run_segments_system_first; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_run_segments_system_first ON public.ai_system_run_segments USING btree (tenant_id, segment_system_id, first_action_at);


--
-- Name: ix_ai_system_runs_actor; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_runs_actor ON public.ai_system_runs USING btree (tenant_id, actor_type, actor_id);


--
-- Name: ix_ai_system_runs_contract; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_runs_contract ON public.ai_system_runs USING btree (tenant_id, contract_hash);


--
-- Name: ix_ai_system_runs_group_started; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_runs_group_started ON public.ai_system_runs USING btree (tenant_id, resource_group_id, started_at);


--
-- Name: ix_ai_system_runs_system_started; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_runs_system_started ON public.ai_system_runs USING btree (tenant_id, ai_system_id, started_at);


--
-- Name: ix_ai_system_runs_tenant_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_runs_tenant_source ON public.ai_system_runs USING btree (tenant_id, source);


--
-- Name: ix_ai_system_runs_terminal; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_runs_terminal ON public.ai_system_runs USING btree (tenant_id, terminal_state, started_at);


--
-- Name: ix_ai_system_runs_tool_sig; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ai_system_runs_tool_sig ON public.ai_system_runs USING btree (tenant_id, ai_system_id, tool_signature);


--
-- Name: ix_api_keys_agent_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_agent_id ON public.api_keys USING btree (agent_id);


--
-- Name: ix_api_keys_group_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_group_id ON public.api_keys USING btree (group_id);


--
-- Name: ix_api_keys_key_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_key_hash ON public.api_keys USING btree (key_hash);


--
-- Name: ix_api_keys_key_prefix; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_key_prefix ON public.api_keys USING btree (key_prefix);


--
-- Name: ix_api_keys_last_used; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_last_used ON public.api_keys USING btree (last_used_at);


--
-- Name: ix_api_keys_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_enabled ON public.api_keys USING btree (tenant_id, enabled);


--
-- Name: ix_api_keys_tenant_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_expires ON public.api_keys USING btree (tenant_id, expires_at);


--
-- Name: ix_api_keys_tenant_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_group ON public.api_keys USING btree (tenant_id, group_id);


--
-- Name: ix_api_keys_tenant_group_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_group_enabled ON public.api_keys USING btree (tenant_id, group_id, enabled);


--
-- Name: ix_api_keys_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_id ON public.api_keys USING btree (tenant_id);


--
-- Name: ix_api_keys_tenant_revoked; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_revoked ON public.api_keys USING btree (tenant_id, revoked);


--
-- Name: ix_api_keys_tenant_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_scope ON public.api_keys USING btree (tenant_id, scope);


--
-- Name: ix_api_keys_tenant_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_tenant_user ON public.api_keys USING btree (tenant_id, user_id);


--
-- Name: ix_api_keys_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_user_id ON public.api_keys USING btree (user_id);


--
-- Name: ix_argument_policies_tenant_surface; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_argument_policies_tenant_surface ON public.argument_policies USING btree (tenant_id, surface);


--
-- Name: ix_assurance_check_results_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_check_results_tenant_id ON public.assurance_check_results USING btree (tenant_id);


--
-- Name: ix_assurance_check_reviews_queue; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_check_reviews_queue ON public.assurance_check_reviews USING btree (tenant_id, status, week);


--
-- Name: ix_assurance_check_reviews_seal_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_check_reviews_seal_due ON public.assurance_check_reviews USING btree (seal_next_attempt_at) WHERE ((seal_state)::text = 'pending'::text);


--
-- Name: ix_assurance_check_rubrics_seal_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_check_rubrics_seal_due ON public.assurance_check_rubrics USING btree (seal_next_attempt_at) WHERE ((seal_state)::text = 'pending'::text);


--
-- Name: ix_assurance_check_rubrics_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_check_rubrics_tenant ON public.assurance_check_rubrics USING btree (tenant_id);


--
-- Name: ix_assurance_check_versions_check_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_check_versions_check_id ON public.assurance_check_versions USING btree (check_id);


--
-- Name: ix_assurance_check_versions_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_check_versions_tenant_id ON public.assurance_check_versions USING btree (tenant_id);


--
-- Name: ix_assurance_checks_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_checks_tenant_id ON public.assurance_checks USING btree (tenant_id);


--
-- Name: ix_assurance_digests_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_digests_tenant_id ON public.assurance_digests USING btree (tenant_id);


--
-- Name: ix_assurance_inbox_events_item_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_inbox_events_item_id ON public.assurance_inbox_events USING btree (item_id);


--
-- Name: ix_assurance_inbox_events_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_inbox_events_tenant_id ON public.assurance_inbox_events USING btree (tenant_id);


--
-- Name: ix_assurance_inbox_items_ai_system_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_inbox_items_ai_system_id ON public.assurance_inbox_items USING btree (ai_system_id);


--
-- Name: ix_assurance_inbox_items_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_inbox_items_tenant_id ON public.assurance_inbox_items USING btree (tenant_id);


--
-- Name: ix_assurance_reports_system_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_assurance_reports_system_created ON public.ai_system_assurance_reports USING btree (tenant_id, ai_system_id, created_at);


--
-- Name: ix_audit_chain_checkpoints_chain; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_audit_chain_checkpoints_chain ON public.audit_chain_checkpoints USING btree (chain_id, seq_end);


--
-- Name: ix_audit_chain_prunes_chain_range; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_audit_chain_prunes_chain_range ON public.audit_chain_prunes USING btree (chain_id, seq_min, seq_max);


--
-- Name: ix_audit_chain_prunes_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_audit_chain_prunes_tenant ON public.audit_chain_prunes USING btree (tenant_id, pruned_at);


--
-- Name: ix_audit_export_dest_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_audit_export_dest_tenant_enabled ON public.audit_export_destinations USING btree (tenant_id, enabled);


--
-- Name: ix_audit_export_dest_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_audit_export_dest_tenant_id ON public.audit_export_destinations USING btree (tenant_id);


--
-- Name: ix_audit_export_destinations_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_audit_export_destinations_tenant_id ON public.audit_export_destinations USING btree (tenant_id);


--
-- Name: ix_batch_job_provider_batch_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_provider_batch_id ON public.batch_jobs USING btree (provider_batch_id);


--
-- Name: ix_batch_job_tenant_agent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_tenant_agent ON public.batch_jobs USING btree (tenant_id, agent_id, created_at);


--
-- Name: ix_batch_job_tenant_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_tenant_created ON public.batch_jobs USING btree (tenant_id, created_at);


--
-- Name: ix_batch_job_tenant_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_tenant_group ON public.batch_jobs USING btree (tenant_id, resource_group_id, created_at);


--
-- Name: ix_batch_job_tenant_model; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_tenant_model ON public.batch_jobs USING btree (tenant_id, llm_model_id, created_at);


--
-- Name: ix_batch_job_tenant_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_tenant_provider ON public.batch_jobs USING btree (tenant_id, provider, created_at);


--
-- Name: ix_batch_job_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_tenant_status ON public.batch_jobs USING btree (tenant_id, status, created_at);


--
-- Name: ix_batch_job_tenant_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_job_tenant_user ON public.batch_jobs USING btree (tenant_id, user_id, created_at);


--
-- Name: ix_batch_req_custom_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_req_custom_id ON public.batch_requests USING btree (tenant_id, batch_job_id, custom_id);


--
-- Name: ix_batch_req_job_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_req_job_status ON public.batch_requests USING btree (batch_job_id, status);


--
-- Name: ix_batch_req_tenant_job; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_batch_req_tenant_job ON public.batch_requests USING btree (tenant_id, batch_job_id, created_at);


--
-- Name: ix_ccs_last_seen; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ccs_last_seen ON public.credential_client_sightings USING btree (tenant_id, last_seen);


--
-- Name: ix_ccs_noticed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ccs_noticed ON public.credential_client_sightings USING btree (tenant_id, noticed_at);


--
-- Name: ix_change_previews_expiry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_change_previews_expiry ON public.ai_system_change_previews USING btree (expires_at);


--
-- Name: ix_change_previews_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_change_previews_system ON public.ai_system_change_previews USING btree (tenant_id, ai_system_id, created_at);


--
-- Name: ix_ckr_seal_backlog; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ckr_seal_backlog ON public.assurance_check_results USING btree (check_id, seal_state) WHERE ((seal_state)::text = ANY ((ARRAY['pending'::character varying, 'exhausted'::character varying, 'refused'::character varying])::text[]));


--
-- Name: ix_ckr_seal_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ckr_seal_due ON public.assurance_check_results USING btree (seal_next_attempt_at) WHERE ((seal_state)::text = 'pending'::text);


--
-- Name: ix_ckr_tenant_check_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ckr_tenant_check_at ON public.assurance_check_results USING btree (tenant_id, check_id, evaluated_at);


--
-- Name: ix_cloud_entra_applications_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_entra_applications_tenant ON public.cloud_entra_applications USING btree (tenant_id);


--
-- Name: ix_cloud_idempotency_keys_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_idempotency_keys_created_at ON public.cloud_idempotency_keys USING btree (created_at);


--
-- Name: ix_cloud_idempotency_keys_customer; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_idempotency_keys_customer ON public.cloud_idempotency_keys USING btree (customer_id, operation, created_at);


--
-- Name: ix_cloud_jobs_customer; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_jobs_customer ON public.cloud_jobs USING btree (customer_id, kind, requested_at);


--
-- Name: ix_cloud_jobs_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_jobs_status ON public.cloud_jobs USING btree (status, claimed_until);


--
-- Name: ix_cloud_tenants_steps_due_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_tenants_steps_due_at ON public.cloud_tenants USING btree (steps_due_at);


--
-- Name: ix_cloud_token_uses_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_token_uses_expires_at ON public.cloud_token_uses USING btree (expires_at);


--
-- Name: ix_cloud_usage_days_day; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cloud_usage_days_day ON public.cloud_usage_days USING btree (day, customer_id);


--
-- Name: ix_cns_last_seen; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cns_last_seen ON public.credential_network_sightings USING btree (tenant_id, last_seen);


--
-- Name: ix_cns_noticed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cns_noticed ON public.credential_network_sightings USING btree (tenant_id, noticed_at);


--
-- Name: ix_compliance_doc_exports_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_compliance_doc_exports_system ON public.compliance_documentation_exports USING btree (tenant_id, ai_system_id, created_at);


--
-- Name: ix_compliance_incident_events_incident; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_compliance_incident_events_incident ON public.compliance_incident_events USING btree (incident_id, at);


--
-- Name: ix_compliance_incidents_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_compliance_incidents_tenant ON public.compliance_incidents USING btree (tenant_id, status, became_aware_at);


--
-- Name: ix_compliance_reports_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_compliance_reports_tenant ON public.compliance_reports USING btree (tenant_id, created_at);


--
-- Name: ix_config_ownership_tenant_stack; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_config_ownership_tenant_stack ON public.config_ownership USING btree (tenant_id, stack);


--
-- Name: ix_cost_rollup_daily_tenant_day; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cost_rollup_daily_tenant_day ON public.cost_rollup_daily USING btree (tenant_id, day);


--
-- Name: ix_cost_rollup_pruned_daily_tenant_day; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_cost_rollup_pruned_daily_tenant_day ON public.cost_rollup_pruned_daily USING btree (tenant_id, day);


--
-- Name: ix_ctr_config; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ctr_config ON public.semantic_cache_tool_rules USING btree (cache_config_id);


--
-- Name: ix_ctr_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ctr_tenant ON public.semantic_cache_tool_rules USING btree (tenant_id);


--
-- Name: ix_data_erasure_events_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_data_erasure_events_tenant ON public.data_erasure_events USING btree (tenant_id, requested_at);


--
-- Name: ix_dcr_initial_access_tokens_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_dcr_initial_access_tokens_idp ON public.dcr_initial_access_tokens USING btree (tenant_id, idp_id);


--
-- Name: ix_disclosure_records_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_disclosure_records_tenant ON public.disclosure_records USING btree (tenant_id, created_at);


--
-- Name: ix_discovered_assets_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovered_assets_tenant ON public.discovered_assets USING btree (tenant_id);


--
-- Name: ix_discovered_assets_tenant_device; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovered_assets_tenant_device ON public.discovered_assets USING btree (tenant_id, device_id);


--
-- Name: ix_discovered_assets_tenant_gov; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovered_assets_tenant_gov ON public.discovered_assets USING btree (tenant_id, governance_status);


--
-- Name: ix_discovered_assets_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovered_assets_tenant_status ON public.discovered_assets USING btree (tenant_id, status);


--
-- Name: ix_discovered_assets_tenant_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovered_assets_tenant_type ON public.discovered_assets USING btree (tenant_id, asset_type);


--
-- Name: ix_discovery_events_asset_key; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovery_events_asset_key ON public.discovery_events USING btree (tenant_id, asset_key);


--
-- Name: ix_discovery_events_tenant_received; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovery_events_tenant_received ON public.discovery_events USING btree (tenant_id, received_at);


--
-- Name: ix_discovery_evidence_asset; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovery_evidence_asset ON public.discovery_evidence USING btree (discovered_asset_id);


--
-- Name: ix_discovery_evidence_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_discovery_evidence_tenant ON public.discovery_evidence USING btree (tenant_id);


--
-- Name: ix_docker_deployments_tenant_deployed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_deployed ON public.docker_deployments USING btree (tenant_id, deployed_at);


--
-- Name: ix_docker_deployments_tenant_github; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_github ON public.docker_deployments USING btree (tenant_id, github_repo);


--
-- Name: ix_docker_deployments_tenant_health; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_health ON public.docker_deployments USING btree (tenant_id, health_status, consecutive_failures);


--
-- Name: ix_docker_deployments_tenant_image; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_image ON public.docker_deployments USING btree (tenant_id, image_id);


--
-- Name: ix_docker_deployments_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_name ON public.docker_deployments USING btree (tenant_id, deployment_name);


--
-- Name: ix_docker_deployments_tenant_server; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_server ON public.docker_deployments USING btree (tenant_id, mcp_server_id);


--
-- Name: ix_docker_deployments_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_status ON public.docker_deployments USING btree (tenant_id, status);


--
-- Name: ix_docker_deployments_tenant_stopped; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_deployments_tenant_stopped ON public.docker_deployments USING btree (tenant_id, last_stopped_at);


--
-- Name: ix_docker_images_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_images_tenant_active ON public.docker_images USING btree (tenant_id, is_active);


--
-- Name: ix_docker_images_tenant_build_method; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_images_tenant_build_method ON public.docker_images USING btree (tenant_id, build_method);


--
-- Name: ix_docker_images_tenant_github; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_images_tenant_github ON public.docker_images USING btree (tenant_id, github_repo);


--
-- Name: ix_docker_images_tenant_imported; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_images_tenant_imported ON public.docker_images USING btree (tenant_id, imported_at);


--
-- Name: ix_docker_images_tenant_last_used; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_images_tenant_last_used ON public.docker_images USING btree (tenant_id, last_used);


--
-- Name: ix_docker_images_tenant_repo; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_images_tenant_repo ON public.docker_images USING btree (tenant_id, repository);


--
-- Name: ix_docker_images_tenant_repo_tag; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_docker_images_tenant_repo_tag ON public.docker_images USING btree (tenant_id, repository, tag);


--
-- Name: ix_drift_class; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_drift_class ON public.ai_system_drift_events USING btree (tenant_id, drift_class, detected_at);


--
-- Name: ix_drift_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_drift_status ON public.ai_system_drift_events USING btree (tenant_id, status, detected_at);


--
-- Name: ix_drift_system_detected; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_drift_system_detected ON public.ai_system_drift_events USING btree (tenant_id, ai_system_id, detected_at);


--
-- Name: ix_ecs_deployments_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ecs_deployments_tenant_id ON public.ecs_deployments USING btree (tenant_id);


--
-- Name: ix_ecs_deployments_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ecs_deployments_tenant_status ON public.ecs_deployments USING btree (tenant_id, status);


--
-- Name: ix_end_user_group_members_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_group_members_group ON public.end_user_group_members USING btree (end_user_group_id);


--
-- Name: ix_end_user_group_members_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_group_members_user ON public.end_user_group_members USING btree (end_user_id);


--
-- Name: ix_end_user_groups_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_created_at ON public.resource_groups USING btree (tenant_id, created_at);


--
-- Name: ix_end_user_groups_hierarchy_level; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_hierarchy_level ON public.resource_groups USING btree (tenant_id, hierarchy_level);


--
-- Name: ix_end_user_groups_hierarchy_path; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_hierarchy_path ON public.resource_groups USING btree (hierarchy_path);


--
-- Name: ix_end_user_groups_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_idp ON public.end_user_groups USING btree (idp_server_id);


--
-- Name: ix_end_user_groups_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_source ON public.end_user_groups USING btree (source);


--
-- Name: ix_end_user_groups_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant ON public.end_user_groups USING btree (tenant_id);


--
-- Name: ix_end_user_groups_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant_active ON public.resource_groups USING btree (tenant_id, is_active);


--
-- Name: ix_end_user_groups_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant_id ON public.end_user_groups USING btree (tenant_id);


--
-- Name: ix_end_user_groups_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant_name ON public.resource_groups USING btree (tenant_id, name);


--
-- Name: ix_end_user_groups_tenant_parent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant_parent ON public.resource_groups USING btree (tenant_id, parent_group_id);


--
-- Name: ix_end_user_groups_tenant_root; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant_root ON public.resource_groups USING btree (tenant_id, parent_group_id) WHERE (parent_group_id IS NULL);


--
-- Name: ix_end_user_groups_tenant_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant_type ON public.resource_groups USING btree (tenant_id, group_type);


--
-- Name: ix_end_user_groups_tenant_type_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_groups_tenant_type_active ON public.resource_groups USING btree (tenant_id, group_type, is_active);


--
-- Name: ix_end_user_idp_links_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_idp_links_idp ON public.end_user_idp_links USING btree (idp_server_id);


--
-- Name: ix_end_user_mfa_resets_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_mfa_resets_tenant ON public.end_user_mfa_resets USING btree (tenant_id, requested_at);


--
-- Name: ix_end_user_recovery_codes_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_recovery_codes_user ON public.end_user_recovery_codes USING btree (tenant_id, end_user_id);


--
-- Name: ix_end_user_revoked_tokens_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_user_revoked_tokens_expires_at ON public.end_user_revoked_tokens USING btree (expires_at);


--
-- Name: ix_end_users_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_active ON public.end_users USING btree (tenant_id, is_active);


--
-- Name: ix_end_users_tenant_active_verified; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_active_verified ON public.end_users USING btree (tenant_id, is_active, is_verified);


--
-- Name: ix_end_users_tenant_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_created ON public.end_users USING btree (tenant_id, created_at);


--
-- Name: ix_end_users_tenant_email; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_email ON public.end_users USING btree (tenant_id, email);


--
-- Name: ix_end_users_tenant_last_login; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_last_login ON public.end_users USING btree (tenant_id, last_login);


--
-- Name: ix_end_users_tenant_primary_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_primary_group ON public.end_users USING btree (tenant_id, primary_group_id);


--
-- Name: ix_end_users_tenant_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_role ON public.end_users USING btree (tenant_id, role_id);


--
-- Name: ix_end_users_tenant_username; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_username ON public.end_users USING btree (tenant_id, username);


--
-- Name: ix_end_users_tenant_verified; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_end_users_tenant_verified ON public.end_users USING btree (tenant_id, is_verified);


--
-- Name: ix_evidence_bundles_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_evidence_bundles_tenant ON public.evidence_bundles USING btree (tenant_id, created_at);


--
-- Name: ix_evidence_receipts_head; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_evidence_receipts_head ON public.evidence_receipts USING btree (tree_head_id);


--
-- Name: ix_evidence_tree_heads_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_evidence_tree_heads_tenant ON public.evidence_tree_heads USING btree (tenant_id, issued_at);


--
-- Name: ix_external_findings_recent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_external_findings_recent ON public.external_findings USING btree (tenant_id, credential_id, first_received_at);


--
-- Name: ix_external_findings_system_recent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_external_findings_system_recent ON public.external_findings USING btree (tenant_id, source, ai_system_id, first_received_at);


--
-- Name: ix_gate_exceptions_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_gate_exceptions_system ON public.ai_system_gate_exceptions USING btree (tenant_id, ai_system_id, expires_at);


--
-- Name: ix_guardrail_break_glass_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_guardrail_break_glass_tenant ON public.guardrail_break_glass USING btree (tenant_id);


--
-- Name: ix_guardrail_break_glass_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_guardrail_break_glass_tenant_active ON public.guardrail_break_glass USING btree (tenant_id, expires_at) WHERE (deactivated_at IS NULL);


--
-- Name: ix_guardrail_configs_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_guardrail_configs_tenant ON public.guardrail_configs USING btree (tenant_id);


--
-- Name: ix_guardrail_configs_tenant_default; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_guardrail_configs_tenant_default ON public.guardrail_configs USING btree (tenant_id, is_default);


--
-- Name: ix_guardrail_configs_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_guardrail_configs_tenant_name ON public.guardrail_configs USING btree (tenant_id, name);


--
-- Name: ix_health_check_configs_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_health_check_configs_tenant ON public.health_check_configs USING btree (tenant_id);


--
-- Name: ix_hook_decisions_held; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_hook_decisions_held ON public.hook_decisions USING btree (tenant_id, principal_ref) WHERE ((principal_held IS NOT NULL) AND ((principal_held ->> 'restored_at'::text) IS NULL));


--
-- Name: ix_hook_decisions_run; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_hook_decisions_run ON public.hook_decisions USING btree (tenant_id, root_task_id, created_at);


--
-- Name: ix_hook_run_coverage_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_hook_run_coverage_system ON public.hook_run_coverage USING btree (tenant_id, ai_system_id, run_ended_at);


--
-- Name: ix_idp_servers_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_servers_created_at ON public.idp_servers USING btree (tenant_id, created_at);


--
-- Name: ix_idp_servers_tenant_discovery; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_servers_tenant_discovery ON public.idp_servers USING btree (tenant_id, last_discovered, type);


--
-- Name: ix_idp_servers_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_servers_tenant_enabled ON public.idp_servers USING btree (tenant_id, enabled);


--
-- Name: ix_idp_servers_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_servers_tenant_name ON public.idp_servers USING btree (tenant_id, name);


--
-- Name: ix_idp_servers_tenant_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_servers_tenant_type ON public.idp_servers USING btree (tenant_id, type);


--
-- Name: ix_idp_servers_tenant_type_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_servers_tenant_type_enabled ON public.idp_servers USING btree (tenant_id, type, enabled);


--
-- Name: ix_idp_servers_tenant_verified; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_servers_tenant_verified ON public.idp_servers USING btree (tenant_id, verified);


--
-- Name: ix_idp_trust_bundle_sources_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_idp_trust_bundle_sources_idp ON public.idp_trust_bundle_sources USING btree (idp_server_id);


--
-- Name: ix_inbox_source_open; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_inbox_source_open ON public.assurance_inbox_items USING btree (tenant_id, source) WHERE ((source IS NOT NULL) AND ((state)::text <> 'resolved'::text));


--
-- Name: ix_inbox_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_inbox_system ON public.assurance_inbox_items USING btree (tenant_id, ai_system_id, state);


--
-- Name: ix_inbox_triage; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_inbox_triage ON public.assurance_inbox_items USING btree (tenant_id, state, severity, last_seen_at);


--
-- Name: ix_integration_credentials_expiry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_integration_credentials_expiry ON public.integration_credentials USING btree (tenant_id, expires_at);


--
-- Name: ix_integration_token_uses_expiry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_integration_token_uses_expiry ON public.integration_token_uses USING btree (expires_at);


--
-- Name: ix_iso42001_coverage_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_iso42001_coverage_tenant ON public.iso42001_control_coverage USING btree (tenant_id);


--
-- Name: ix_kb_acl_resync_requests_requested; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_acl_resync_requests_requested ON public.kb_acl_resync_requests USING btree (requested_at);


--
-- Name: ix_kb_change_events_collection_seq; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_change_events_collection_seq ON public.kb_change_events USING btree (collection_id, seq);


--
-- Name: ix_kb_connector_credentials_refresh_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_connector_credentials_refresh_due ON public.kb_connector_credentials USING btree (next_refresh_at) WHERE (((credential_kind)::text = 'oauth'::text) AND (next_refresh_at IS NOT NULL));


--
-- Name: ix_kb_connector_run_logs_connector_started; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_connector_run_logs_connector_started ON public.kb_connector_run_logs USING btree (connector_id, started_at);


--
-- Name: ix_kb_connectors_acl_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_connectors_acl_due ON public.kb_connectors USING btree (enabled, next_acl_sync_at) WHERE enabled;


--
-- Name: ix_kb_connectors_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_connectors_due ON public.kb_connectors USING btree (enabled, next_run_at) WHERE enabled;


--
-- Name: ix_kb_connectors_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_connectors_tenant ON public.kb_connectors USING btree (tenant_id);


--
-- Name: ix_kb_identity_tenant_type_principal; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_identity_tenant_type_principal ON public.kb_connector_identity_mappings USING btree (tenant_id, connector_type, source_principal);


--
-- Name: ix_kb_identity_tenant_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_identity_tenant_user ON public.kb_connector_identity_mappings USING btree (tenant_id, end_user_id);


--
-- Name: ix_kb_oauth_states_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_oauth_states_expires ON public.kb_oauth_states USING btree (expires_at);


--
-- Name: ix_kb_reembed_items_document; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_reembed_items_document ON public.kb_reembed_items USING btree (document_id);


--
-- Name: ix_kb_reembed_items_space_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_reembed_items_space_status ON public.kb_reembed_items USING btree (space_id, status);


--
-- Name: ix_kb_source_memberships_member; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kb_source_memberships_member ON public.kb_source_memberships USING btree (tenant_id, member);


--
-- Name: ix_kbc_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbc_tenant ON public.kb_collections USING btree (tenant_id);


--
-- Name: ix_kbc_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_kbc_tenant_name ON public.kb_collections USING btree (tenant_id, name);


--
-- Name: ix_kbch_document; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbch_document ON public.kb_chunks USING btree (document_id);


--
-- Name: ix_kbch_qdrant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbch_qdrant ON public.kb_chunks USING btree (qdrant_point_id);


--
-- Name: ix_kbch_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbch_tenant ON public.kb_chunks USING btree (tenant_id);


--
-- Name: ix_kbd_acl_unindexed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbd_acl_unindexed ON public.kb_documents USING btree (tenant_id, updated_at) WHERE (((status)::text = 'ready'::text) AND (acl_indexed_version < acl_version));


--
-- Name: ix_kbd_collection; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbd_collection ON public.kb_documents USING btree (collection_id);


--
-- Name: ix_kbd_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbd_status ON public.kb_documents USING btree (tenant_id, status);


--
-- Name: ix_kbd_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kbd_tenant ON public.kb_documents USING btree (tenant_id);


--
-- Name: ix_kubernetes_clusters_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kubernetes_clusters_tenant_id ON public.kubernetes_clusters USING btree (tenant_id);


--
-- Name: ix_kubernetes_deployments_deployment_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kubernetes_deployments_deployment_name ON public.kubernetes_deployments USING btree (deployment_name);


--
-- Name: ix_kubernetes_deployments_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_kubernetes_deployments_tenant_id ON public.kubernetes_deployments USING btree (tenant_id);


--
-- Name: ix_llm_catalog_mode; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_catalog_mode ON public.llm_catalog USING btree (mode);


--
-- Name: ix_llm_catalog_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_catalog_provider ON public.llm_catalog USING btree (provider_key);


--
-- Name: ix_llm_catalog_recommended; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_catalog_recommended ON public.llm_catalog USING btree (recommended);


--
-- Name: ix_llm_model_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_created_at ON public.llm_model USING btree (tenant_id, created_at);


--
-- Name: ix_llm_model_health_check; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_health_check ON public.llm_model USING btree (tenant_id, last_health_check);


--
-- Name: ix_llm_model_health_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_health_status ON public.llm_model USING btree (tenant_id, health_status, enabled);


--
-- Name: ix_llm_model_latency; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_latency ON public.llm_model USING btree (tenant_id, avg_latency_ms, enabled);


--
-- Name: ix_llm_model_model_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_model_name ON public.llm_model USING btree (tenant_id, model_name, enabled);


--
-- Name: ix_llm_model_parameters; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_parameters ON public.llm_model USING btree (tenant_id, parameters, enabled);


--
-- Name: ix_llm_model_provider_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_provider_id ON public.llm_model USING btree (tenant_id, provider_id, enabled);


--
-- Name: ix_llm_model_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_model_tenant_enabled ON public.llm_model USING btree (tenant_id, enabled);


--
-- Name: ix_llm_provider_catalog_category; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_provider_catalog_category ON public.llm_provider_catalog USING btree (category);


--
-- Name: ix_llm_providers_icon_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_providers_icon_hash ON public.llm_providers USING btree (icon_hash);


--
-- Name: ix_llm_providers_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_providers_tenant ON public.llm_providers USING btree (tenant_id);


--
-- Name: ix_llm_providers_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_providers_tenant_enabled ON public.llm_providers USING btree (tenant_id, enabled);


--
-- Name: ix_llm_rg_tier_group_tier; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_rg_tier_group_tier ON public.llm_routing_group_tier USING btree (routing_group_id, tier);


--
-- Name: ix_llm_rg_tier_tenant_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_rg_tier_tenant_group ON public.llm_routing_group_tier USING btree (tenant_id, routing_group_id);


--
-- Name: ix_llm_routing_group_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_routing_group_enabled ON public.llm_routing_group USING btree (enabled);


--
-- Name: ix_llm_routing_group_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_routing_group_tenant ON public.llm_routing_group USING btree (tenant_id);


--
-- Name: ix_llm_routing_group_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_routing_group_tenant_enabled ON public.llm_routing_group USING btree (tenant_id, enabled);


--
-- Name: ix_llm_routing_group_tier_llm_model_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_routing_group_tier_llm_model_id ON public.llm_routing_group_tier USING btree (llm_model_id);


--
-- Name: ix_llm_routing_group_tier_routing_group_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_routing_group_tier_routing_group_id ON public.llm_routing_group_tier USING btree (routing_group_id);


--
-- Name: ix_llm_routing_group_tier_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_routing_group_tier_tenant_id ON public.llm_routing_group_tier USING btree (tenant_id);


--
-- Name: ix_llm_runner_machine_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_runner_machine_tenant ON public.llm_runner_machines USING btree (tenant_id);


--
-- Name: ix_llm_runner_machine_tenant_host; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_runner_machine_tenant_host ON public.llm_runner_machines USING btree (tenant_id, host, port);


--
-- Name: ix_llm_runner_machine_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_llm_runner_machine_tenant_name ON public.llm_runner_machines USING btree (tenant_id, name);


--
-- Name: ix_llm_runner_machine_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_llm_runner_machine_tenant_status ON public.llm_runner_machines USING btree (tenant_id, status);


--
-- Name: ix_mcp_capability_snapshots_server_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_capability_snapshots_server_time ON public.mcp_capability_snapshots USING btree (mcp_server_id, snapshot_at);


--
-- Name: ix_mcp_capability_snapshots_tenant_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_capability_snapshots_tenant_time ON public.mcp_capability_snapshots USING btree (tenant_id, snapshot_at);


--
-- Name: ix_mcp_catalog_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_catalog_created_at ON public.mcp_catalog_entries USING btree (tenant_id, created_at);


--
-- Name: ix_mcp_catalog_global_slug; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_mcp_catalog_global_slug ON public.mcp_catalog_entries USING btree (slug) WHERE (tenant_id IS NULL);


--
-- Name: ix_mcp_catalog_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_catalog_tenant_enabled ON public.mcp_catalog_entries USING btree (tenant_id, enabled);


--
-- Name: ix_mcp_catalog_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_catalog_tenant_name ON public.mcp_catalog_entries USING btree (tenant_id, name);


--
-- Name: ix_mcp_catalog_tenant_runtime; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_catalog_tenant_runtime ON public.mcp_catalog_entries USING btree (tenant_id, runtime, enabled);


--
-- Name: ix_mcp_catalog_tenant_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_catalog_tenant_source ON public.mcp_catalog_entries USING btree (tenant_id, source);


--
-- Name: ix_mcp_registry_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_registry_created_at ON public.mcp_registry_configs USING btree (tenant_id, created_at);


--
-- Name: ix_mcp_registry_tenant_default; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_registry_tenant_default ON public.mcp_registry_configs USING btree (tenant_id, is_default);


--
-- Name: ix_mcp_registry_tenant_en_ver; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_registry_tenant_en_ver ON public.mcp_registry_configs USING btree (tenant_id, enabled, verified);


--
-- Name: ix_mcp_registry_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_registry_tenant_enabled ON public.mcp_registry_configs USING btree (tenant_id, enabled);


--
-- Name: ix_mcp_registry_tenant_last_sync; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_registry_tenant_last_sync ON public.mcp_registry_configs USING btree (tenant_id, last_sync, enabled);


--
-- Name: ix_mcp_registry_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_registry_tenant_name ON public.mcp_registry_configs USING btree (tenant_id, name);


--
-- Name: ix_mcp_registry_tenant_verified; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_registry_tenant_verified ON public.mcp_registry_configs USING btree (tenant_id, verified);


--
-- Name: ix_mcp_servers_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_created_at ON public.mcp_servers USING btree (tenant_id, created_at);


--
-- Name: ix_mcp_servers_discovered_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_discovered_at ON public.mcp_servers USING btree (tenant_id, discovered_at);


--
-- Name: ix_mcp_servers_health_check; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_health_check ON public.mcp_servers USING btree (tenant_id, last_health_check);


--
-- Name: ix_mcp_servers_health_failures; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_health_failures ON public.mcp_servers USING btree (consecutive_health_failures, enabled);


--
-- Name: ix_mcp_servers_health_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_health_status ON public.mcp_servers USING btree (tenant_id, health_status, enabled);


--
-- Name: ix_mcp_servers_icon_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_icon_hash ON public.mcp_servers USING btree (icon_hash);


--
-- Name: ix_mcp_servers_idp_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_idp_id ON public.mcp_servers USING btree (idp_id);


--
-- Name: ix_mcp_servers_service_oauth_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_service_oauth_client ON public.mcp_servers USING btree (service_oauth_client_id);


--
-- Name: ix_mcp_servers_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_servers_tenant_enabled ON public.mcp_servers USING btree (tenant_id, enabled);


--
-- Name: ix_mcp_service_tokens_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_mcp_service_tokens_tenant_id ON public.mcp_service_tokens USING btree (tenant_id);


--
-- Name: ix_media_files_chat; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_media_files_chat ON public.media_files USING btree (tenant_id, chat_id);


--
-- Name: ix_media_files_lifecycle; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_media_files_lifecycle ON public.media_files USING btree (expires_at, deleted_at);


--
-- Name: ix_media_files_model; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_media_files_model ON public.media_files USING btree (tenant_id, model_id);


--
-- Name: ix_media_files_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_media_files_tenant_active ON public.media_files USING btree (tenant_id, deleted_at);


--
-- Name: ix_ndel_coalesce; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ndel_coalesce ON public.notification_deliveries USING btree (subscription_id, fingerprint, created_at);


--
-- Name: ix_ndel_retry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_ndel_retry ON public.notification_deliveries USING btree (status, next_attempt_at);


--
-- Name: ix_network_bridge_enrolments_network; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_network_bridge_enrolments_network ON public.network_bridge_enrolments USING btree (tenant_id, network_id);


--
-- Name: ix_notif_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notif_expires ON public.notifications USING btree (expires_at);


--
-- Name: ix_notif_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notif_type ON public.notifications USING btree (tenant_id, notification_type, created_at);


--
-- Name: ix_notif_user_unread; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notif_user_unread ON public.notifications USING btree (tenant_id, user_id, is_read, created_at);


--
-- Name: ix_notification_channels_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notification_channels_tenant_id ON public.notification_channels USING btree (tenant_id);


--
-- Name: ix_notification_deliveries_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notification_deliveries_tenant_id ON public.notification_deliveries USING btree (tenant_id);


--
-- Name: ix_notification_subscriptions_channel_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notification_subscriptions_channel_id ON public.notification_subscriptions USING btree (channel_id);


--
-- Name: ix_notification_subscriptions_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notification_subscriptions_tenant_id ON public.notification_subscriptions USING btree (tenant_id);


--
-- Name: ix_notifications_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notifications_tenant_id ON public.notifications USING btree (tenant_id);


--
-- Name: ix_oauth_app_clients_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_created_at ON public.oauth_app_clients USING btree (tenant_id, created_at);


--
-- Name: ix_oauth_app_clients_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_tenant_active ON public.oauth_app_clients USING btree (tenant_id, is_active);


--
-- Name: ix_oauth_app_clients_tenant_app_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_tenant_app_type ON public.oauth_app_clients USING btree (tenant_id, app_type);


--
-- Name: ix_oauth_app_clients_tenant_app_type_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_tenant_app_type_active ON public.oauth_app_clients USING btree (tenant_id, app_type, is_active);


--
-- Name: ix_oauth_app_clients_tenant_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_tenant_idp ON public.oauth_app_clients USING btree (tenant_id, idp_id);


--
-- Name: ix_oauth_app_clients_tenant_idp_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_tenant_idp_active ON public.oauth_app_clients USING btree (tenant_id, idp_id, is_active);


--
-- Name: ix_oauth_app_clients_tenant_last_used; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_tenant_last_used ON public.oauth_app_clients USING btree (tenant_id, last_used);


--
-- Name: ix_oauth_app_clients_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_app_clients_tenant_name ON public.oauth_app_clients USING btree (tenant_id, name);


--
-- Name: ix_oauth_cimd_clients_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_cimd_clients_tenant_id ON public.oauth_cimd_clients USING btree (tenant_id);


--
-- Name: ix_oauth_facade_clients_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_facade_clients_tenant_id ON public.oauth_facade_clients USING btree (tenant_id);


--
-- Name: ix_oauth_tokens_refresh_tracking; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_tokens_refresh_tracking ON public.oauth_tokens USING btree (tenant_id, expires_at, revoked);


--
-- Name: ix_oauth_tokens_tenant_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_tokens_tenant_expires ON public.oauth_tokens USING btree (tenant_id, expires_at, revoked);


--
-- Name: ix_oauth_tokens_tenant_gateway_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_tokens_tenant_gateway_user ON public.oauth_tokens USING btree (tenant_id, gateway_user_id);


--
-- Name: ix_oauth_tokens_tenant_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_tokens_tenant_idp ON public.oauth_tokens USING btree (tenant_id, idp_id);


--
-- Name: ix_oauth_tokens_tenant_idp_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_tokens_tenant_idp_user ON public.oauth_tokens USING btree (tenant_id, idp_user_id);


--
-- Name: ix_oauth_tokens_tenant_revoked; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_tokens_tenant_revoked ON public.oauth_tokens USING btree (tenant_id, revoked, revoked_at);


--
-- Name: ix_oauth_tokens_tenant_server; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_oauth_tokens_tenant_server ON public.oauth_tokens USING btree (tenant_id, mcp_server_id);


--
-- Name: ix_observed_agent_events_tenant_device; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_observed_agent_events_tenant_device ON public.observed_agent_events USING btree (tenant_id, device_id);


--
-- Name: ix_observed_agent_events_tenant_mcp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_observed_agent_events_tenant_mcp ON public.observed_agent_events USING btree (tenant_id, mcp_server);


--
-- Name: ix_observed_agent_events_tenant_session; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_observed_agent_events_tenant_session ON public.observed_agent_events USING btree (tenant_id, session_id);


--
-- Name: ix_observed_agent_events_tenant_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_observed_agent_events_tenant_time ON public.observed_agent_events USING btree (tenant_id, occurred_at);


--
-- Name: ix_policy_bundle_versions_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_policy_bundle_versions_tenant ON public.policy_bundle_versions USING btree (tenant_id);


--
-- Name: ix_policy_bundles_tenant_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_policy_bundles_tenant_scope ON public.policy_bundles USING btree (tenant_id, scope_group_id);


--
-- Name: ix_policy_templates_category; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_policy_templates_category ON public.policy_templates USING btree (category);


--
-- Name: ix_policy_templates_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_policy_templates_system ON public.policy_templates USING btree (is_system);


--
-- Name: ix_portal_email_outbox_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_portal_email_outbox_pending ON public.portal_email_outbox USING btree (created_at) WHERE ((sent_at IS NULL) AND (failed_at IS NULL));


--
-- Name: ix_portal_signup_tokens_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_portal_signup_tokens_expires ON public.portal_signup_tokens USING btree (expires_at);


--
-- Name: ix_portal_signup_tokens_tenant_purpose; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_portal_signup_tokens_tenant_purpose ON public.portal_signup_tokens USING btree (tenant_id, purpose, created_at);


--
-- Name: ix_private_network_addresses_network; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_private_network_addresses_network ON public.private_network_addresses USING btree (tenant_id, network_id);


--
-- Name: ix_prompt_cache_policies_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_prompt_cache_policies_tenant ON public.prompt_cache_policies USING btree (tenant_id);


--
-- Name: ix_proxy_logs_autonomy_degraded; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_autonomy_degraded ON public.proxy_logs USING btree (tenant_id, "timestamp") WHERE ((autonomy_provenance IS NOT NULL) AND ((autonomy_provenance)::text <> 'live'::text));


--
-- Name: ix_proxy_logs_below_policy; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_below_policy ON public.proxy_logs USING btree (tenant_id, "timestamp") WHERE ((credential_policy_outcome)::text = 'below_policy'::text);


--
-- Name: ix_proxy_logs_compliance_tags_gin; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_compliance_tags_gin ON public.proxy_logs USING gin (compliance_tags) WHERE (compliance_tags IS NOT NULL);


--
-- Name: ix_proxy_logs_compliance_tenant_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_compliance_tenant_timestamp ON public.proxy_logs USING btree (tenant_id, "timestamp") WHERE (compliance_tags IS NOT NULL);


--
-- Name: ix_proxy_logs_consumed_approval; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_consumed_approval ON public.proxy_logs USING btree (tenant_id, consumed_approval_request_id) WHERE (consumed_approval_request_id IS NOT NULL);


--
-- Name: ix_proxy_logs_correlation_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_correlation_id ON public.proxy_logs USING btree (correlation_id);


--
-- Name: ix_proxy_logs_cost_day; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_cost_day ON public.proxy_logs USING btree (tenant_id, "timestamp") INCLUDE (proxy_type, priced_kind, tool_cost_usd, tool_charge_waived, llm_estimated_cost_usd, tool_list_currency, tool_list_price, tool_fx_rate);


--
-- Name: ix_proxy_logs_credential; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_credential ON public.proxy_logs USING btree (tenant_id, resource_group_id, credential_assurance, "timestamp");


--
-- Name: ix_proxy_logs_end_user_session_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_end_user_session_id ON public.proxy_logs USING btree (end_user_session_id);


--
-- Name: ix_proxy_logs_error_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_error_type ON public.proxy_logs USING btree (error_type);


--
-- Name: ix_proxy_logs_gateway_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_gateway_user_id ON public.proxy_logs USING btree (gateway_user_id);


--
-- Name: ix_proxy_logs_gateway_user_username; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_gateway_user_username ON public.proxy_logs USING btree (gateway_user_username);


--
-- Name: ix_proxy_logs_guardrail_config; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_guardrail_config ON public.proxy_logs USING btree (tenant_id, guardrail_config_id, "timestamp") WHERE (guardrail_config_id IS NOT NULL);


--
-- Name: ix_proxy_logs_guardrails_degraded; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_guardrails_degraded ON public.proxy_logs USING btree (tenant_id, "timestamp") WHERE (guardrails_degraded IS NOT NULL);


--
-- Name: ix_proxy_logs_guardrails_skipped; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_guardrails_skipped ON public.proxy_logs USING btree (tenant_id, "timestamp") WHERE (guardrails_skipped IS NOT NULL);


--
-- Name: ix_proxy_logs_http_status_code; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_http_status_code ON public.proxy_logs USING btree (http_status_code);


--
-- Name: ix_proxy_logs_idp_server_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_idp_server_id ON public.proxy_logs USING btree (idp_server_id);


--
-- Name: ix_proxy_logs_idp_user_email; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_idp_user_email ON public.proxy_logs USING btree (idp_user_email);


--
-- Name: ix_proxy_logs_idp_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_idp_user_id ON public.proxy_logs USING btree (idp_user_id);


--
-- Name: ix_proxy_logs_idp_user_username; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_idp_user_username ON public.proxy_logs USING btree (idp_user_username);


--
-- Name: ix_proxy_logs_llm_model_requested; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_llm_model_requested ON public.proxy_logs USING btree (llm_model_requested);


--
-- Name: ix_proxy_logs_llm_model_used; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_llm_model_used ON public.proxy_logs USING btree (llm_model_used);


--
-- Name: ix_proxy_logs_mcp_capability_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_mcp_capability_name ON public.proxy_logs USING btree (mcp_capability_name);


--
-- Name: ix_proxy_logs_mcp_method; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_mcp_method ON public.proxy_logs USING btree (mcp_method);


--
-- Name: ix_proxy_logs_outcome_basis_records; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_outcome_basis_records ON public.proxy_logs USING gin (outcome_basis jsonb_path_ops) WHERE (outcome_basis IS NOT NULL);


--
-- Name: ix_proxy_logs_pii_placeholder_kids; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_pii_placeholder_kids ON public.proxy_logs USING gin (pii_placeholder_kids jsonb_path_ops) WHERE (pii_placeholder_kids IS NOT NULL);


--
-- Name: ix_proxy_logs_plan_counted; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_plan_counted ON public.proxy_logs USING btree (tenant_id, plan_counted_at) INCLUDE (plan_count) WHERE (plan_count IS NOT NULL);


--
-- Name: ix_proxy_logs_proxy_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_proxy_type ON public.proxy_logs USING btree (proxy_type);


--
-- Name: ix_proxy_logs_record_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_record_id ON public.proxy_logs USING btree (tenant_id, record_id) WHERE (record_id IS NOT NULL);


--
-- Name: ix_proxy_logs_request_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_request_id ON public.proxy_logs USING btree (request_id);


--
-- Name: ix_proxy_logs_residency_class; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_residency_class ON public.proxy_logs USING btree (tenant_id, residency_class) WHERE (residency_class IS NOT NULL);


--
-- Name: ix_proxy_logs_run_end_state; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_run_end_state ON public.proxy_logs USING btree (tenant_id, root_task_id) WHERE (run_end_state IS NOT NULL);


--
-- Name: ix_proxy_logs_run_traj; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_run_traj ON public.proxy_logs USING btree (tenant_id, root_task_id, "timestamp", id);


--
-- Name: ix_proxy_logs_server_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_server_id ON public.proxy_logs USING btree (server_id);


--
-- Name: ix_proxy_logs_skill_content; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_skill_content ON public.proxy_logs USING btree (tenant_id, ((custom_metadata #>> '{skill,content_hash}'::text[])), "timestamp") WHERE ((proxy_subtype)::text = ANY ((ARRAY['skill_load'::character varying, 'skill_read'::character varying, 'skill_render'::character varying, 'skill_distribution'::character varying])::text[]));


--
-- Name: ix_proxy_logs_skill_execution_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_skill_execution_id ON public.proxy_logs USING btree (skill_execution_id);


--
-- Name: ix_proxy_logs_skill_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_skill_id ON public.proxy_logs USING btree (skill_id);


--
-- Name: ix_proxy_logs_step; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_step ON public.proxy_logs USING btree (tenant_id, root_task_id, step_id) WHERE (step_id IS NOT NULL);


--
-- Name: ix_proxy_logs_success; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_success ON public.proxy_logs USING btree (success);


--
-- Name: ix_proxy_logs_sweep; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_sweep ON public.proxy_logs USING btree ("timestamp", tenant_id, root_task_id) INCLUDE (resource_group_id, id) WHERE (root_task_id IS NOT NULL);


--
-- Name: ix_proxy_logs_tenant_actor_agent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_tenant_actor_agent ON public.proxy_logs USING btree (tenant_id, actor_agent_id, "timestamp");


--
-- Name: ix_proxy_logs_tenant_api_key; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_tenant_api_key ON public.proxy_logs USING btree (tenant_id, api_key_id);


--
-- Name: ix_proxy_logs_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_tenant_id ON public.proxy_logs USING btree (tenant_id);


--
-- Name: ix_proxy_logs_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_timestamp ON public.proxy_logs USING btree ("timestamp");


--
-- Name: ix_proxy_logs_trace; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_trace ON public.proxy_logs USING btree (tenant_id, trace_id) WHERE (trace_id IS NOT NULL);


--
-- Name: ix_proxy_logs_turn; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_logs_turn ON public.proxy_logs USING btree (tenant_id, root_task_id, turn_id) WHERE (turn_id IS NOT NULL);


--
-- Name: ix_proxy_metrics_tenant_correlation_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_correlation_id ON public.proxy_metrics USING btree (tenant_id, correlation_id);


--
-- Name: ix_proxy_metrics_tenant_dow; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_dow ON public.proxy_metrics USING btree (tenant_id, request_day_of_week, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_duration; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_duration ON public.proxy_metrics USING btree (tenant_id, total_duration_ms, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_endpoint_category; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_endpoint_category ON public.proxy_metrics USING btree (tenant_id, endpoint_category, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_error_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_error_timestamp ON public.proxy_metrics USING btree (tenant_id, error_category, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_gateway_user_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_gateway_user_timestamp ON public.proxy_metrics USING btree (tenant_id, gateway_username, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_hour; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_hour ON public.proxy_metrics USING btree (tenant_id, request_hour, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_request_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_request_id ON public.proxy_metrics USING btree (tenant_id, request_id);


--
-- Name: ix_proxy_metrics_tenant_server_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_server_timestamp ON public.proxy_metrics USING btree (tenant_id, server_id, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_source_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_source_timestamp ON public.proxy_metrics USING btree (tenant_id, source, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_status_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_status_timestamp ON public.proxy_metrics USING btree (tenant_id, http_status_code, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_timestamp ON public.proxy_metrics USING btree (tenant_id, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_type_success_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_type_success_timestamp ON public.proxy_metrics USING btree (tenant_id, proxy_type, success, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_type_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_type_timestamp ON public.proxy_metrics USING btree (tenant_id, proxy_type, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_user_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_user_timestamp ON public.proxy_metrics USING btree (tenant_id, end_user_username, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_usertype_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_usertype_timestamp ON public.proxy_metrics USING btree (tenant_id, end_user_type, "timestamp");


--
-- Name: ix_proxy_metrics_tenant_vserver_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_proxy_metrics_tenant_vserver_timestamp ON public.proxy_metrics USING btree (tenant_id, virtual_server_id, "timestamp");


--
-- Name: ix_record_access_accessed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_record_access_accessed ON public.ai_system_record_access USING btree (accessed_at);


--
-- Name: ix_record_access_reach; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_record_access_reach ON public.ai_system_record_access USING btree (tenant_id, ai_system_id, scope_key, accessed_at);


--
-- Name: ix_record_access_ref_kid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_record_access_ref_kid ON public.ai_system_record_access USING btree (record_ref_kid);


--
-- Name: ix_record_access_run; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_record_access_run ON public.ai_system_record_access USING btree (tenant_id, root_task_id);


--
-- Name: ix_record_access_subject; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_record_access_subject ON public.ai_system_record_access USING btree (tenant_id, subject_id);


--
-- Name: ix_replay_cases_suite; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_replay_cases_suite ON public.ai_system_replay_cases USING btree (tenant_id, suite_id, enabled);


--
-- Name: ix_replay_runs_contract; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_replay_runs_contract ON public.ai_system_replay_runs USING btree (tenant_id, contract_id, started_at);


--
-- Name: ix_replay_runs_preview; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_replay_runs_preview ON public.ai_system_replay_runs USING btree (tenant_id, preview_id, started_at);


--
-- Name: ix_replay_runs_suite; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_replay_runs_suite ON public.ai_system_replay_runs USING btree (tenant_id, suite_id, started_at);


--
-- Name: ix_replay_runs_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_replay_runs_system ON public.ai_system_replay_runs USING btree (tenant_id, ai_system_id, started_at);


--
-- Name: ix_replay_suites_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_replay_suites_system ON public.ai_system_replay_suites USING btree (tenant_id, ai_system_id, enabled);


--
-- Name: ix_resource_group_memberships_tenant_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_group_memberships_tenant_group ON public.resource_group_memberships USING btree (tenant_id, group_id);


--
-- Name: ix_resource_group_memberships_tenant_group_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_group_memberships_tenant_group_role ON public.resource_group_memberships USING btree (tenant_id, group_id, role);


--
-- Name: ix_resource_group_memberships_tenant_joined; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_group_memberships_tenant_joined ON public.resource_group_memberships USING btree (tenant_id, joined_at);


--
-- Name: ix_resource_group_memberships_tenant_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_group_memberships_tenant_user ON public.resource_group_memberships USING btree (tenant_id, user_id);


--
-- Name: ix_resource_group_prompt_cache_policies_policy; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_group_prompt_cache_policies_policy ON public.resource_group_prompt_cache_policies USING btree (prompt_cache_policy_id);


--
-- Name: ix_resource_groups_parent_group_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_groups_parent_group_id ON public.resource_groups USING btree (parent_group_id);


--
-- Name: ix_resource_groups_paused_by_plan; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_groups_paused_by_plan ON public.resource_groups USING btree (tenant_id) WHERE paused_by_plan;


--
-- Name: ix_resource_groups_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_resource_groups_tenant_id ON public.resource_groups USING btree (tenant_id);


--
-- Name: ix_response_policies_trigger; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_response_policies_trigger ON public.ai_system_response_policies USING btree (tenant_id, ai_system_id, signal_kind, enabled);


--
-- Name: ix_rg_agent_members_tenant_agent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rg_agent_members_tenant_agent ON public.resource_group_agent_members USING btree (tenant_id, agent_id);


--
-- Name: ix_rg_agent_members_tenant_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rg_agent_members_tenant_group ON public.resource_group_agent_members USING btree (tenant_id, group_id);


--
-- Name: ix_rg_argpolicies_policy; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rg_argpolicies_policy ON public.resource_group_argument_policies USING btree (argument_policy_id);


--
-- Name: ix_rg_end_user_groups_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rg_end_user_groups_group ON public.resource_group_end_user_groups USING btree (end_user_group_id);


--
-- Name: ix_rg_kb_connectors_connector; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rg_kb_connectors_connector ON public.resource_group_kb_connectors USING btree (kb_connector_id);


--
-- Name: ix_rg_llm_models_bound_via; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rg_llm_models_bound_via ON public.resource_group_llm_models USING btree (bound_via_routing_group_id);


--
-- Name: ix_rg_llm_models_llm_model_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rg_llm_models_llm_model_id ON public.resource_group_llm_models USING btree (llm_model_id);


--
-- Name: ix_rgac_card; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rgac_card ON public.resource_group_agent_cards USING btree (agent_card_id);


--
-- Name: ix_rgac_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rgac_group ON public.resource_group_agent_cards USING btree (resource_group_id);


--
-- Name: ix_rglg_group_model; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rglg_group_model ON public.resource_group_llm_governance USING btree (resource_group_id, llm_model_id);


--
-- Name: ix_rglg_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rglg_tenant ON public.resource_group_llm_governance USING btree (tenant_id);


--
-- Name: ix_rgmc_group_server; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rgmc_group_server ON public.resource_group_mcp_capabilities USING btree (resource_group_id, server_config_id);


--
-- Name: ix_rgmc_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_rgmc_tenant ON public.resource_group_mcp_capabilities USING btree (tenant_id);


--
-- Name: ix_run_event_facts_facts_kid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_event_facts_facts_kid ON public.run_event_facts USING btree (facts_hmac_kid) WHERE (facts_hmac_kid IS NOT NULL);


--
-- Name: ix_run_event_facts_inputs_kid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_event_facts_inputs_kid ON public.run_event_facts USING btree (inputs_hmac_kid) WHERE (inputs_hmac_kid IS NOT NULL);


--
-- Name: ix_run_event_facts_log; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_event_facts_log ON public.run_event_facts USING btree (tenant_id, proxy_log_id);


--
-- Name: ix_run_event_facts_run_action; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_event_facts_run_action ON public.run_event_facts USING btree (tenant_id, root_task_id, action, seq);


--
-- Name: ix_run_event_facts_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_event_facts_time ON public.run_event_facts USING btree (tenant_id, occurred_at);


--
-- Name: ix_run_interventions_held_principal; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_interventions_held_principal ON public.run_interventions USING btree (tenant_id, held_principal_ref) WHERE (hold_principal AND (principal_restored_at IS NULL));


--
-- Name: ix_run_interventions_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_interventions_tenant_status ON public.run_interventions USING btree (tenant_id, status);


--
-- Name: ix_run_policies_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_policies_group ON public.run_policies USING btree (tenant_id, group_id) WHERE enabled;


--
-- Name: ix_run_policy_decisions_log; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_policy_decisions_log ON public.run_policy_decisions USING btree (tenant_id, proxy_log_id);


--
-- Name: ix_run_policy_decisions_policy; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_run_policy_decisions_policy ON public.run_policy_decisions USING btree (tenant_id, ai_system_id, policy_id, decided_at);


--
-- Name: ix_saved_log_views_tenant_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_saved_log_views_tenant_scope ON public.saved_log_views USING btree (tenant_id, scope);


--
-- Name: ix_saved_log_views_tenant_scope_owner; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_saved_log_views_tenant_scope_owner ON public.saved_log_views USING btree (tenant_id, scope, owner_admin_id);


--
-- Name: ix_scc_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_scc_tenant ON public.semantic_cache_configs USING btree (tenant_id);


--
-- Name: ix_scc_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_scc_tenant_name ON public.semantic_cache_configs USING btree (tenant_id, name);


--
-- Name: ix_scheduler_runtime_state_last_beacon_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_scheduler_runtime_state_last_beacon_at ON public.scheduler_runtime_state USING btree (last_beacon_at);


--
-- Name: ix_search_provider_configs_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_search_provider_configs_tenant ON public.search_provider_configs USING btree (tenant_id);


--
-- Name: ix_semantic_policies_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_semantic_policies_tenant ON public.semantic_policies USING btree (tenant_id);


--
-- Name: ix_semantic_policies_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_semantic_policies_tenant_enabled ON public.semantic_policies USING btree (tenant_id, enabled);


--
-- Name: ix_server_configs_default; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_server_configs_default ON public.server_configs USING btree (is_default);


--
-- Name: ix_server_configs_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_server_configs_enabled ON public.server_configs USING btree (enabled);


--
-- Name: ix_server_configs_oauth_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_server_configs_oauth_client ON public.server_configs USING btree (oauth_client_id);


--
-- Name: ix_server_configs_priority; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_server_configs_priority ON public.server_configs USING btree (priority);


--
-- Name: ix_server_configs_server; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_server_configs_server ON public.server_configs USING btree (mcp_server_id);


--
-- Name: ix_server_configs_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_server_configs_tenant ON public.server_configs USING btree (tenant_id);


--
-- Name: ix_server_configs_virtual_server; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_server_configs_virtual_server ON public.server_configs USING btree (virtual_server_id);


--
-- Name: ix_service_account_tokens_account; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_service_account_tokens_account ON public.service_account_tokens USING btree (service_account_id);


--
-- Name: ix_session_budget_resets_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_session_budget_resets_tenant ON public.session_budget_resets USING btree (tenant_id);


--
-- Name: ix_sighting_gaps_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_sighting_gaps_tenant ON public.sighting_gaps USING btree (tenant_id, updated_at);


--
-- Name: ix_skill_admission_exception_lookup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_admission_exception_lookup ON public.agent_skill_admission_exceptions USING btree (tenant_id, skill_id, content_hash, scanner_id);


--
-- Name: ix_skill_dependency_inventory_lookup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_dependency_inventory_lookup ON public.agent_skill_dependency_inventories USING btree (tenant_id, skill_id, content_hash);


--
-- Name: ix_skill_exec_parent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_parent ON public.agent_skill_executions USING btree (parent_execution_id);


--
-- Name: ix_skill_exec_request_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_request_id ON public.agent_skill_executions USING btree (request_id);


--
-- Name: ix_skill_exec_tenant_approval; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_approval ON public.agent_skill_executions USING btree (tenant_id, approval_status, started_at);


--
-- Name: ix_skill_exec_tenant_content_started; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_content_started ON public.agent_skill_executions USING btree (tenant_id, skill_content_hash, started_at);


--
-- Name: ix_skill_exec_tenant_correlation; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_correlation ON public.agent_skill_executions USING btree (tenant_id, correlation_id);


--
-- Name: ix_skill_exec_tenant_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_created ON public.agent_skill_executions USING btree (tenant_id, created_at);


--
-- Name: ix_skill_exec_tenant_group_started; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_group_started ON public.agent_skill_executions USING btree (tenant_id, group_id, started_at);


--
-- Name: ix_skill_exec_tenant_skill_started; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_skill_started ON public.agent_skill_executions USING btree (tenant_id, skill_id, started_at);


--
-- Name: ix_skill_exec_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_status ON public.agent_skill_executions USING btree (tenant_id, execution_status, started_at);


--
-- Name: ix_skill_exec_tenant_user_started; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_exec_tenant_user_started ON public.agent_skill_executions USING btree (tenant_id, user_id, started_at);


--
-- Name: ix_skill_inventory_dependency_package; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_inventory_dependency_package ON public.agent_skill_inventory_dependencies USING btree (tenant_id, ecosystem, name);


--
-- Name: ix_skill_rescan_result_lookup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_rescan_result_lookup ON public.agent_skill_rescan_results USING btree (tenant_id, skill_id, content_hash, scanner_id);


--
-- Name: ix_skill_scan_evidence_lookup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_scan_evidence_lookup ON public.agent_skill_scan_evidence USING btree (tenant_id, skill_id, content_hash, scanner_id, completed_at);


--
-- Name: ix_skill_scan_request_claim; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_scan_request_claim ON public.agent_skill_scan_requests USING btree (status, next_attempt_at);


--
-- Name: ix_skill_scan_request_lookup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_scan_request_lookup ON public.agent_skill_scan_requests USING btree (tenant_id, skill_id, content_hash, scanner_id, created_at);


--
-- Name: ix_skill_sources_last_synced_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_sources_last_synced_at ON public.skill_sources USING btree (last_synced_at);


--
-- Name: ix_skill_sources_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_skill_sources_tenant_status ON public.skill_sources USING btree (tenant_id, enabled, status);


--
-- Name: ix_srs_last_beacon_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_srs_last_beacon_at ON public.scheduler_runtime_state USING btree (last_beacon_at);


--
-- Name: ix_support_grants_ends_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_support_grants_ends_at ON public.support_grants USING btree (ends_at) WHERE (ended_at IS NULL);


--
-- Name: ix_support_grants_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_support_grants_tenant ON public.support_grants USING btree (tenant_id, starts_at);


--
-- Name: ix_support_grants_try_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_support_grants_try_at ON public.support_grants USING btree (try_at);


--
-- Name: ix_system_admin_audit_logs_action_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_action_timestamp ON public.system_admin_audit_logs USING btree (action, "timestamp");


--
-- Name: ix_system_admin_audit_logs_admin_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_admin_timestamp ON public.system_admin_audit_logs USING btree (admin_id, "timestamp");


--
-- Name: ix_system_admin_audit_logs_affected_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_affected_tenant ON public.system_admin_audit_logs USING btree (affected_tenant_id, "timestamp");


--
-- Name: ix_system_admin_audit_logs_channel; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_channel ON public.system_admin_audit_logs USING btree (channel, "timestamp");


--
-- Name: ix_system_admin_audit_logs_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_client ON public.system_admin_audit_logs USING btree (client, "timestamp");


--
-- Name: ix_system_admin_audit_logs_ip; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_ip ON public.system_admin_audit_logs USING btree (ip_address, "timestamp");


--
-- Name: ix_system_admin_audit_logs_success_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_success_timestamp ON public.system_admin_audit_logs USING btree (success, "timestamp");


--
-- Name: ix_system_admin_audit_logs_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_audit_logs_timestamp ON public.system_admin_audit_logs USING btree ("timestamp");


--
-- Name: ix_system_admin_sessions_admin_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_sessions_admin_active ON public.system_admin_sessions USING btree (admin_id, is_active);


--
-- Name: ix_system_admin_sessions_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_sessions_expires ON public.system_admin_sessions USING btree (expires_at);


--
-- Name: ix_system_admin_sessions_ip; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_sessions_ip ON public.system_admin_sessions USING btree (ip_address);


--
-- Name: ix_system_admin_sessions_risk; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_sessions_risk ON public.system_admin_sessions USING btree (risk_score);


--
-- Name: ix_system_admin_sessions_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admin_sessions_token_hash ON public.system_admin_sessions USING btree (token_hash);


--
-- Name: ix_system_admins_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admins_active ON public.system_admins USING btree (is_active);


--
-- Name: ix_system_admins_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_admins_created ON public.system_admins USING btree (created_at);


--
-- Name: ix_system_alerts_category_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_alerts_category_status ON public.system_alerts USING btree (category, status);


--
-- Name: ix_system_alerts_status_last_seen; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_alerts_status_last_seen ON public.system_alerts USING btree (status, last_seen_at);


--
-- Name: ix_system_alerts_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_alerts_tenant_id ON public.system_alerts USING btree (tenant_id);


--
-- Name: ix_system_alerts_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_alerts_tenant_status ON public.system_alerts USING btree (tenant_id, status);


--
-- Name: ix_system_operation_log_action_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_operation_log_action_created ON public.system_operation_log USING btree (action, created_at);


--
-- Name: ix_system_operation_log_actor_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_operation_log_actor_created ON public.system_operation_log USING btree (actor_admin_id, created_at);


--
-- Name: ix_system_operation_log_payload_gin; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_operation_log_payload_gin ON public.system_operation_log USING gin (payload);


--
-- Name: ix_system_operation_log_tenant_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_system_operation_log_tenant_created ON public.system_operation_log USING btree (tenant_id, created_at);


--
-- Name: ix_tar_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tar_group ON public.tool_approval_requests USING btree (tenant_id, requester_group_id, status);


--
-- Name: ix_tar_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tar_pending ON public.tool_approval_requests USING btree (tenant_id, status, expires_at);


--
-- Name: ix_tar_requester; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tar_requester ON public.tool_approval_requests USING btree (tenant_id, requester_user_id, created_at);


--
-- Name: ix_tar_token; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tar_token ON public.tool_approval_requests USING btree (approval_token);


--
-- Name: ix_tar_trace_root; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tar_trace_root ON public.tool_approval_requests USING btree (tenant_id, originating_trace_root_id);


--
-- Name: ix_tenant_addresses_customer; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_addresses_customer ON public.tenant_addresses USING btree (customer_id);


--
-- Name: ix_tenant_addresses_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_addresses_tenant ON public.tenant_addresses USING btree (tenant_id);


--
-- Name: ix_tenant_admin_audit_logs_tenant_action_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_action_timestamp ON public.tenant_admin_audit_logs USING btree (tenant_id, action, "timestamp");


--
-- Name: ix_tenant_admin_audit_logs_tenant_admin_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_admin_timestamp ON public.tenant_admin_audit_logs USING btree (tenant_id, admin_id, "timestamp");


--
-- Name: ix_tenant_admin_audit_logs_tenant_channel; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_channel ON public.tenant_admin_audit_logs USING btree (tenant_id, channel, "timestamp");


--
-- Name: ix_tenant_admin_audit_logs_tenant_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_client ON public.tenant_admin_audit_logs USING btree (tenant_id, client, "timestamp");


--
-- Name: ix_tenant_admin_audit_logs_tenant_ip; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_ip ON public.tenant_admin_audit_logs USING btree (tenant_id, ip_address, "timestamp");


--
-- Name: ix_tenant_admin_audit_logs_tenant_resource; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_resource ON public.tenant_admin_audit_logs USING btree (tenant_id, resource_type, resource_id, "timestamp");


--
-- Name: ix_tenant_admin_audit_logs_tenant_success_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_success_timestamp ON public.tenant_admin_audit_logs USING btree (tenant_id, success, "timestamp");


--
-- Name: ix_tenant_admin_audit_logs_tenant_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_audit_logs_tenant_timestamp ON public.tenant_admin_audit_logs USING btree (tenant_id, "timestamp");


--
-- Name: ix_tenant_admin_sessions_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_sessions_tenant_active ON public.tenant_admin_sessions USING btree (tenant_id, is_active);


--
-- Name: ix_tenant_admin_sessions_tenant_admin_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_sessions_tenant_admin_active ON public.tenant_admin_sessions USING btree (tenant_id, admin_id, is_active);


--
-- Name: ix_tenant_admin_sessions_tenant_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_sessions_tenant_expires ON public.tenant_admin_sessions USING btree (tenant_id, expires_at);


--
-- Name: ix_tenant_admin_sessions_tenant_ip; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_sessions_tenant_ip ON public.tenant_admin_sessions USING btree (tenant_id, ip_address);


--
-- Name: ix_tenant_admin_sessions_tenant_risk; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_sessions_tenant_risk ON public.tenant_admin_sessions USING btree (tenant_id, risk_score);


--
-- Name: ix_tenant_admin_sessions_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admin_sessions_token_hash ON public.tenant_admin_sessions USING btree (token_hash);


--
-- Name: ix_tenant_admins_idp_lookup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admins_idp_lookup ON public.tenant_admins USING btree (tenant_id, idp_server_id, idp_subject);


--
-- Name: ix_tenant_admins_tenant_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admins_tenant_active ON public.tenant_admins USING btree (tenant_id, is_active);


--
-- Name: ix_tenant_admins_tenant_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admins_tenant_created ON public.tenant_admins USING btree (tenant_id, created_at);


--
-- Name: ix_tenant_admins_tenant_failed_logins; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admins_tenant_failed_logins ON public.tenant_admins USING btree (tenant_id, failed_login_attempts);


--
-- Name: ix_tenant_admins_tenant_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_admins_tenant_role ON public.tenant_admins USING btree (tenant_id, role_id);


--
-- Name: ix_tenant_role_permissions_permission; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_role_permissions_permission ON public.tenant_role_permissions USING btree (permission);


--
-- Name: ix_tenant_role_permissions_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_role_permissions_role ON public.tenant_role_permissions USING btree (role_id);


--
-- Name: ix_tenant_roles_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_roles_tenant ON public.tenant_roles USING btree (tenant_id);


--
-- Name: ix_tenant_roles_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_roles_tenant_name ON public.tenant_roles USING btree (tenant_id, name);


--
-- Name: ix_tenant_roles_tenant_system; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenant_roles_tenant_system ON public.tenant_roles USING btree (tenant_id, is_system);


--
-- Name: ix_tenants_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_active ON public.tenants USING btree (is_active);


--
-- Name: ix_tenants_billing_plan; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_billing_plan ON public.tenants USING btree (billing_plan);


--
-- Name: ix_tenants_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_created ON public.tenants USING btree (created_at);


--
-- Name: ix_tenants_default; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_default ON public.tenants USING btree (is_default);


--
-- Name: ix_tenants_domain; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_domain ON public.tenants USING btree (domain);


--
-- Name: ix_tenants_last_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_last_active ON public.tenants USING btree (last_active_at);


--
-- Name: ix_tenants_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_name ON public.tenants USING btree (name);


--
-- Name: ix_tenants_suspended; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_suspended ON public.tenants USING btree (suspended);


--
-- Name: ix_tenants_trial; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tenants_trial ON public.tenants USING btree (is_trial, trial_ends_at);


--
-- Name: ix_tool_approval_requests_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tool_approval_requests_tenant_id ON public.tool_approval_requests USING btree (tenant_id);


--
-- Name: ix_tool_metadata_reviews_resource; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_tool_metadata_reviews_resource ON public.tool_metadata_reviews USING btree (tenant_id, resource_type, resource_id);


--
-- Name: ix_upl_llm_cache_hit_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_llm_cache_hit_timestamp ON public.proxy_logs USING btree (tenant_id, llm_cache_hit, "timestamp");


--
-- Name: ix_upl_llm_cost_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_llm_cost_timestamp ON public.proxy_logs USING btree (tenant_id, llm_estimated_cost_usd, "timestamp");


--
-- Name: ix_upl_llm_fallback_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_llm_fallback_timestamp ON public.proxy_logs USING btree (tenant_id, llm_used_fallback, "timestamp");


--
-- Name: ix_upl_llm_model_req_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_llm_model_req_timestamp ON public.proxy_logs USING btree (tenant_id, llm_model_requested, "timestamp");


--
-- Name: ix_upl_llm_model_used_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_llm_model_used_timestamp ON public.proxy_logs USING btree (tenant_id, llm_model_used, "timestamp");


--
-- Name: ix_upl_llm_provider_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_llm_provider_timestamp ON public.proxy_logs USING btree (tenant_id, llm_provider, "timestamp");


--
-- Name: ix_upl_mcp_capability_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_mcp_capability_timestamp ON public.proxy_logs USING btree (tenant_id, mcp_capability_name, "timestamp");


--
-- Name: ix_upl_mcp_method_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_mcp_method_timestamp ON public.proxy_logs USING btree (tenant_id, mcp_method, "timestamp");


--
-- Name: ix_upl_mcp_server_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_mcp_server_timestamp ON public.proxy_logs USING btree (tenant_id, proxy_type, server_id, "timestamp");


--
-- Name: ix_upl_oauth_flow_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_oauth_flow_timestamp ON public.proxy_logs USING btree (tenant_id, oauth_flow_type, "timestamp");


--
-- Name: ix_upl_oauth_idp_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_oauth_idp_timestamp ON public.proxy_logs USING btree (tenant_id, idp_server_id, "timestamp");


--
-- Name: ix_upl_skill_execution; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_skill_execution ON public.proxy_logs USING btree (skill_execution_id);


--
-- Name: ix_upl_tenant_correlation; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_correlation ON public.proxy_logs USING btree (tenant_id, correlation_id, "timestamp");


--
-- Name: ix_upl_tenant_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_created_at ON public.proxy_logs USING btree (tenant_id, created_at, id);


--
-- Name: ix_upl_tenant_duration; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_duration ON public.proxy_logs USING btree (tenant_id, duration_ms, "timestamp");


--
-- Name: ix_upl_tenant_error_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_error_type ON public.proxy_logs USING btree (tenant_id, error_type, "timestamp");


--
-- Name: ix_upl_tenant_gateway_user_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_gateway_user_timestamp ON public.proxy_logs USING btree (tenant_id, gateway_user_id, "timestamp");


--
-- Name: ix_upl_tenant_gateway_username_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_gateway_username_timestamp ON public.proxy_logs USING btree (tenant_id, gateway_user_username, "timestamp");


--
-- Name: ix_upl_tenant_idp_user_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_idp_user_timestamp ON public.proxy_logs USING btree (tenant_id, idp_user_id, "timestamp");


--
-- Name: ix_upl_tenant_idp_username_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_idp_username_timestamp ON public.proxy_logs USING btree (tenant_id, idp_user_username, "timestamp");


--
-- Name: ix_upl_tenant_parent_request; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_parent_request ON public.proxy_logs USING btree (tenant_id, parent_request_id, "timestamp");


--
-- Name: ix_upl_tenant_proxy_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_proxy_timestamp ON public.proxy_logs USING btree (tenant_id, proxy_type, "timestamp");


--
-- Name: ix_upl_tenant_request_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_request_id ON public.proxy_logs USING btree (tenant_id, request_id);


--
-- Name: ix_upl_tenant_session_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_session_timestamp ON public.proxy_logs USING btree (tenant_id, end_user_session_id, "timestamp");


--
-- Name: ix_upl_tenant_skill_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_skill_timestamp ON public.proxy_logs USING btree (tenant_id, skill_id, "timestamp");


--
-- Name: ix_upl_tenant_status_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_status_timestamp ON public.proxy_logs USING btree (tenant_id, http_status_code, "timestamp");


--
-- Name: ix_upl_tenant_success_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_upl_tenant_success_timestamp ON public.proxy_logs USING btree (tenant_id, success, "timestamp");


--
-- Name: ix_usage_alerts_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_alerts_active ON public.usage_alerts USING btree (tenant_id, status);


--
-- Name: ix_usage_alerts_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_alerts_group ON public.usage_alerts USING btree (tenant_id, group_id, created_at);


--
-- Name: ix_usage_alerts_period; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_alerts_period ON public.usage_alerts USING btree (status, period, period_start);


--
-- Name: ix_usage_alerts_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_alerts_tenant_id ON public.usage_alerts USING btree (tenant_id);


--
-- Name: ix_usage_alerts_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_alerts_type ON public.usage_alerts USING btree (tenant_id, alert_type, created_at);


--
-- Name: ix_usage_ancestry_rollup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_ancestry_rollup ON public.usage_logs USING btree (tenant_id, ancestry_path, created_at);


--
-- Name: ix_usage_cost_analysis; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_cost_analysis ON public.usage_logs USING btree (tenant_id, estimated_cost, created_at);


--
-- Name: ix_usage_error_tracking; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_error_tracking ON public.usage_logs USING btree (tenant_id, status_code, created_at);


--
-- Name: ix_usage_import_checkpoints_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_import_checkpoints_tenant ON public.usage_import_checkpoints USING btree (tenant_id);


--
-- Name: ix_usage_import_connectors_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_import_connectors_due ON public.usage_import_connectors USING btree (next_run_at) WHERE enabled;


--
-- Name: ix_usage_import_connectors_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_import_connectors_tenant ON public.usage_import_connectors USING btree (tenant_id);


--
-- Name: ix_usage_import_runs_connector; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_import_runs_connector ON public.usage_import_run_logs USING btree (connector_id, started_at);


--
-- Name: ix_usage_import_runs_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_import_runs_provider ON public.usage_import_run_logs USING btree (tenant_id, provider_id, started_at);


--
-- Name: ix_usage_import_supersessions_connector; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_import_supersessions_connector ON public.usage_import_supersessions USING btree (tenant_id, connector_id, created_at);


--
-- Name: ix_usage_import_supersessions_request; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_import_supersessions_request ON public.usage_import_supersessions USING btree (request_id);


--
-- Name: ix_usage_inheritance; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_inheritance ON public.usage_logs USING btree (tenant_id, is_inherited, created_at);


--
-- Name: ix_usage_log_dead_letters_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_log_dead_letters_tenant ON public.usage_log_dead_letters USING btree (tenant_id, recorded_at);


--
-- Name: ix_usage_logs_source_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_logs_source_created ON public.usage_logs USING btree (tenant_id, source, created_at);


--
-- Name: ix_usage_mcp_tools; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_mcp_tools ON public.usage_logs USING btree (tenant_id, mcp_tool_name, created_at);


--
-- Name: ix_usage_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_provider ON public.usage_logs USING btree (tenant_id, provider, created_at);


--
-- Name: ix_usage_quota_check; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_quota_check ON public.usage_logs USING btree (tenant_id, group_id, resource_type, created_at);


--
-- Name: ix_usage_request; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_request ON public.usage_logs USING btree (request_id);


--
-- Name: ix_usage_resource_analysis; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_resource_analysis ON public.usage_logs USING btree (tenant_id, resource_type, resource_id, created_at);


--
-- Name: ix_usage_skill_execution; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_skill_execution ON public.usage_logs USING btree (skill_execution_id);


--
-- Name: ix_usage_skill_quota; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_skill_quota ON public.usage_logs USING btree (tenant_id, group_id, skill_id, created_at);


--
-- Name: ix_usage_user_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_usage_user_time ON public.usage_logs USING btree (tenant_id, user_id, created_at);


--
-- Name: ix_video_jobs_chat; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_video_jobs_chat ON public.video_generation_jobs USING btree (tenant_id, chat_id);


--
-- Name: ix_video_jobs_poller; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_video_jobs_poller ON public.video_generation_jobs USING btree (status, updated_at);


--
-- Name: ix_video_jobs_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_video_jobs_tenant_status ON public.video_generation_jobs USING btree (tenant_id, status);


--
-- Name: ix_virtual_servers_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_virtual_servers_created_at ON public.virtual_servers USING btree (tenant_id, created_at);


--
-- Name: ix_virtual_servers_tenant_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_virtual_servers_tenant_enabled ON public.virtual_servers USING btree (tenant_id, enabled);


--
-- Name: ix_virtual_servers_tenant_owner; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_virtual_servers_tenant_owner ON public.virtual_servers USING btree (tenant_id, owner);


--
-- Name: ix_virtual_servers_tenant_owner_enabled; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_virtual_servers_tenant_owner_enabled ON public.virtual_servers USING btree (tenant_id, owner, enabled);


--
-- Name: ix_whole_exports_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_whole_exports_tenant ON public.whole_exports USING btree (tenant_id, asked_at);


--
-- Name: ix_whole_exports_there; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_whole_exports_there ON public.whole_exports USING btree (id) WHERE (removed_at IS NULL);


--
-- Name: ix_whole_exports_try_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_whole_exports_try_at ON public.whole_exports USING btree (try_at);


--
-- Name: ix_witnesses_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_witnesses_tenant ON public.witnesses USING btree (tenant_id);


--
-- Name: uix_admin_device_authorizations_pending_user_code; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_admin_device_authorizations_pending_user_code ON public.admin_device_authorizations USING btree (user_code_sha256) WHERE ((status)::text = 'pending'::text);


--
-- Name: uix_admin_mfa_resets_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_admin_mfa_resets_pending ON public.admin_mfa_resets USING btree (principal, target_admin_id) WHERE ((status)::text = 'pending'::text);


--
-- Name: uix_admin_passkeys_credential; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_admin_passkeys_credential ON public.admin_passkeys USING btree (rp_id, credential_id);


--
-- Name: uix_admin_recovery_codes_code; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_admin_recovery_codes_code ON public.admin_recovery_codes USING btree (principal, admin_id, code_sha256);


--
-- Name: uix_agent_identities_idp_subject; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_agent_identities_idp_subject ON public.agent_identities USING btree (idp_server_id, idp_subject) WHERE (deleted_at IS NULL);


--
-- Name: uix_agent_identities_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_agent_identities_tenant_name ON public.agent_identities USING btree (tenant_id, name) WHERE (deleted_at IS NULL);


--
-- Name: uix_agent_skill_blocks_live; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_agent_skill_blocks_live ON public.agent_skill_blocks USING btree (tenant_id, kind, value) WHERE (lifted_at IS NULL);


--
-- Name: uix_dcr_initial_access_tokens_sha256; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_dcr_initial_access_tokens_sha256 ON public.dcr_initial_access_tokens USING btree (token_sha256);


--
-- Name: uix_end_user_mfa_resets_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_end_user_mfa_resets_pending ON public.end_user_mfa_resets USING btree (end_user_id) WHERE ((status)::text = 'pending'::text);


--
-- Name: uix_end_user_recovery_codes_code; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_end_user_recovery_codes_code ON public.end_user_recovery_codes USING btree (end_user_id, code_sha256);


--
-- Name: uix_rgas_one_pin_per_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_rgas_one_pin_per_name ON public.resource_group_agent_skills USING btree (resource_group_id, pinned_skill_name) WHERE (pinned_skill_name IS NOT NULL);


--
-- Name: uix_service_account_tokens_sha256; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_service_account_tokens_sha256 ON public.service_account_tokens USING btree (token_sha256);


--
-- Name: uix_service_accounts_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_service_accounts_tenant_name ON public.service_accounts USING btree (tenant_id, lower((name)::text));


--
-- Name: uix_system_admins_email; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_system_admins_email ON public.system_admins USING btree (lower((email)::text));


--
-- Name: uix_system_admins_username; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_system_admins_username ON public.system_admins USING btree (lower((username)::text));


--
-- Name: uix_tenant_admins_tenant_email; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_tenant_admins_tenant_email ON public.tenant_admins USING btree (tenant_id, lower((email)::text));


--
-- Name: uix_tenant_admins_tenant_username; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uix_tenant_admins_tenant_username ON public.tenant_admins USING btree (tenant_id, lower((username)::text));


--
-- Name: uq_a2a_card_signing_keys_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_a2a_card_signing_keys_active ON public.a2a_card_signing_keys USING btree (tenant_id) WHERE ((status)::text = 'active'::text);


--
-- Name: uq_a2a_card_signing_keys_staged; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_a2a_card_signing_keys_staged ON public.a2a_card_signing_keys USING btree (tenant_id) WHERE ((status)::text = 'staged'::text);


--
-- Name: uq_achk_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_achk_tenant_name ON public.assurance_checks USING btree (tenant_id, name);


--
-- Name: uq_action_records_log_seq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_action_records_log_seq ON public.action_records USING btree (log_id, seq);


--
-- Name: uq_admin_invitations_colleague; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_admin_invitations_colleague ON public.admin_invitations USING btree (tenant_id, lower((email)::text)) WHERE ((ended_at IS NULL) AND ((kind)::text = 'colleague'::text));


--
-- Name: uq_admin_invitations_open; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_admin_invitations_open ON public.admin_invitations USING btree (tenant_id) WHERE ((ended_at IS NULL) AND ((kind)::text = ANY ((ARRAY['first'::character varying, 'recovery'::character varying])::text[])));


--
-- Name: uq_admin_invitations_password; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_admin_invitations_password ON public.admin_invitations USING btree (account_id) WHERE ((ended_at IS NULL) AND ((kind)::text = 'password'::text));


--
-- Name: uq_agent_identity_approval_history_current; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_agent_identity_approval_history_current ON public.agent_identity_approval_history USING btree (agent_id) WHERE (valid_to IS NULL);


--
-- Name: uq_ai_system_contracts_one_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_ai_system_contracts_one_active ON public.ai_system_contracts USING btree (tenant_id, ai_system_id) WHERE ((status)::text = 'active'::text);


--
-- Name: uq_ai_system_lifecycle_events_subject; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_ai_system_lifecycle_events_subject ON public.ai_system_lifecycle_events USING btree (tenant_id, ai_system_id, event_type, subject_id) WHERE (subject_id IS NOT NULL);


--
-- Name: uq_api_keys_rotated_from; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_api_keys_rotated_from ON public.api_keys USING btree (rotated_from_id) WHERE (rotated_from_id IS NOT NULL);


--
-- Name: uq_assurance_check_reviews_sample; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_assurance_check_reviews_sample ON public.assurance_check_reviews USING btree (check_id, evaluator_fingerprint, sample_key);


--
-- Name: uq_assurance_check_rubrics_period; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_assurance_check_rubrics_period ON public.assurance_check_rubrics USING btree (check_id, rubric_digest, period_start);


--
-- Name: uq_brutor_token_keys_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_brutor_token_keys_active ON public.brutor_token_keys USING btree (tenant_id) WHERE ((status)::text = 'active'::text);


--
-- Name: uq_ckr_check_version_run; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_ckr_check_version_run ON public.assurance_check_results USING btree (check_id, check_version, run_id) WHERE ((run_id IS NOT NULL) AND (NOT backtest));


--
-- Name: uq_ckv_check_version; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_ckv_check_version ON public.assurance_check_versions USING btree (check_id, version);


--
-- Name: uq_cloud_jobs_deletion_period; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_cloud_jobs_deletion_period ON public.cloud_jobs USING btree (customer_id, scope, period_since) WHERE (((kind)::text = 'deletion'::text) AND ((status)::text <> 'superseded'::text));


--
-- Name: uq_cloud_jobs_export_open; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_cloud_jobs_export_open ON public.cloud_jobs USING btree (customer_id) WHERE (((kind)::text = 'export'::text) AND ((status)::text = ANY ((ARRAY['waiting'::character varying, 'running'::character varying])::text[])));


--
-- Name: uq_compliance_notice_configs_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_compliance_notice_configs_scope ON public.compliance_notice_configs USING btree (tenant_id, COALESCE(ai_system_id, ''::character varying));


--
-- Name: uq_compliance_reports_period; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_compliance_reports_period ON public.compliance_reports USING btree (tenant_id, framework_id, COALESCE(ai_system_id, ''::character varying), cadence, period_start);


--
-- Name: uq_dig_tenant_week; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_dig_tenant_week ON public.assurance_digests USING btree (tenant_id, week_start);


--
-- Name: uq_end_users_tenant_email_ci; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_end_users_tenant_email_ci ON public.end_users USING btree (tenant_id, lower((email)::text)) WHERE (email IS NOT NULL);


--
-- Name: uq_end_users_tenant_username_ci; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_end_users_tenant_username_ci ON public.end_users USING btree (tenant_id, lower((username)::text));


--
-- Name: uq_evidence_signing_keys_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_evidence_signing_keys_active ON public.evidence_signing_keys USING btree (tenant_id) WHERE ((status)::text = 'active'::text);


--
-- Name: uq_evidence_tree_heads_log_size; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_evidence_tree_heads_log_size ON public.evidence_tree_heads USING btree (log_id, tree_size);


--
-- Name: uq_idp_servers_tenant_aws_server_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_idp_servers_tenant_aws_server_id ON public.idp_servers USING btree (tenant_id, aws_server_id) WHERE (aws_server_id IS NOT NULL);


--
-- Name: uq_idp_servers_tenant_oidc_issuer; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_idp_servers_tenant_oidc_issuer ON public.idp_servers USING btree (tenant_id, issuer) WHERE ((protocol)::text = 'oidc'::text);


--
-- Name: uq_idp_servers_tenant_trust_domain; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_idp_servers_tenant_trust_domain ON public.idp_servers USING btree (tenant_id, spiffe_trust_domain) WHERE (spiffe_trust_domain IS NOT NULL);


--
-- Name: uq_idp_trust_bundle_sources_url; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_idp_trust_bundle_sources_url ON public.idp_trust_bundle_sources USING btree (idp_server_id, url) WHERE (url IS NOT NULL);


--
-- Name: uq_inbox_open_fingerprint; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_inbox_open_fingerprint ON public.assurance_inbox_items USING btree (tenant_id, fingerprint) WHERE ((state)::text <> 'resolved'::text);


--
-- Name: uq_issuer_signing_keys_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_issuer_signing_keys_active ON public.issuer_signing_keys USING btree (issuer) WHERE ((status)::text = 'active'::text);


--
-- Name: uq_issuer_signing_keys_staged; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_issuer_signing_keys_staged ON public.issuer_signing_keys USING btree (issuer) WHERE ((status)::text = 'staged'::text);


--
-- Name: uq_kb_documents_connector_doc_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_kb_documents_connector_doc_key ON public.kb_documents USING btree (connector_doc_key) WHERE (connector_doc_key IS NOT NULL);


--
-- Name: uq_kb_embedding_spaces_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_kb_embedding_spaces_active ON public.kb_embedding_spaces USING btree (tenant_id) WHERE ((state)::text = 'active'::text);


--
-- Name: uq_kb_embedding_spaces_building; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_kb_embedding_spaces_building ON public.kb_embedding_spaces USING btree (tenant_id) WHERE ((state)::text = 'building'::text);


--
-- Name: uq_kb_embedding_spaces_generation; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_kb_embedding_spaces_generation ON public.kb_embedding_spaces USING btree (tenant_id, generation);


--
-- Name: uq_keyring_versions_one_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_keyring_versions_one_active ON public.keyring_versions USING btree (state) WHERE ((state)::text = 'active'::text);


--
-- Name: uq_keyring_versions_one_bootstrap; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_keyring_versions_one_bootstrap ON public.keyring_versions USING btree (origin) WHERE ((origin)::text = 'bootstrap'::text);


--
-- Name: uq_keyring_versions_one_staged; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_keyring_versions_one_staged ON public.keyring_versions USING btree (state) WHERE ((state)::text = 'staged'::text);


--
-- Name: uq_llm_model_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_llm_model_tenant_name ON public.llm_model USING btree (tenant_id, name);


--
-- Name: uq_mcp_servers_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_mcp_servers_tenant_name ON public.mcp_servers USING btree (tenant_id, name);


--
-- Name: uq_ndel_subscription_event; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_ndel_subscription_event ON public.notification_deliveries USING btree (subscription_id, inbox_event_id);


--
-- Name: uq_network_bridge_enrolments_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_network_bridge_enrolments_id ON public.network_bridge_enrolments USING btree (id);


--
-- Name: uq_network_bridges_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_network_bridges_id ON public.network_bridges USING btree (id);


--
-- Name: uq_network_bridges_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_network_bridges_key ON public.network_bridges USING btree (tenant_id, key_fingerprint);


--
-- Name: uq_network_bridges_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_network_bridges_name ON public.network_bridges USING btree (tenant_id, network_id, name) WHERE ((state)::text <> 'revoked'::text);


--
-- Name: uq_portal_signup_tokens_open_invite; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_portal_signup_tokens_open_invite ON public.portal_signup_tokens USING btree (tenant_id, lower((email)::text)) WHERE (((purpose)::text = 'invite'::text) AND (consumed_at IS NULL) AND (revoked_at IS NULL));


--
-- Name: uq_portal_signup_tokens_sha256; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_portal_signup_tokens_sha256 ON public.portal_signup_tokens USING btree (token_sha256);


--
-- Name: uq_private_network_addresses_address; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_private_network_addresses_address ON public.private_network_addresses USING btree (tenant_id, address);


--
-- Name: uq_private_networks_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_private_networks_name ON public.private_networks USING btree (tenant_id, name);


--
-- Name: uq_proxy_logs_chain_seq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_proxy_logs_chain_seq ON public.proxy_logs USING btree (chain_id, chain_seq) WHERE (chain_id IS NOT NULL);


--
-- Name: uq_rgpcp_group_default; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_rgpcp_group_default ON public.resource_group_prompt_cache_policies USING btree (resource_group_id) WHERE (model_id IS NULL);


--
-- Name: uq_rgpcp_group_model; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_rgpcp_group_model ON public.resource_group_prompt_cache_policies USING btree (resource_group_id, model_id) WHERE (model_id IS NOT NULL);


--
-- Name: uq_server_configs_tenant_server_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_server_configs_tenant_server_name ON public.server_configs USING btree (tenant_id, mcp_server_id, name);


--
-- Name: uq_server_configs_tenant_vserver_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_server_configs_tenant_vserver_name ON public.server_configs USING btree (tenant_id, virtual_server_id, name);


--
-- Name: uq_skill_scan_request_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_skill_scan_request_pending ON public.agent_skill_scan_requests USING btree (tenant_id, skill_id, content_hash, scanner_id) WHERE ((status)::text = ANY ((ARRAY['queued'::character varying, 'running'::character varying])::text[]));


--
-- Name: uq_system_alerts_active_dedup; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_system_alerts_active_dedup ON public.system_alerts USING btree (dedup_key) WHERE ((status)::text = ANY ((ARRAY['active'::character varying, 'acknowledged'::character varying])::text[]));


--
-- Name: uq_tenant_addresses_fold; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_tenant_addresses_fold ON public.tenant_addresses USING btree (fold) WHERE (NOT similar_allowed);


--
-- Name: uq_tenant_addresses_main; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_tenant_addresses_main ON public.tenant_addresses USING btree (customer_id) WHERE ((role)::text = 'main'::text);


--
-- Name: uq_virtual_servers_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_virtual_servers_tenant_name ON public.virtual_servers USING btree (tenant_id, name);


--
-- Name: agent_cards agent_cards_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER agent_cards_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.agent_cards FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: agent_skills agent_skills_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER agent_skills_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.agent_skills FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: argument_policies argument_policies_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER argument_policies_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.argument_policies FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: end_user_group_members end_user_group_members_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER end_user_group_members_one_tenant BEFORE INSERT OR UPDATE OF end_user_group_id, end_user_id ON public.end_user_group_members FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('end_user_group_id', 'end_user_groups', 'end_user_id', 'end_users');


--
-- Name: end_user_groups end_user_groups_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER end_user_groups_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.end_user_groups FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: end_users end_users_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER end_users_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.end_users FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: guardrail_configs guardrail_configs_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER guardrail_configs_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.guardrail_configs FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: resource_group_kb_collections kb_collection_bindings_change_log; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER kb_collection_bindings_change_log AFTER INSERT OR DELETE ON public.resource_group_kb_collections FOR EACH ROW EXECUTE FUNCTION public.kb_collection_bindings_change_log();


--
-- Name: kb_collections kb_collections_change_log; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER kb_collections_change_log AFTER DELETE OR UPDATE ON public.kb_collections FOR EACH ROW EXECUTE FUNCTION public.kb_collections_change_log();


--
-- Name: kb_collections kb_collections_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER kb_collections_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.kb_collections FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: kb_connectors kb_connectors_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER kb_connectors_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.kb_connectors FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: kb_documents kb_documents_acl_version; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER kb_documents_acl_version BEFORE UPDATE ON public.kb_documents FOR EACH ROW EXECUTE FUNCTION public.kb_documents_acl_version();


--
-- Name: kb_documents kb_documents_change_log; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER kb_documents_change_log AFTER INSERT OR DELETE OR UPDATE ON public.kb_documents FOR EACH ROW EXECUTE FUNCTION public.kb_documents_change_log();


--
-- Name: llm_model llm_model_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER llm_model_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.llm_model FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: llm_routing_group llm_routing_group_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER llm_routing_group_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.llm_routing_group FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: llm_routing_group llm_routing_group_takes_its_bindings; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER llm_routing_group_takes_its_bindings AFTER DELETE ON public.llm_routing_group FOR EACH ROW EXECUTE FUNCTION public.brutor_bound_via_goes_with_its_group();


--
-- Name: llm_runner_machines llm_runner_machines_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER llm_runner_machines_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.llm_runner_machines FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: prompt_cache_policies prompt_cache_policies_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER prompt_cache_policies_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.prompt_cache_policies FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: resource_group_agent_cards resource_group_agent_cards_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_agent_cards_one_tenant BEFORE INSERT OR UPDATE OF agent_card_id, resource_group_id ON public.resource_group_agent_cards FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('agent_card_id', 'agent_cards', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_agent_skills resource_group_agent_skills_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_agent_skills_one_tenant BEFORE INSERT OR UPDATE OF agent_skill_id, resource_group_id ON public.resource_group_agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('agent_skill_id', 'agent_skills', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_argument_policies resource_group_argument_policies_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_argument_policies_one_tenant BEFORE INSERT OR UPDATE OF argument_policy_id, resource_group_id ON public.resource_group_argument_policies FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('argument_policy_id', 'argument_policies', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_cache_configs resource_group_cache_configs_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_cache_configs_one_tenant BEFORE INSERT OR UPDATE OF cache_config_id, resource_group_id ON public.resource_group_cache_configs FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('cache_config_id', 'semantic_cache_configs', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_deployment_machines resource_group_deployment_machines_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_deployment_machines_one_tenant BEFORE INSERT OR UPDATE OF machine_id, resource_group_id ON public.resource_group_deployment_machines FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('machine_id', 'llm_runner_machines', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_end_user_groups resource_group_end_user_groups_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_end_user_groups_one_tenant BEFORE INSERT OR UPDATE OF end_user_group_id, resource_group_id ON public.resource_group_end_user_groups FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('end_user_group_id', 'end_user_groups', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_guardrails resource_group_guardrails_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_guardrails_one_tenant BEFORE INSERT OR UPDATE OF guardrail_config_id, resource_group_id ON public.resource_group_guardrails FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('guardrail_config_id', 'guardrail_configs', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_kb_collections resource_group_kb_collections_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_kb_collections_one_tenant BEFORE INSERT OR UPDATE OF kb_collection_id, resource_group_id ON public.resource_group_kb_collections FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('kb_collection_id', 'kb_collections', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_kb_connectors resource_group_kb_connectors_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_kb_connectors_one_tenant BEFORE INSERT OR UPDATE OF kb_connector_id, resource_group_id ON public.resource_group_kb_connectors FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('kb_connector_id', 'kb_connectors', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_llm_models resource_group_llm_models_bound_via; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_llm_models_bound_via BEFORE INSERT OR UPDATE OF bound_via_routing_group_id, resource_group_id ON public.resource_group_llm_models FOR EACH ROW WHEN ((new.bound_via_routing_group_id IS NOT NULL)) EXECUTE FUNCTION public.brutor_bound_via_of_the_tenant();


--
-- Name: resource_group_llm_models resource_group_llm_models_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_llm_models_one_tenant BEFORE INSERT OR UPDATE OF llm_model_id, resource_group_id ON public.resource_group_llm_models FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('llm_model_id', 'llm_model', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_prompt_cache_policies resource_group_prompt_cache_policies_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_prompt_cache_policies_one_tenant BEFORE INSERT OR UPDATE OF model_id, prompt_cache_policy_id, resource_group_id ON public.resource_group_prompt_cache_policies FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('model_id', 'llm_model', 'prompt_cache_policy_id', 'prompt_cache_policies', 'resource_group_id', 'resource_groups');


--
-- Name: resource_group_semantic_policies resource_group_semantic_policies_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_semantic_policies_one_tenant BEFORE INSERT OR UPDATE OF resource_group_id, semantic_policy_id ON public.resource_group_semantic_policies FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('resource_group_id', 'resource_groups', 'semantic_policy_id', 'semantic_policies');


--
-- Name: resource_group_server_configs resource_group_server_configs_one_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_group_server_configs_one_tenant BEFORE INSERT OR UPDATE OF resource_group_id, server_config_id ON public.resource_group_server_configs FOR EACH ROW EXECUTE FUNCTION public.brutor_one_tenant_membership('resource_group_id', 'resource_groups', 'server_config_id', 'server_configs');


--
-- Name: resource_groups resource_groups_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER resource_groups_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.resource_groups FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: semantic_cache_configs semantic_cache_configs_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER semantic_cache_configs_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.semantic_cache_configs FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: semantic_policies semantic_policies_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER semantic_policies_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.semantic_policies FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: server_configs server_configs_keeps_its_tenant; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER server_configs_keeps_its_tenant BEFORE UPDATE OF tenant_id ON public.server_configs FOR EACH ROW WHEN (((old.tenant_id)::text IS DISTINCT FROM (new.tenant_id)::text)) EXECUTE FUNCTION public.brutor_tenant_never_changes();


--
-- Name: agent_skill_active_versions trg_agent_skill_active_versions; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skill_active_versions BEFORE INSERT OR UPDATE ON public.agent_skill_active_versions FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_active_version();


--
-- Name: agent_skill_assets trg_agent_skill_assets_file_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skill_assets_file_lock BEFORE INSERT OR DELETE OR UPDATE ON public.agent_skill_assets FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_file_lock();


--
-- Name: agent_skill_blocks trg_agent_skill_blocks_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skill_blocks_guard BEFORE DELETE OR UPDATE ON public.agent_skill_blocks FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_blocks_guard();


--
-- Name: agent_skill_executions trg_agent_skill_executions_content_hash; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skill_executions_content_hash BEFORE INSERT ON public.agent_skill_executions FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_execution_hash();


--
-- Name: agent_skills trg_agent_skill_origin_kept; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skill_origin_kept BEFORE UPDATE OF origin_type ON public.agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_skill_origin_kept();


--
-- Name: agent_skill_resources trg_agent_skill_resources_file_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skill_resources_file_lock BEFORE INSERT OR DELETE OR UPDATE ON public.agent_skill_resources FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_file_lock();


--
-- Name: agent_skill_scripts trg_agent_skill_scripts_file_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skill_scripts_file_lock BEFORE INSERT OR DELETE OR UPDATE ON public.agent_skill_scripts FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_file_lock();


--
-- Name: agent_skills trg_agent_skills_lifecycle_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skills_lifecycle_lock BEFORE INSERT OR DELETE OR UPDATE ON public.agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_lifecycle_lock();


--
-- Name: agent_skills trg_agent_skills_original_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skills_original_lock BEFORE UPDATE OF original_digest, original_bundle_digest ON public.agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_original_lock();


--
-- Name: agent_skills trg_agent_skills_repository_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skills_repository_lock BEFORE UPDATE OF source_repository ON public.agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_repository_lock();


--
-- Name: agent_skills trg_agent_skills_version_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skills_version_lock BEFORE INSERT OR UPDATE ON public.agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_version_lock();


--
-- Name: agent_skills trg_agent_skills_zz_block_list; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_agent_skills_zz_block_list BEFORE INSERT OR UPDATE OF status, enabled, distribution_enabled ON public.agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_block_list();


--
-- Name: oauth_tokens trg_oauth_tokens_credential_generation; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_oauth_tokens_credential_generation BEFORE UPDATE OF revoked ON public.oauth_tokens FOR EACH ROW EXECUTE FUNCTION public.oauth_tokens_new_credential_generation();


--
-- Name: resource_group_agent_skills trg_rgas_pin; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_rgas_pin BEFORE INSERT OR UPDATE ON public.resource_group_agent_skills FOR EACH ROW EXECUTE FUNCTION public.brutor_agent_skill_pin();


--
-- Name: agent_skill_admission_exceptions trg_skill_admission_exception_revoke_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_admission_exception_revoke_only BEFORE UPDATE ON public.agent_skill_admission_exceptions FOR EACH ROW EXECUTE FUNCTION public.brutor_admission_exception_revoke_only();


--
-- Name: agent_skill_admission_policies trg_skill_admission_policy_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_admission_policy_append_only BEFORE UPDATE ON public.agent_skill_admission_policies FOR EACH ROW EXECUTE FUNCTION public.brutor_admission_append_only();


--
-- Name: agent_skill_admission_exceptions trg_skill_clearance_exception; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_clearance_exception AFTER INSERT OR UPDATE ON public.agent_skill_admission_exceptions FOR EACH ROW EXECUTE FUNCTION public.brutor_skill_clearance_forget_skill();


--
-- Name: agent_skill_scan_evidence trg_skill_clearance_new_evidence; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_clearance_new_evidence AFTER INSERT ON public.agent_skill_scan_evidence FOR EACH ROW EXECUTE FUNCTION public.brutor_skill_clearance_forget_skill();


--
-- Name: agent_skill_admission_policies trg_skill_clearance_policy; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_clearance_policy AFTER INSERT ON public.agent_skill_admission_policies FOR EACH ROW EXECUTE FUNCTION public.brutor_skill_clearance_forget_tenant();


--
-- Name: agent_skill_dependency_inventories trg_skill_dependency_inventory_fixed; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_dependency_inventory_fixed BEFORE UPDATE ON public.agent_skill_dependency_inventories FOR EACH ROW EXECUTE FUNCTION public.brutor_inventory_fixed();


--
-- Name: agent_skill_inventory_dependencies trg_skill_inventory_dependency_fixed; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_inventory_dependency_fixed BEFORE UPDATE ON public.agent_skill_inventory_dependencies FOR EACH ROW EXECUTE FUNCTION public.brutor_inventory_fixed();


--
-- Name: agent_skill_rescan_results trg_skill_rescan_result_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_rescan_result_guard BEFORE INSERT OR UPDATE ON public.agent_skill_rescan_results FOR EACH ROW EXECUTE FUNCTION public.brutor_rescan_result_guard();


--
-- Name: agent_skill_scan_evidence trg_skill_scan_evidence_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_scan_evidence_append_only BEFORE UPDATE ON public.agent_skill_scan_evidence FOR EACH ROW EXECUTE FUNCTION public.brutor_admission_append_only();


--
-- Name: agent_skill_scan_requests trg_skill_scan_request_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_skill_scan_request_guard BEFORE INSERT OR UPDATE ON public.agent_skill_scan_requests FOR EACH ROW EXECUTE FUNCTION public.brutor_scan_request_guard();


--
-- Name: a2a_card_signing_keys a2a_card_signing_keys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_card_signing_keys
    ADD CONSTRAINT a2a_card_signing_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: a2a_push_notification_configs a2a_push_notification_configs_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_push_notification_configs
    ADD CONSTRAINT a2a_push_notification_configs_task_id_fkey FOREIGN KEY (tenant_id, task_id) REFERENCES public.a2a_tasks(tenant_id, id) ON DELETE CASCADE;


--
-- Name: a2a_push_notification_configs a2a_push_notification_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_push_notification_configs
    ADD CONSTRAINT a2a_push_notification_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: a2a_tasks a2a_tasks_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_tasks
    ADD CONSTRAINT a2a_tasks_resource_group_id_fkey FOREIGN KEY (tenant_id, resource_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (resource_group_id);


--
-- Name: a2a_tasks a2a_tasks_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.a2a_tasks
    ADD CONSTRAINT a2a_tasks_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: acs_policy_attachments acs_policy_attachments_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.acs_policy_attachments
    ADD CONSTRAINT acs_policy_attachments_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: acs_policy_attachments acs_policy_attachments_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.acs_policy_attachments
    ADD CONSTRAINT acs_policy_attachments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: admin_invitations admin_invitations_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_invitations
    ADD CONSTRAINT admin_invitations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: admin_passkeys admin_passkeys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_passkeys
    ADD CONSTRAINT admin_passkeys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_card_capabilities agent_card_capabilities_agent_card_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_card_capabilities
    ADD CONSTRAINT agent_card_capabilities_agent_card_id_fkey FOREIGN KEY (agent_card_id) REFERENCES public.agent_cards(id) ON DELETE CASCADE;


--
-- Name: agent_cards agent_cards_serving_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_cards
    ADD CONSTRAINT agent_cards_serving_agent_id_fkey FOREIGN KEY (tenant_id, serving_agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE SET NULL (serving_agent_id);


--
-- Name: agent_cards agent_cards_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_cards
    ADD CONSTRAINT agent_cards_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_certificate_denials agent_certificate_denials_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_certificate_denials
    ADD CONSTRAINT agent_certificate_denials_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_grants agent_grants_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_grants
    ADD CONSTRAINT agent_grants_agent_id_fkey FOREIGN KEY (tenant_id, agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_grants agent_grants_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_grants
    ADD CONSTRAINT agent_grants_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_identities agent_identities_idp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identities
    ADD CONSTRAINT agent_identities_idp_server_id_fkey FOREIGN KEY (tenant_id, idp_server_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE SET NULL (idp_server_id);


--
-- Name: agent_identities agent_identities_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identities
    ADD CONSTRAINT agent_identities_owner_user_id_fkey FOREIGN KEY (tenant_id, owner_user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE SET NULL (owner_user_id);


--
-- Name: agent_identities agent_identities_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identities
    ADD CONSTRAINT agent_identities_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_identity_approval_history agent_identity_approval_history_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identity_approval_history
    ADD CONSTRAINT agent_identity_approval_history_agent_id_fkey FOREIGN KEY (tenant_id, agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_identity_approval_history agent_identity_approval_history_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_identity_approval_history
    ADD CONSTRAINT agent_identity_approval_history_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_implementation_releases agent_implementation_releases_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_implementation_releases
    ADD CONSTRAINT agent_implementation_releases_agent_id_fkey FOREIGN KEY (tenant_id, agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_implementation_releases agent_implementation_releases_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_implementation_releases
    ADD CONSTRAINT agent_implementation_releases_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_activations agent_skill_activations_parent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_activations
    ADD CONSTRAINT agent_skill_activations_parent_id_fkey FOREIGN KEY (tenant_id, parent_id) REFERENCES public.agent_skill_activations(tenant_id, id) ON DELETE SET NULL (parent_id);


--
-- Name: agent_skill_activations agent_skill_activations_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_activations
    ADD CONSTRAINT agent_skill_activations_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE SET NULL (skill_id);


--
-- Name: agent_skill_activations agent_skill_activations_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_activations
    ADD CONSTRAINT agent_skill_activations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_active_versions agent_skill_active_versions_agent_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_active_versions
    ADD CONSTRAINT agent_skill_active_versions_agent_skill_id_fkey FOREIGN KEY (tenant_id, agent_skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_active_versions agent_skill_active_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_active_versions
    ADD CONSTRAINT agent_skill_active_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_admission_exceptions agent_skill_admission_exceptions_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_admission_exceptions
    ADD CONSTRAINT agent_skill_admission_exceptions_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_admission_exceptions agent_skill_admission_exceptions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_admission_exceptions
    ADD CONSTRAINT agent_skill_admission_exceptions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_admission_policies agent_skill_admission_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_admission_policies
    ADD CONSTRAINT agent_skill_admission_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_assets agent_skill_assets_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_assets
    ADD CONSTRAINT agent_skill_assets_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_assets agent_skill_assets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_assets
    ADD CONSTRAINT agent_skill_assets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_blocks agent_skill_blocks_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_blocks
    ADD CONSTRAINT agent_skill_blocks_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_dependencies agent_skill_dependencies_dependency_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependencies
    ADD CONSTRAINT agent_skill_dependencies_dependency_skill_id_fkey FOREIGN KEY (tenant_id, dependency_skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_dependencies agent_skill_dependencies_parent_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependencies
    ADD CONSTRAINT agent_skill_dependencies_parent_skill_id_fkey FOREIGN KEY (tenant_id, parent_skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_dependencies agent_skill_dependencies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependencies
    ADD CONSTRAINT agent_skill_dependencies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_dependency_inventories agent_skill_dependency_inventories_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependency_inventories
    ADD CONSTRAINT agent_skill_dependency_inventories_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_dependency_inventories agent_skill_dependency_inventories_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_dependency_inventories
    ADD CONSTRAINT agent_skill_dependency_inventories_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_distribution_clearances agent_skill_distribution_clearances_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_distribution_clearances
    ADD CONSTRAINT agent_skill_distribution_clearances_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_distribution_clearances agent_skill_distribution_clearances_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_distribution_clearances
    ADD CONSTRAINT agent_skill_distribution_clearances_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_executions agent_skill_executions_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_executions
    ADD CONSTRAINT agent_skill_executions_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (group_id);


--
-- Name: agent_skill_executions agent_skill_executions_parent_execution_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_executions
    ADD CONSTRAINT agent_skill_executions_parent_execution_id_fkey FOREIGN KEY (tenant_id, parent_execution_id) REFERENCES public.agent_skill_executions(tenant_id, id) ON DELETE SET NULL (parent_execution_id);


--
-- Name: agent_skill_executions agent_skill_executions_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_executions
    ADD CONSTRAINT agent_skill_executions_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE SET NULL (skill_id);


--
-- Name: agent_skill_executions agent_skill_executions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_executions
    ADD CONSTRAINT agent_skill_executions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_executions agent_skill_executions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_executions
    ADD CONSTRAINT agent_skill_executions_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE SET NULL (user_id);


--
-- Name: agent_skill_inventory_dependencies agent_skill_inventory_dependencies_inventory_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_inventory_dependencies
    ADD CONSTRAINT agent_skill_inventory_dependencies_inventory_id_fkey FOREIGN KEY (tenant_id, inventory_id) REFERENCES public.agent_skill_dependency_inventories(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_inventory_dependencies agent_skill_inventory_dependencies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_inventory_dependencies
    ADD CONSTRAINT agent_skill_inventory_dependencies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_rescan_results agent_skill_rescan_results_evidence_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_rescan_results
    ADD CONSTRAINT agent_skill_rescan_results_evidence_id_fkey FOREIGN KEY (tenant_id, evidence_id) REFERENCES public.agent_skill_scan_evidence(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_rescan_results agent_skill_rescan_results_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_rescan_results
    ADD CONSTRAINT agent_skill_rescan_results_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_rescan_results agent_skill_rescan_results_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_rescan_results
    ADD CONSTRAINT agent_skill_rescan_results_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_resources agent_skill_resources_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_resources
    ADD CONSTRAINT agent_skill_resources_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_resources agent_skill_resources_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_resources
    ADD CONSTRAINT agent_skill_resources_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_scan_evidence agent_skill_scan_evidence_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_evidence
    ADD CONSTRAINT agent_skill_scan_evidence_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_scan_evidence agent_skill_scan_evidence_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_evidence
    ADD CONSTRAINT agent_skill_scan_evidence_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_scan_requests agent_skill_scan_requests_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_requests
    ADD CONSTRAINT agent_skill_scan_requests_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_scan_requests agent_skill_scan_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_requests
    ADD CONSTRAINT agent_skill_scan_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skill_scripts agent_skill_scripts_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scripts
    ADD CONSTRAINT agent_skill_scripts_skill_id_fkey FOREIGN KEY (tenant_id, skill_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skill_scripts agent_skill_scripts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scripts
    ADD CONSTRAINT agent_skill_scripts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_skills agent_skills_source_repo_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skills
    ADD CONSTRAINT agent_skills_source_repo_id_fkey FOREIGN KEY (tenant_id, source_repo_id) REFERENCES public.skill_sources(tenant_id, id) ON DELETE SET NULL (source_repo_id);


--
-- Name: agent_skills agent_skills_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skills
    ADD CONSTRAINT agent_skills_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_asset_factsheets ai_asset_factsheets_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_asset_factsheets
    ADD CONSTRAINT ai_asset_factsheets_asset_id_fkey FOREIGN KEY (tenant_id, asset_id) REFERENCES public.ai_assets(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_asset_factsheets ai_asset_factsheets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_asset_factsheets
    ADD CONSTRAINT ai_asset_factsheets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_assets ai_assets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_assets
    ADD CONSTRAINT ai_assets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_assurance_reports ai_system_assurance_reports_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_assurance_reports
    ADD CONSTRAINT ai_system_assurance_reports_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_assurance_reports ai_system_assurance_reports_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_assurance_reports
    ADD CONSTRAINT ai_system_assurance_reports_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_baseline_epochs ai_system_baseline_epochs_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baseline_epochs
    ADD CONSTRAINT ai_system_baseline_epochs_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_baseline_epochs ai_system_baseline_epochs_drift_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baseline_epochs
    ADD CONSTRAINT ai_system_baseline_epochs_drift_event_id_fkey FOREIGN KEY (tenant_id, drift_event_id) REFERENCES public.ai_system_drift_events(tenant_id, id) ON DELETE SET NULL (drift_event_id);


--
-- Name: ai_system_baseline_epochs ai_system_baseline_epochs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baseline_epochs
    ADD CONSTRAINT ai_system_baseline_epochs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_baselines ai_system_baselines_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baselines
    ADD CONSTRAINT ai_system_baselines_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_baselines ai_system_baselines_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_baselines
    ADD CONSTRAINT ai_system_baselines_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_change_previews ai_system_change_previews_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_change_previews
    ADD CONSTRAINT ai_system_change_previews_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_change_previews ai_system_change_previews_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_change_previews
    ADD CONSTRAINT ai_system_change_previews_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_compliance_profiles ai_system_compliance_profiles_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_compliance_profiles
    ADD CONSTRAINT ai_system_compliance_profiles_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_contracts ai_system_contracts_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_contracts
    ADD CONSTRAINT ai_system_contracts_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_contracts ai_system_contracts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_contracts
    ADD CONSTRAINT ai_system_contracts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_dependencies ai_system_dependencies_agent_card_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT ai_system_dependencies_agent_card_id_fkey FOREIGN KEY (tenant_id, agent_card_id) REFERENCES public.agent_cards(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_dependencies ai_system_dependencies_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT ai_system_dependencies_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_dependencies ai_system_dependencies_depends_on_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT ai_system_dependencies_depends_on_system_id_fkey FOREIGN KEY (tenant_id, depends_on_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_dependencies ai_system_dependencies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_dependencies
    ADD CONSTRAINT ai_system_dependencies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_drift_events ai_system_drift_events_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_drift_events
    ADD CONSTRAINT ai_system_drift_events_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_drift_events ai_system_drift_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_drift_events
    ADD CONSTRAINT ai_system_drift_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_gate_exceptions ai_system_gate_exceptions_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_gate_exceptions
    ADD CONSTRAINT ai_system_gate_exceptions_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_gate_exceptions ai_system_gate_exceptions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_gate_exceptions
    ADD CONSTRAINT ai_system_gate_exceptions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_health ai_system_health_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_health
    ADD CONSTRAINT ai_system_health_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_health ai_system_health_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_health
    ADD CONSTRAINT ai_system_health_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_incident_window_findings ai_system_incident_window_findings_drift_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_window_findings
    ADD CONSTRAINT ai_system_incident_window_findings_drift_event_id_fkey FOREIGN KEY (tenant_id, drift_event_id) REFERENCES public.ai_system_drift_events(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_incident_window_findings ai_system_incident_window_findings_incident_window_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_window_findings
    ADD CONSTRAINT ai_system_incident_window_findings_incident_window_id_fkey FOREIGN KEY (tenant_id, incident_window_id) REFERENCES public.ai_system_incident_windows(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_incident_window_findings ai_system_incident_window_findings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_window_findings
    ADD CONSTRAINT ai_system_incident_window_findings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_incident_windows ai_system_incident_windows_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_windows
    ADD CONSTRAINT ai_system_incident_windows_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_incident_windows ai_system_incident_windows_drift_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_windows
    ADD CONSTRAINT ai_system_incident_windows_drift_event_id_fkey FOREIGN KEY (tenant_id, drift_event_id) REFERENCES public.ai_system_drift_events(tenant_id, id) ON DELETE SET NULL (drift_event_id);


--
-- Name: ai_system_incident_windows ai_system_incident_windows_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_incident_windows
    ADD CONSTRAINT ai_system_incident_windows_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_lifecycle_events ai_system_lifecycle_events_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_lifecycle_events
    ADD CONSTRAINT ai_system_lifecycle_events_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_lifecycle_events ai_system_lifecycle_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_lifecycle_events
    ADD CONSTRAINT ai_system_lifecycle_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_liveness_expectations ai_system_liveness_expectations_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_liveness_expectations
    ADD CONSTRAINT ai_system_liveness_expectations_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_liveness_expectations ai_system_liveness_expectations_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_liveness_expectations
    ADD CONSTRAINT ai_system_liveness_expectations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_cases ai_system_replay_cases_source_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_cases
    ADD CONSTRAINT ai_system_replay_cases_source_run_id_fkey FOREIGN KEY (tenant_id, source_run_id) REFERENCES public.ai_system_runs(tenant_id, id) ON DELETE SET NULL (source_run_id);


--
-- Name: ai_system_replay_cases ai_system_replay_cases_suite_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_cases
    ADD CONSTRAINT ai_system_replay_cases_suite_id_fkey FOREIGN KEY (tenant_id, suite_id) REFERENCES public.ai_system_replay_suites(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_cases ai_system_replay_cases_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_cases
    ADD CONSTRAINT ai_system_replay_cases_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_runs ai_system_replay_runs_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_runs
    ADD CONSTRAINT ai_system_replay_runs_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_runs ai_system_replay_runs_contract_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_runs
    ADD CONSTRAINT ai_system_replay_runs_contract_id_fkey FOREIGN KEY (tenant_id, contract_id) REFERENCES public.ai_system_contracts(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_runs ai_system_replay_runs_preview_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_runs
    ADD CONSTRAINT ai_system_replay_runs_preview_id_fkey FOREIGN KEY (tenant_id, preview_id) REFERENCES public.ai_system_change_previews(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_runs ai_system_replay_runs_suite_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_runs
    ADD CONSTRAINT ai_system_replay_runs_suite_id_fkey FOREIGN KEY (tenant_id, suite_id) REFERENCES public.ai_system_replay_suites(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_runs ai_system_replay_runs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_runs
    ADD CONSTRAINT ai_system_replay_runs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_suites ai_system_replay_suites_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_suites
    ADD CONSTRAINT ai_system_replay_suites_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_replay_suites ai_system_replay_suites_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_replay_suites
    ADD CONSTRAINT ai_system_replay_suites_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_response_policies ai_system_response_policies_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_response_policies
    ADD CONSTRAINT ai_system_response_policies_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_response_policies ai_system_response_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_response_policies
    ADD CONSTRAINT ai_system_response_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_run_segments ai_system_run_segments_root_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_segments
    ADD CONSTRAINT ai_system_run_segments_root_system_id_fkey FOREIGN KEY (tenant_id, root_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (root_system_id);


--
-- Name: ai_system_run_segments ai_system_run_segments_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_segments
    ADD CONSTRAINT ai_system_run_segments_run_id_fkey FOREIGN KEY (tenant_id, run_id) REFERENCES public.ai_system_runs(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_run_segments ai_system_run_segments_segment_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_segments
    ADD CONSTRAINT ai_system_run_segments_segment_system_id_fkey FOREIGN KEY (tenant_id, segment_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_run_segments ai_system_run_segments_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_segments
    ADD CONSTRAINT ai_system_run_segments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_runs ai_system_runs_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runs
    ADD CONSTRAINT ai_system_runs_agent_id_fkey FOREIGN KEY (tenant_id, agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE SET NULL (agent_id);


--
-- Name: ai_system_runs ai_system_runs_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runs
    ADD CONSTRAINT ai_system_runs_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (ai_system_id);


--
-- Name: ai_system_runs ai_system_runs_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runs
    ADD CONSTRAINT ai_system_runs_resource_group_id_fkey FOREIGN KEY (tenant_id, resource_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (resource_group_id);


--
-- Name: ai_system_runs ai_system_runs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runs
    ADD CONSTRAINT ai_system_runs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ai_system_runtime_hooks ai_system_runtime_hooks_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runtime_hooks
    ADD CONSTRAINT ai_system_runtime_hooks_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: ai_system_runtime_hooks ai_system_runtime_hooks_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_runtime_hooks
    ADD CONSTRAINT ai_system_runtime_hooks_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: api_keys api_keys_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_agent_id_fkey FOREIGN KEY (tenant_id, agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE CASCADE;


--
-- Name: api_keys api_keys_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: api_keys api_keys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: api_keys api_keys_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: argument_policies argument_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.argument_policies
    ADD CONSTRAINT argument_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: assurance_check_results assurance_check_results_check_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_results
    ADD CONSTRAINT assurance_check_results_check_id_fkey FOREIGN KEY (tenant_id, check_id) REFERENCES public.assurance_checks(tenant_id, id) ON DELETE CASCADE;


--
-- Name: assurance_check_reviews assurance_check_reviews_check_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_reviews
    ADD CONSTRAINT assurance_check_reviews_check_id_fkey FOREIGN KEY (tenant_id, check_id) REFERENCES public.assurance_checks(tenant_id, id) ON DELETE CASCADE;


--
-- Name: assurance_check_rubrics assurance_check_rubrics_check_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_rubrics
    ADD CONSTRAINT assurance_check_rubrics_check_id_fkey FOREIGN KEY (tenant_id, check_id) REFERENCES public.assurance_checks(tenant_id, id) ON DELETE CASCADE;


--
-- Name: assurance_check_versions assurance_check_versions_check_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_check_versions
    ADD CONSTRAINT assurance_check_versions_check_id_fkey FOREIGN KEY (tenant_id, check_id) REFERENCES public.assurance_checks(tenant_id, id) ON DELETE CASCADE;


--
-- Name: assurance_inbox_events assurance_inbox_events_item_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assurance_inbox_events
    ADD CONSTRAINT assurance_inbox_events_item_id_fkey FOREIGN KEY (tenant_id, item_id) REFERENCES public.assurance_inbox_items(tenant_id, id) ON DELETE CASCADE;


--
-- Name: audit_export_destinations audit_export_destinations_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_export_destinations
    ADD CONSTRAINT audit_export_destinations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: batch_jobs batch_jobs_llm_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_jobs
    ADD CONSTRAINT batch_jobs_llm_model_id_fkey FOREIGN KEY (tenant_id, llm_model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE SET NULL (llm_model_id);


--
-- Name: batch_jobs batch_jobs_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_jobs
    ADD CONSTRAINT batch_jobs_resource_group_id_fkey FOREIGN KEY (tenant_id, resource_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (resource_group_id);


--
-- Name: batch_jobs batch_jobs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_jobs
    ADD CONSTRAINT batch_jobs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: batch_jobs batch_jobs_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_jobs
    ADD CONSTRAINT batch_jobs_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE SET NULL (user_id);


--
-- Name: batch_requests batch_requests_batch_job_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_requests
    ADD CONSTRAINT batch_requests_batch_job_id_fkey FOREIGN KEY (tenant_id, batch_job_id) REFERENCES public.batch_jobs(tenant_id, id) ON DELETE CASCADE;


--
-- Name: batch_requests batch_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.batch_requests
    ADD CONSTRAINT batch_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: brutor_token_keys brutor_token_keys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.brutor_token_keys
    ADD CONSTRAINT brutor_token_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: cloud_entra_applications cloud_entra_applications_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_entra_applications
    ADD CONSTRAINT cloud_entra_applications_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: cloud_tenants cloud_tenants_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cloud_tenants
    ADD CONSTRAINT cloud_tenants_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE SET NULL;


--
-- Name: collector_keys collector_keys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.collector_keys
    ADD CONSTRAINT collector_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: compliance_incident_events compliance_incident_events_incident_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_incident_events
    ADD CONSTRAINT compliance_incident_events_incident_id_fkey FOREIGN KEY (tenant_id, incident_id) REFERENCES public.compliance_incidents(tenant_id, id) ON DELETE CASCADE;


--
-- Name: config_ownership config_ownership_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.config_ownership
    ADD CONSTRAINT config_ownership_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: config_stacks config_stacks_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.config_stacks
    ADD CONSTRAINT config_stacks_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: cost_rollup_daily cost_rollup_daily_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_daily
    ADD CONSTRAINT cost_rollup_daily_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: cost_rollup_days cost_rollup_days_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_days
    ADD CONSTRAINT cost_rollup_days_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: cost_rollup_pruned_daily cost_rollup_pruned_daily_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cost_rollup_pruned_daily
    ADD CONSTRAINT cost_rollup_pruned_daily_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: credential_client_sightings credential_client_sightings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_client_sightings
    ADD CONSTRAINT credential_client_sightings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: credential_network_sightings credential_network_sightings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_network_sightings
    ADD CONSTRAINT credential_network_sightings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: currency_rates currency_rates_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.currency_rates
    ADD CONSTRAINT currency_rates_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: dcr_initial_access_tokens dcr_initial_access_tokens_idp_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.dcr_initial_access_tokens
    ADD CONSTRAINT dcr_initial_access_tokens_idp_id_fkey FOREIGN KEY (tenant_id, idp_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: dcr_initial_access_tokens dcr_initial_access_tokens_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.dcr_initial_access_tokens
    ADD CONSTRAINT dcr_initial_access_tokens_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: discovered_assets discovered_assets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT discovered_assets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: discovery_events discovery_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovery_events
    ADD CONSTRAINT discovery_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: discovery_evidence discovery_evidence_discovered_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovery_evidence
    ADD CONSTRAINT discovery_evidence_discovered_asset_id_fkey FOREIGN KEY (tenant_id, discovered_asset_id) REFERENCES public.discovered_assets(tenant_id, id) ON DELETE CASCADE;


--
-- Name: discovery_evidence discovery_evidence_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.discovery_evidence
    ADD CONSTRAINT discovery_evidence_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: docker_deployments docker_deployments_image_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments
    ADD CONSTRAINT docker_deployments_image_id_fkey FOREIGN KEY (tenant_id, image_id) REFERENCES public.docker_images(tenant_id, id) ON DELETE SET NULL (image_id);


--
-- Name: docker_deployments docker_deployments_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments
    ADD CONSTRAINT docker_deployments_mcp_server_id_fkey FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id) ON DELETE SET NULL (mcp_server_id);


--
-- Name: docker_deployments docker_deployments_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_deployments
    ADD CONSTRAINT docker_deployments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: docker_images docker_images_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.docker_images
    ADD CONSTRAINT docker_images_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: ecs_deployments ecs_deployments_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ecs_deployments
    ADD CONSTRAINT ecs_deployments_mcp_server_id_fkey FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id) ON DELETE SET NULL (mcp_server_id);


--
-- Name: ecs_deployments ecs_deployments_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ecs_deployments
    ADD CONSTRAINT ecs_deployments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);


--
-- Name: end_user_group_members end_user_group_members_end_user_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_group_members
    ADD CONSTRAINT end_user_group_members_end_user_group_id_fkey FOREIGN KEY (end_user_group_id) REFERENCES public.end_user_groups(id) ON DELETE CASCADE;


--
-- Name: end_user_group_members end_user_group_members_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_group_members
    ADD CONSTRAINT end_user_group_members_end_user_id_fkey FOREIGN KEY (end_user_id) REFERENCES public.end_users(id) ON DELETE CASCADE;


--
-- Name: end_user_groups end_user_groups_idp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_groups
    ADD CONSTRAINT end_user_groups_idp_server_id_fkey FOREIGN KEY (tenant_id, idp_server_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE SET NULL (idp_server_id);


--
-- Name: end_user_groups end_user_groups_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_groups
    ADD CONSTRAINT end_user_groups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: end_user_idp_links end_user_idp_links_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_idp_links
    ADD CONSTRAINT end_user_idp_links_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: end_user_mfa_resets end_user_mfa_resets_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_mfa_resets
    ADD CONSTRAINT end_user_mfa_resets_end_user_id_fkey FOREIGN KEY (tenant_id, end_user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE SET NULL (end_user_id);


--
-- Name: end_user_mfa_resets end_user_mfa_resets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_mfa_resets
    ADD CONSTRAINT end_user_mfa_resets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: end_user_recovery_codes end_user_recovery_codes_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_recovery_codes
    ADD CONSTRAINT end_user_recovery_codes_end_user_id_fkey FOREIGN KEY (tenant_id, end_user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: end_user_recovery_codes end_user_recovery_codes_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_recovery_codes
    ADD CONSTRAINT end_user_recovery_codes_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: end_users end_users_primary_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users
    ADD CONSTRAINT end_users_primary_group_id_fkey FOREIGN KEY (tenant_id, primary_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (primary_group_id);


--
-- Name: end_users end_users_role_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users
    ADD CONSTRAINT end_users_role_id_fkey FOREIGN KEY (tenant_id, role_id) REFERENCES public.tenant_roles(tenant_id, id) ON DELETE SET NULL (role_id);


--
-- Name: end_users end_users_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users
    ADD CONSTRAINT end_users_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: evidence_receipts evidence_receipts_tree_head_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.evidence_receipts
    ADD CONSTRAINT evidence_receipts_tree_head_id_fkey FOREIGN KEY (tree_head_id) REFERENCES public.evidence_tree_heads(id) ON DELETE CASCADE;


--
-- Name: external_findings external_findings_ai_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.external_findings
    ADD CONSTRAINT external_findings_ai_system_id_fkey FOREIGN KEY (tenant_id, ai_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (ai_system_id);


--
-- Name: external_findings external_findings_credential_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.external_findings
    ADD CONSTRAINT external_findings_credential_id_fkey FOREIGN KEY (tenant_id, credential_id) REFERENCES public.integration_credentials(tenant_id, id) ON DELETE SET NULL (credential_id);


--
-- Name: external_findings external_findings_inbox_item_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.external_findings
    ADD CONSTRAINT external_findings_inbox_item_id_fkey FOREIGN KEY (tenant_id, inbox_item_id) REFERENCES public.assurance_inbox_items(tenant_id, id) ON DELETE SET NULL (inbox_item_id);


--
-- Name: external_findings external_findings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.external_findings
    ADD CONSTRAINT external_findings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: agent_certificate_denials fk_agent_certificate_denials_agent; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_certificate_denials
    ADD CONSTRAINT fk_agent_certificate_denials_agent FOREIGN KEY (tenant_id, agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE CASCADE;


--
-- Name: agent_skills fk_agent_skills_parent_version_id; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skills
    ADD CONSTRAINT fk_agent_skills_parent_version_id FOREIGN KEY (tenant_id, parent_version_id) REFERENCES public.agent_skills(tenant_id, id) ON DELETE SET NULL (parent_version_id);


--
-- Name: ai_system_evidence fk_ai_system_evidence_dependency; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_evidence
    ADD CONSTRAINT fk_ai_system_evidence_dependency FOREIGN KEY (tenant_id, dependency_id) REFERENCES public.ai_system_dependencies(tenant_id, id) ON DELETE SET NULL (dependency_id);


--
-- Name: ai_system_run_segments fk_ai_system_run_segments_caller_system; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ai_system_run_segments
    ADD CONSTRAINT fk_ai_system_run_segments_caller_system FOREIGN KEY (tenant_id, caller_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (caller_system_id);


--
-- Name: api_keys fk_api_keys_rotated_from_id; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT fk_api_keys_rotated_from_id FOREIGN KEY (tenant_id, rotated_from_id) REFERENCES public.api_keys(tenant_id, id) ON DELETE SET NULL (rotated_from_id);


--
-- Name: end_user_idp_links fk_end_user_idp_links_idp; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_idp_links
    ADD CONSTRAINT fk_end_user_idp_links_idp FOREIGN KEY (tenant_id, idp_server_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: end_user_idp_links fk_end_user_idp_links_person; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_user_idp_links
    ADD CONSTRAINT fk_end_user_idp_links_person FOREIGN KEY (tenant_id, end_user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: idp_trust_bundle_snapshots fk_idp_trust_bundle_snapshots_source; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_trust_bundle_snapshots
    ADD CONSTRAINT fk_idp_trust_bundle_snapshots_source FOREIGN KEY (tenant_id, source_id) REFERENCES public.idp_trust_bundle_sources(tenant_id, id) ON DELETE CASCADE;


--
-- Name: idp_trust_bundle_sources fk_idp_trust_bundle_sources_idp; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_trust_bundle_sources
    ADD CONSTRAINT fk_idp_trust_bundle_sources_idp FOREIGN KEY (tenant_id, idp_server_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: integration_credentials fk_integration_credentials_source; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT fk_integration_credentials_source FOREIGN KEY (tenant_id, source_name) REFERENCES public.integration_sources(tenant_id, source_name);


--
-- Name: network_bridge_enrolments fk_network_bridge_enrolments_network; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_bridge_enrolments
    ADD CONSTRAINT fk_network_bridge_enrolments_network FOREIGN KEY (tenant_id, network_id) REFERENCES public.private_networks(tenant_id, id) ON DELETE CASCADE;


--
-- Name: network_bridges fk_network_bridges_network; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_bridges
    ADD CONSTRAINT fk_network_bridges_network FOREIGN KEY (tenant_id, network_id) REFERENCES public.private_networks(tenant_id, id) ON DELETE CASCADE;


--
-- Name: private_network_addresses fk_private_network_addresses_network; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.private_network_addresses
    ADD CONSTRAINT fk_private_network_addresses_network FOREIGN KEY (tenant_id, network_id) REFERENCES public.private_networks(tenant_id, id);


--
-- Name: agent_skill_scan_evidence fk_skill_scan_evidence_request; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_skill_scan_evidence
    ADD CONSTRAINT fk_skill_scan_evidence_request FOREIGN KEY (scan_request_id, tenant_id, skill_id, content_hash, scanner_id) REFERENCES public.agent_skill_scan_requests(id, tenant_id, skill_id, content_hash, scanner_id) ON DELETE CASCADE;


--
-- Name: guardrail_break_glass guardrail_break_glass_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guardrail_break_glass
    ADD CONSTRAINT guardrail_break_glass_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: guardrail_configs guardrail_configs_scope_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guardrail_configs
    ADD CONSTRAINT guardrail_configs_scope_mcp_server_id_fkey FOREIGN KEY (tenant_id, scope_mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id) ON DELETE SET NULL (scope_mcp_server_id);


--
-- Name: guardrail_configs guardrail_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guardrail_configs
    ADD CONSTRAINT guardrail_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: health_check_configs health_check_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.health_check_configs
    ADD CONSTRAINT health_check_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: hook_decisions hook_decisions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.hook_decisions
    ADD CONSTRAINT hook_decisions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: hook_run_coverage hook_run_coverage_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.hook_run_coverage
    ADD CONSTRAINT hook_run_coverage_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: identity_detection_cursors identity_detection_cursors_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_detection_cursors
    ADD CONSTRAINT identity_detection_cursors_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: idp_servers idp_servers_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_servers
    ADD CONSTRAINT idp_servers_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: idp_trust_bundle_snapshots idp_trust_bundle_snapshots_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_trust_bundle_snapshots
    ADD CONSTRAINT idp_trust_bundle_snapshots_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: idp_trust_bundle_sources idp_trust_bundle_sources_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_trust_bundle_sources
    ADD CONSTRAINT idp_trust_bundle_sources_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: integration_credentials integration_credentials_mtls_idp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT integration_credentials_mtls_idp_server_id_fkey FOREIGN KEY (tenant_id, mtls_idp_server_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE RESTRICT;


--
-- Name: integration_credentials integration_credentials_oidc_idp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT integration_credentials_oidc_idp_server_id_fkey FOREIGN KEY (tenant_id, oidc_idp_server_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE RESTRICT;


--
-- Name: integration_credentials integration_credentials_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_credentials
    ADD CONSTRAINT integration_credentials_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: integration_sources integration_sources_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_sources
    ADD CONSTRAINT integration_sources_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: integration_token_uses integration_token_uses_credential_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_token_uses
    ADD CONSTRAINT integration_token_uses_credential_id_fkey FOREIGN KEY (tenant_id, credential_id) REFERENCES public.integration_credentials(tenant_id, id) ON DELETE CASCADE;


--
-- Name: integration_token_uses integration_token_uses_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.integration_token_uses
    ADD CONSTRAINT integration_token_uses_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: iso42001_control_coverage iso42001_control_coverage_control_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.iso42001_control_coverage
    ADD CONSTRAINT iso42001_control_coverage_control_id_fkey FOREIGN KEY (control_id) REFERENCES public.iso42001_controls(control_id) ON DELETE CASCADE;


--
-- Name: iso42001_control_coverage iso42001_control_coverage_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.iso42001_control_coverage
    ADD CONSTRAINT iso42001_control_coverage_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_acl_resync_requests kb_acl_resync_requests_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_acl_resync_requests
    ADD CONSTRAINT kb_acl_resync_requests_connector_id_fkey FOREIGN KEY (tenant_id, connector_id) REFERENCES public.kb_connectors(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_acl_resync_requests kb_acl_resync_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_acl_resync_requests
    ADD CONSTRAINT kb_acl_resync_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_chunks kb_chunks_document_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_chunks
    ADD CONSTRAINT kb_chunks_document_id_fkey FOREIGN KEY (tenant_id, document_id) REFERENCES public.kb_documents(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_collections kb_collections_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_collections
    ADD CONSTRAINT kb_collections_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_connector_checkpoints kb_connector_checkpoints_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_checkpoints
    ADD CONSTRAINT kb_connector_checkpoints_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES public.kb_connectors(id) ON DELETE CASCADE;


--
-- Name: kb_connector_credentials kb_connector_credentials_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_credentials
    ADD CONSTRAINT kb_connector_credentials_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES public.kb_connectors(id) ON DELETE CASCADE;


--
-- Name: kb_connector_identity_mappings kb_connector_identity_mappings_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_identity_mappings
    ADD CONSTRAINT kb_connector_identity_mappings_end_user_id_fkey FOREIGN KEY (tenant_id, end_user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_connector_identity_mappings kb_connector_identity_mappings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_identity_mappings
    ADD CONSTRAINT kb_connector_identity_mappings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_connector_run_logs kb_connector_run_logs_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connector_run_logs
    ADD CONSTRAINT kb_connector_run_logs_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES public.kb_connectors(id) ON DELETE CASCADE;


--
-- Name: kb_connectors kb_connectors_collection_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connectors
    ADD CONSTRAINT kb_connectors_collection_id_fkey FOREIGN KEY (tenant_id, collection_id) REFERENCES public.kb_collections(tenant_id, id) ON DELETE SET NULL (collection_id);


--
-- Name: kb_connectors kb_connectors_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_connectors
    ADD CONSTRAINT kb_connectors_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_documents kb_documents_collection_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_documents
    ADD CONSTRAINT kb_documents_collection_id_fkey FOREIGN KEY (tenant_id, collection_id) REFERENCES public.kb_collections(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_documents kb_documents_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_documents
    ADD CONSTRAINT kb_documents_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_embedding_spaces kb_embedding_spaces_embedding_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_embedding_spaces
    ADD CONSTRAINT kb_embedding_spaces_embedding_model_id_fkey FOREIGN KEY (tenant_id, embedding_model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE SET NULL (embedding_model_id);


--
-- Name: kb_embedding_spaces kb_embedding_spaces_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_embedding_spaces
    ADD CONSTRAINT kb_embedding_spaces_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_oauth_states kb_oauth_states_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_oauth_states
    ADD CONSTRAINT kb_oauth_states_connector_id_fkey FOREIGN KEY (tenant_id, connector_id) REFERENCES public.kb_connectors(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_oauth_states kb_oauth_states_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_oauth_states
    ADD CONSTRAINT kb_oauth_states_end_user_id_fkey FOREIGN KEY (tenant_id, end_user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_oauth_states kb_oauth_states_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_oauth_states
    ADD CONSTRAINT kb_oauth_states_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kb_reembed_items kb_reembed_items_document_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_reembed_items
    ADD CONSTRAINT kb_reembed_items_document_id_fkey FOREIGN KEY (tenant_id, document_id) REFERENCES public.kb_documents(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_reembed_items kb_reembed_items_space_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_reembed_items
    ADD CONSTRAINT kb_reembed_items_space_id_fkey FOREIGN KEY (tenant_id, space_id) REFERENCES public.kb_embedding_spaces(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_source_memberships kb_source_memberships_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_source_memberships
    ADD CONSTRAINT kb_source_memberships_connector_id_fkey FOREIGN KEY (tenant_id, connector_id) REFERENCES public.kb_connectors(tenant_id, id) ON DELETE CASCADE;


--
-- Name: kb_source_memberships kb_source_memberships_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kb_source_memberships
    ADD CONSTRAINT kb_source_memberships_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: kubernetes_clusters kubernetes_clusters_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kubernetes_clusters
    ADD CONSTRAINT kubernetes_clusters_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);


--
-- Name: kubernetes_deployments kubernetes_deployments_image_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kubernetes_deployments
    ADD CONSTRAINT kubernetes_deployments_image_id_fkey FOREIGN KEY (tenant_id, image_id) REFERENCES public.docker_images(tenant_id, id);


--
-- Name: kubernetes_deployments kubernetes_deployments_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kubernetes_deployments
    ADD CONSTRAINT kubernetes_deployments_mcp_server_id_fkey FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id);


--
-- Name: kubernetes_deployments kubernetes_deployments_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kubernetes_deployments
    ADD CONSTRAINT kubernetes_deployments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);


--
-- Name: llm_model llm_model_catalog_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_model
    ADD CONSTRAINT llm_model_catalog_id_fkey FOREIGN KEY (catalog_id) REFERENCES public.llm_catalog(id) ON DELETE SET NULL;


--
-- Name: llm_model llm_model_provider_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_model
    ADD CONSTRAINT llm_model_provider_id_fkey FOREIGN KEY (tenant_id, provider_id) REFERENCES public.llm_providers(tenant_id, id) ON DELETE RESTRICT;


--
-- Name: llm_model llm_model_routing_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_model
    ADD CONSTRAINT llm_model_routing_group_id_fkey FOREIGN KEY (tenant_id, routing_group_id) REFERENCES public.llm_routing_group(tenant_id, id) ON DELETE SET NULL (routing_group_id);


--
-- Name: llm_model llm_model_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_model
    ADD CONSTRAINT llm_model_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: llm_providers llm_providers_catalog_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_providers
    ADD CONSTRAINT llm_providers_catalog_id_fkey FOREIGN KEY (catalog_id) REFERENCES public.llm_provider_catalog(id) ON DELETE SET NULL;


--
-- Name: llm_providers llm_providers_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_providers
    ADD CONSTRAINT llm_providers_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: llm_routing_group llm_routing_group_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_routing_group
    ADD CONSTRAINT llm_routing_group_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: llm_routing_group_tier llm_routing_group_tier_llm_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_routing_group_tier
    ADD CONSTRAINT llm_routing_group_tier_llm_model_id_fkey FOREIGN KEY (tenant_id, llm_model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE CASCADE;


--
-- Name: llm_routing_group_tier llm_routing_group_tier_routing_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_routing_group_tier
    ADD CONSTRAINT llm_routing_group_tier_routing_group_id_fkey FOREIGN KEY (tenant_id, routing_group_id) REFERENCES public.llm_routing_group(tenant_id, id) ON DELETE CASCADE;


--
-- Name: llm_runner_machines llm_runner_machines_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.llm_runner_machines
    ADD CONSTRAINT llm_runner_machines_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: mcp_capability_snapshots mcp_capability_snapshots_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_capability_snapshots
    ADD CONSTRAINT mcp_capability_snapshots_mcp_server_id_fkey FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: mcp_capability_snapshots mcp_capability_snapshots_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_capability_snapshots
    ADD CONSTRAINT mcp_capability_snapshots_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: mcp_catalog_entries mcp_catalog_entries_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_catalog_entries
    ADD CONSTRAINT mcp_catalog_entries_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: mcp_registry_configs mcp_registry_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_registry_configs
    ADD CONSTRAINT mcp_registry_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: mcp_server_tool_fact_trust mcp_server_tool_fact_trust_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_server_tool_fact_trust
    ADD CONSTRAINT mcp_server_tool_fact_trust_mcp_server_id_fkey FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: mcp_server_tool_fact_trust mcp_server_tool_fact_trust_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_server_tool_fact_trust
    ADD CONSTRAINT mcp_server_tool_fact_trust_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: mcp_servers mcp_servers_service_oauth_client_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_service_oauth_client_id_fkey FOREIGN KEY (tenant_id, service_oauth_client_id) REFERENCES public.oauth_app_clients(tenant_id, id) ON DELETE RESTRICT;


--
-- Name: mcp_servers mcp_servers_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: mcp_service_tokens mcp_service_tokens_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_service_tokens
    ADD CONSTRAINT mcp_service_tokens_mcp_server_id_fkey FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: mcp_service_tokens mcp_service_tokens_oauth_client_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_service_tokens
    ADD CONSTRAINT mcp_service_tokens_oauth_client_id_fkey FOREIGN KEY (tenant_id, oauth_client_id) REFERENCES public.oauth_app_clients(tenant_id, id) ON DELETE CASCADE;


--
-- Name: mcp_service_tokens mcp_service_tokens_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.mcp_service_tokens
    ADD CONSTRAINT mcp_service_tokens_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: media_files media_files_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.media_files
    ADD CONSTRAINT media_files_model_id_fkey FOREIGN KEY (tenant_id, model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE SET NULL (model_id);


--
-- Name: media_files media_files_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.media_files
    ADD CONSTRAINT media_files_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: network_bridge_enrolments network_bridge_enrolments_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_bridge_enrolments
    ADD CONSTRAINT network_bridge_enrolments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: network_bridges network_bridges_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_bridges
    ADD CONSTRAINT network_bridges_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: notification_deliveries notification_deliveries_subscription_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_deliveries
    ADD CONSTRAINT notification_deliveries_subscription_id_fkey FOREIGN KEY (tenant_id, subscription_id) REFERENCES public.notification_subscriptions(tenant_id, id) ON DELETE CASCADE;


--
-- Name: notification_subscriptions notification_subscriptions_channel_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_subscriptions
    ADD CONSTRAINT notification_subscriptions_channel_id_fkey FOREIGN KEY (tenant_id, channel_id) REFERENCES public.notification_channels(tenant_id, id) ON DELETE CASCADE;


--
-- Name: oauth_app_clients oauth_app_clients_idp_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_app_clients
    ADD CONSTRAINT oauth_app_clients_idp_id_fkey FOREIGN KEY (tenant_id, idp_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: oauth_app_clients oauth_app_clients_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_app_clients
    ADD CONSTRAINT oauth_app_clients_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: oauth_facade_clients oauth_facade_clients_idp_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_facade_clients
    ADD CONSTRAINT oauth_facade_clients_idp_id_fkey FOREIGN KEY (tenant_id, idp_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: oauth_facade_clients oauth_facade_clients_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_facade_clients
    ADD CONSTRAINT oauth_facade_clients_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: oauth_tokens oauth_tokens_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oauth_tokens
    ADD CONSTRAINT oauth_tokens_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: observed_agent_events observed_agent_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.observed_agent_events
    ADD CONSTRAINT observed_agent_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: policy_bundle_versions policy_bundle_versions_bundle_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundle_versions
    ADD CONSTRAINT policy_bundle_versions_bundle_id_fkey FOREIGN KEY (tenant_id, bundle_id) REFERENCES public.policy_bundles(tenant_id, id) ON DELETE CASCADE;


--
-- Name: policy_bundle_versions policy_bundle_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundle_versions
    ADD CONSTRAINT policy_bundle_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: policy_bundles policy_bundles_scope_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundles
    ADD CONSTRAINT policy_bundles_scope_group_id_fkey FOREIGN KEY (tenant_id, scope_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: policy_bundles policy_bundles_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_bundles
    ADD CONSTRAINT policy_bundles_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: policy_templates policy_templates_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_templates
    ADD CONSTRAINT policy_templates_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: portal_email_outbox portal_email_outbox_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.portal_email_outbox
    ADD CONSTRAINT portal_email_outbox_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: portal_signup_tokens portal_signup_tokens_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.portal_signup_tokens
    ADD CONSTRAINT portal_signup_tokens_end_user_id_fkey FOREIGN KEY (tenant_id, end_user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE SET NULL (end_user_id);


--
-- Name: portal_signup_tokens portal_signup_tokens_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.portal_signup_tokens
    ADD CONSTRAINT portal_signup_tokens_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: private_network_addresses private_network_addresses_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.private_network_addresses
    ADD CONSTRAINT private_network_addresses_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: private_networks private_networks_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.private_networks
    ADD CONSTRAINT private_networks_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: prompt_cache_policies prompt_cache_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_cache_policies
    ADD CONSTRAINT prompt_cache_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: proxy_logs proxy_logs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.proxy_logs
    ADD CONSTRAINT proxy_logs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: proxy_metrics proxy_metrics_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.proxy_metrics
    ADD CONSTRAINT proxy_metrics_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: resource_group_agent_cards resource_group_agent_cards_agent_card_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_cards
    ADD CONSTRAINT resource_group_agent_cards_agent_card_id_fkey FOREIGN KEY (agent_card_id) REFERENCES public.agent_cards(id) ON DELETE CASCADE;


--
-- Name: resource_group_agent_cards resource_group_agent_cards_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_cards
    ADD CONSTRAINT resource_group_agent_cards_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_agent_members resource_group_agent_members_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_members
    ADD CONSTRAINT resource_group_agent_members_agent_id_fkey FOREIGN KEY (tenant_id, agent_id) REFERENCES public.agent_identities(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_agent_members resource_group_agent_members_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_members
    ADD CONSTRAINT resource_group_agent_members_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_agent_members resource_group_agent_members_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_members
    ADD CONSTRAINT resource_group_agent_members_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: resource_group_agent_skills resource_group_agent_skills_agent_skill_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_skills
    ADD CONSTRAINT resource_group_agent_skills_agent_skill_id_fkey FOREIGN KEY (agent_skill_id) REFERENCES public.agent_skills(id) ON DELETE CASCADE;


--
-- Name: resource_group_agent_skills resource_group_agent_skills_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_agent_skills
    ADD CONSTRAINT resource_group_agent_skills_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_argument_policies resource_group_argument_policies_argument_policy_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_argument_policies
    ADD CONSTRAINT resource_group_argument_policies_argument_policy_id_fkey FOREIGN KEY (argument_policy_id) REFERENCES public.argument_policies(id) ON DELETE CASCADE;


--
-- Name: resource_group_argument_policies resource_group_argument_policies_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_argument_policies
    ADD CONSTRAINT resource_group_argument_policies_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_cache_configs resource_group_cache_configs_cache_config_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_cache_configs
    ADD CONSTRAINT resource_group_cache_configs_cache_config_id_fkey FOREIGN KEY (cache_config_id) REFERENCES public.semantic_cache_configs(id) ON DELETE CASCADE;


--
-- Name: resource_group_cache_configs resource_group_cache_configs_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_cache_configs
    ADD CONSTRAINT resource_group_cache_configs_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_deployment_machines resource_group_deployment_machines_machine_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_deployment_machines
    ADD CONSTRAINT resource_group_deployment_machines_machine_id_fkey FOREIGN KEY (machine_id) REFERENCES public.llm_runner_machines(id) ON DELETE CASCADE;


--
-- Name: resource_group_deployment_machines resource_group_deployment_machines_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_deployment_machines
    ADD CONSTRAINT resource_group_deployment_machines_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_end_user_groups resource_group_end_user_groups_end_user_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_end_user_groups
    ADD CONSTRAINT resource_group_end_user_groups_end_user_group_id_fkey FOREIGN KEY (end_user_group_id) REFERENCES public.end_user_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_end_user_groups resource_group_end_user_groups_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_end_user_groups
    ADD CONSTRAINT resource_group_end_user_groups_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_guardrails resource_group_guardrails_guardrail_config_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_guardrails
    ADD CONSTRAINT resource_group_guardrails_guardrail_config_id_fkey FOREIGN KEY (guardrail_config_id) REFERENCES public.guardrail_configs(id) ON DELETE CASCADE;


--
-- Name: resource_group_guardrails resource_group_guardrails_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_guardrails
    ADD CONSTRAINT resource_group_guardrails_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_kb_collections resource_group_kb_collections_kb_collection_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_kb_collections
    ADD CONSTRAINT resource_group_kb_collections_kb_collection_id_fkey FOREIGN KEY (kb_collection_id) REFERENCES public.kb_collections(id) ON DELETE CASCADE;


--
-- Name: resource_group_kb_collections resource_group_kb_collections_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_kb_collections
    ADD CONSTRAINT resource_group_kb_collections_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_kb_connectors resource_group_kb_connectors_kb_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_kb_connectors
    ADD CONSTRAINT resource_group_kb_connectors_kb_connector_id_fkey FOREIGN KEY (kb_connector_id) REFERENCES public.kb_connectors(id) ON DELETE CASCADE;


--
-- Name: resource_group_kb_connectors resource_group_kb_connectors_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_kb_connectors
    ADD CONSTRAINT resource_group_kb_connectors_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_llm_governance resource_group_llm_governance_llm_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_governance
    ADD CONSTRAINT resource_group_llm_governance_llm_model_id_fkey FOREIGN KEY (tenant_id, llm_model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_llm_governance resource_group_llm_governance_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_governance
    ADD CONSTRAINT resource_group_llm_governance_resource_group_id_fkey FOREIGN KEY (tenant_id, resource_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_llm_governance resource_group_llm_governance_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_governance
    ADD CONSTRAINT resource_group_llm_governance_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: resource_group_llm_models resource_group_llm_models_llm_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_models
    ADD CONSTRAINT resource_group_llm_models_llm_model_id_fkey FOREIGN KEY (llm_model_id) REFERENCES public.llm_model(id) ON DELETE CASCADE;


--
-- Name: resource_group_llm_models resource_group_llm_models_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_llm_models
    ADD CONSTRAINT resource_group_llm_models_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_mcp_capabilities resource_group_mcp_capabilities_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_mcp_capabilities
    ADD CONSTRAINT resource_group_mcp_capabilities_resource_group_id_fkey FOREIGN KEY (tenant_id, resource_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_mcp_capabilities resource_group_mcp_capabilities_server_config_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_mcp_capabilities
    ADD CONSTRAINT resource_group_mcp_capabilities_server_config_id_fkey FOREIGN KEY (tenant_id, server_config_id) REFERENCES public.server_configs(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_mcp_capabilities resource_group_mcp_capabilities_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_mcp_capabilities
    ADD CONSTRAINT resource_group_mcp_capabilities_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: resource_group_memberships resource_group_memberships_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_memberships
    ADD CONSTRAINT resource_group_memberships_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_memberships resource_group_memberships_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_memberships
    ADD CONSTRAINT resource_group_memberships_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: resource_group_memberships resource_group_memberships_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_memberships
    ADD CONSTRAINT resource_group_memberships_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_group_prompt_cache_policies resource_group_prompt_cache_policie_prompt_cache_policy_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_prompt_cache_policies
    ADD CONSTRAINT resource_group_prompt_cache_policie_prompt_cache_policy_id_fkey FOREIGN KEY (prompt_cache_policy_id) REFERENCES public.prompt_cache_policies(id) ON DELETE CASCADE;


--
-- Name: resource_group_prompt_cache_policies resource_group_prompt_cache_policies_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_prompt_cache_policies
    ADD CONSTRAINT resource_group_prompt_cache_policies_model_id_fkey FOREIGN KEY (model_id) REFERENCES public.llm_model(id) ON DELETE CASCADE;


--
-- Name: resource_group_prompt_cache_policies resource_group_prompt_cache_policies_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_prompt_cache_policies
    ADD CONSTRAINT resource_group_prompt_cache_policies_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_semantic_policies resource_group_semantic_policies_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_semantic_policies
    ADD CONSTRAINT resource_group_semantic_policies_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_semantic_policies resource_group_semantic_policies_semantic_policy_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_semantic_policies
    ADD CONSTRAINT resource_group_semantic_policies_semantic_policy_id_fkey FOREIGN KEY (semantic_policy_id) REFERENCES public.semantic_policies(id) ON DELETE CASCADE;


--
-- Name: resource_group_server_configs resource_group_server_configs_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_server_configs
    ADD CONSTRAINT resource_group_server_configs_resource_group_id_fkey FOREIGN KEY (resource_group_id) REFERENCES public.resource_groups(id) ON DELETE CASCADE;


--
-- Name: resource_group_server_configs resource_group_server_configs_server_config_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_group_server_configs
    ADD CONSTRAINT resource_group_server_configs_server_config_id_fkey FOREIGN KEY (server_config_id) REFERENCES public.server_configs(id) ON DELETE CASCADE;


--
-- Name: resource_groups resource_groups_parent_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_groups
    ADD CONSTRAINT resource_groups_parent_group_id_fkey FOREIGN KEY (tenant_id, parent_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: resource_groups resource_groups_successor_system_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_groups
    ADD CONSTRAINT resource_groups_successor_system_id_fkey FOREIGN KEY (tenant_id, successor_system_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (successor_system_id);


--
-- Name: resource_groups resource_groups_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_groups
    ADD CONSTRAINT resource_groups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: router_cache_configs router_cache_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.router_cache_configs
    ADD CONSTRAINT router_cache_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: run_fact_extractors run_fact_extractors_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_fact_extractors
    ADD CONSTRAINT run_fact_extractors_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: run_fact_extractors run_fact_extractors_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_fact_extractors
    ADD CONSTRAINT run_fact_extractors_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: run_interventions run_interventions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_interventions
    ADD CONSTRAINT run_interventions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: run_policies run_policies_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_policies
    ADD CONSTRAINT run_policies_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: run_policies run_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_policies
    ADD CONSTRAINT run_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: run_policy_named_actions run_policy_named_actions_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_policy_named_actions
    ADD CONSTRAINT run_policy_named_actions_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: run_policy_named_actions run_policy_named_actions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.run_policy_named_actions
    ADD CONSTRAINT run_policy_named_actions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: saved_log_views saved_log_views_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.saved_log_views
    ADD CONSTRAINT saved_log_views_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: search_provider_configs search_provider_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.search_provider_configs
    ADD CONSTRAINT search_provider_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: semantic_cache_configs semantic_cache_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_configs
    ADD CONSTRAINT semantic_cache_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: semantic_cache_tool_rules semantic_cache_tool_rules_cache_config_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_tool_rules
    ADD CONSTRAINT semantic_cache_tool_rules_cache_config_id_fkey FOREIGN KEY (tenant_id, cache_config_id) REFERENCES public.semantic_cache_configs(tenant_id, id) ON DELETE CASCADE;


--
-- Name: semantic_cache_tool_rules semantic_cache_tool_rules_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_cache_tool_rules
    ADD CONSTRAINT semantic_cache_tool_rules_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: semantic_policies semantic_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.semantic_policies
    ADD CONSTRAINT semantic_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: server_configs server_configs_mcp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_configs
    ADD CONSTRAINT server_configs_mcp_server_id_fkey FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES public.mcp_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: server_configs server_configs_oauth_client_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_configs
    ADD CONSTRAINT server_configs_oauth_client_id_fkey FOREIGN KEY (tenant_id, oauth_client_id) REFERENCES public.oauth_app_clients(tenant_id, id) ON DELETE CASCADE;


--
-- Name: server_configs server_configs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_configs
    ADD CONSTRAINT server_configs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: server_configs server_configs_virtual_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_configs
    ADD CONSTRAINT server_configs_virtual_server_id_fkey FOREIGN KEY (tenant_id, virtual_server_id) REFERENCES public.virtual_servers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: service_account_tokens service_account_tokens_service_account_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.service_account_tokens
    ADD CONSTRAINT service_account_tokens_service_account_id_fkey FOREIGN KEY (tenant_id, service_account_id) REFERENCES public.service_accounts(tenant_id, id) ON DELETE CASCADE;


--
-- Name: service_account_tokens service_account_tokens_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.service_account_tokens
    ADD CONSTRAINT service_account_tokens_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: service_accounts service_accounts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.service_accounts
    ADD CONSTRAINT service_accounts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: sighting_gaps sighting_gaps_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sighting_gaps
    ADD CONSTRAINT sighting_gaps_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: skill_sources skill_sources_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.skill_sources
    ADD CONSTRAINT skill_sources_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: support_grants support_grants_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.support_grants
    ADD CONSTRAINT support_grants_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: system_admin_audit_logs system_admin_audit_logs_admin_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_admin_audit_logs
    ADD CONSTRAINT system_admin_audit_logs_admin_id_fkey FOREIGN KEY (admin_id) REFERENCES public.system_admins(id) ON DELETE SET NULL;


--
-- Name: system_admin_sessions system_admin_sessions_admin_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_admin_sessions
    ADD CONSTRAINT system_admin_sessions_admin_id_fkey FOREIGN KEY (admin_id) REFERENCES public.system_admins(id) ON DELETE CASCADE;


--
-- Name: system_operation_log system_operation_log_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.system_operation_log
    ADD CONSTRAINT system_operation_log_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenant_a2a_settings tenant_a2a_settings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_a2a_settings
    ADD CONSTRAINT tenant_a2a_settings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenant_addresses tenant_addresses_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_addresses
    ADD CONSTRAINT tenant_addresses_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE SET NULL;


--
-- Name: tenant_admin_audit_logs tenant_admin_audit_logs_admin_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admin_audit_logs
    ADD CONSTRAINT tenant_admin_audit_logs_admin_id_fkey FOREIGN KEY (tenant_id, admin_id) REFERENCES public.tenant_admins(tenant_id, id) ON DELETE SET NULL (admin_id);


--
-- Name: tenant_admin_audit_logs tenant_admin_audit_logs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admin_audit_logs
    ADD CONSTRAINT tenant_admin_audit_logs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenant_admin_sessions tenant_admin_sessions_admin_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admin_sessions
    ADD CONSTRAINT tenant_admin_sessions_admin_id_fkey FOREIGN KEY (tenant_id, admin_id) REFERENCES public.tenant_admins(tenant_id, id) ON DELETE CASCADE;


--
-- Name: tenant_admin_sessions tenant_admin_sessions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admin_sessions
    ADD CONSTRAINT tenant_admin_sessions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenant_admins tenant_admins_idp_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admins
    ADD CONSTRAINT tenant_admins_idp_server_id_fkey FOREIGN KEY (tenant_id, idp_server_id) REFERENCES public.idp_servers(tenant_id, id) ON DELETE SET NULL (idp_server_id);


--
-- Name: tenant_admins tenant_admins_role_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admins
    ADD CONSTRAINT tenant_admins_role_id_fkey FOREIGN KEY (tenant_id, role_id) REFERENCES public.tenant_roles(tenant_id, id) ON DELETE SET NULL (role_id);


--
-- Name: tenant_admins tenant_admins_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_admins
    ADD CONSTRAINT tenant_admins_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenant_call_counts tenant_call_counts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_call_counts
    ADD CONSTRAINT tenant_call_counts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenant_role_permissions tenant_role_permissions_role_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_role_permissions
    ADD CONSTRAINT tenant_role_permissions_role_id_fkey FOREIGN KEY (role_id) REFERENCES public.tenant_roles(id) ON DELETE CASCADE;


--
-- Name: tenant_roles tenant_roles_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenant_roles
    ADD CONSTRAINT tenant_roles_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: tenants tenants_default_embedding_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_default_embedding_model_id_fkey FOREIGN KEY (id, default_embedding_model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE SET NULL (default_embedding_model_id);


--
-- Name: tenants tenants_default_judge_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_default_judge_model_id_fkey FOREIGN KEY (id, default_judge_model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE SET NULL (default_judge_model_id);


--
-- Name: tool_metadata_reviews tool_metadata_reviews_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tool_metadata_reviews
    ADD CONSTRAINT tool_metadata_reviews_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: usage_import_checkpoints usage_import_checkpoints_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_checkpoints
    ADD CONSTRAINT usage_import_checkpoints_connector_id_fkey FOREIGN KEY (tenant_id, connector_id) REFERENCES public.usage_import_connectors(tenant_id, id) ON DELETE CASCADE;


--
-- Name: usage_import_checkpoints usage_import_checkpoints_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_checkpoints
    ADD CONSTRAINT usage_import_checkpoints_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: usage_import_connectors usage_import_connectors_provider_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_connectors
    ADD CONSTRAINT usage_import_connectors_provider_id_fkey FOREIGN KEY (tenant_id, provider_id) REFERENCES public.llm_providers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: usage_import_connectors usage_import_connectors_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_connectors
    ADD CONSTRAINT usage_import_connectors_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: usage_import_run_logs usage_import_run_logs_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_run_logs
    ADD CONSTRAINT usage_import_run_logs_connector_id_fkey FOREIGN KEY (tenant_id, connector_id) REFERENCES public.usage_import_connectors(tenant_id, id) ON DELETE SET NULL (connector_id);


--
-- Name: usage_import_run_logs usage_import_run_logs_provider_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_run_logs
    ADD CONSTRAINT usage_import_run_logs_provider_id_fkey FOREIGN KEY (tenant_id, provider_id) REFERENCES public.llm_providers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: usage_import_run_logs usage_import_run_logs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_run_logs
    ADD CONSTRAINT usage_import_run_logs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: usage_import_supersessions usage_import_supersessions_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_supersessions
    ADD CONSTRAINT usage_import_supersessions_connector_id_fkey FOREIGN KEY (tenant_id, connector_id) REFERENCES public.usage_import_connectors(tenant_id, id) ON DELETE SET NULL (connector_id);


--
-- Name: usage_import_supersessions usage_import_supersessions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_import_supersessions
    ADD CONSTRAINT usage_import_supersessions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: usage_logs usage_logs_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_logs
    ADD CONSTRAINT usage_logs_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (group_id);


--
-- Name: usage_logs usage_logs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_logs
    ADD CONSTRAINT usage_logs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: usage_logs usage_logs_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.usage_logs
    ADD CONSTRAINT usage_logs_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.end_users(tenant_id, id) ON DELETE SET NULL (user_id);


--
-- Name: video_generation_jobs video_generation_jobs_model_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.video_generation_jobs
    ADD CONSTRAINT video_generation_jobs_model_id_fkey FOREIGN KEY (tenant_id, model_id) REFERENCES public.llm_model(tenant_id, id) ON DELETE SET NULL (model_id);


--
-- Name: video_generation_jobs video_generation_jobs_output_file_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.video_generation_jobs
    ADD CONSTRAINT video_generation_jobs_output_file_id_fkey FOREIGN KEY (tenant_id, output_file_id) REFERENCES public.media_files(tenant_id, id) ON DELETE SET NULL (output_file_id);


--
-- Name: video_generation_jobs video_generation_jobs_resource_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.video_generation_jobs
    ADD CONSTRAINT video_generation_jobs_resource_group_id_fkey FOREIGN KEY (tenant_id, resource_group_id) REFERENCES public.resource_groups(tenant_id, id) ON DELETE SET NULL (resource_group_id);


--
-- Name: video_generation_jobs video_generation_jobs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.video_generation_jobs
    ADD CONSTRAINT video_generation_jobs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: virtual_servers virtual_servers_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.virtual_servers
    ADD CONSTRAINT virtual_servers_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: whole_exports whole_exports_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.whole_exports
    ADD CONSTRAINT whole_exports_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--



-- Restore default search_path so sqlx can write _sqlx_migrations to public.
SELECT pg_catalog.set_config('search_path', 'public', false);
