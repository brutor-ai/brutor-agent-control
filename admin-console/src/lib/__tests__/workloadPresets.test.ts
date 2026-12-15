/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Workload issuer presets: what each kind pre-fills and requires, the checks
 * the console makes before the Control Plane does (a SPIFFE ID, a subject per
 * kind, pinned claims), how a refusal is read, and how a "verify a token"
 * answer is read.
 *
 * The SPIFFE ID cases are the gateway core's own fixture: the console reads a
 * SPIFFE ID the way the core and the Control Plane do.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { siblingForTest } from '../../../scripts/sibling-repositories.mjs';
import {
    awsIssuer,
    claimRowsOf,
    claimsFromRows,
    entraTenantOf,
    EXCHANGE_ONLY_KINDS,
    generateAwsServerId,
    identityRefusalSentence,
    isWorkloadKind,
    parseSpiffeId,
    presetFieldProblems,
    presetGuideUrl,
    prefilledClaimRows,
    prefillFor,
    spiffeSubjectCheck,
    subjectProblem,
    VERIFY_CHECKS,
    verifyTokenResultOf,
    WORKLOAD_KINDS,
    WORKLOAD_PRESETS,
    workloadKindOf,
} from '../workloadPresets';
import { GatewayAPIError } from '../gatewayApi/base';
import { serverRefusal } from '../serverRefusal';

const core = siblingForTest('core-gateway', 'the SPIFFE ID cases of the gateway core');

interface SpiffeCases {
    schema: string;
    reasons: string[];
    valid: { id: string; trust_domain: string; path: string; has_path: boolean }[];
    invalid: { id: string; reason: string }[];
    subject_cases: { id: string; issuer_trust_domain: string; expect: string }[];
}

const cases: SpiffeCases | null = core
    ? (JSON.parse(readFileSync(path.join(core, 'tests', 'fixtures', 'spiffe_id_cases.json'), 'utf8')) as SpiffeCases)
    : null;

const controlPlane = siblingForTest('control-plane', 'the AWS role ARN cases of the Control Plane');

interface RoleArnCases {
    schema: string;
    partitions: string[];
    valid: string[];
    invalid: string[];
}

const arnCases: RoleArnCases | null = controlPlane
    ? (JSON.parse(readFileSync(path.join(controlPlane, 'tests', 'fixtures', 'aws_role_arn_cases.json'), 'utf8')) as RoleArnCases)
    : null;

describe.skipIf(arnCases === null)('the AWS IAM subject, on the Control Plane\'s cases', () => {
    const c = arnCases as RoleArnCases;
    const idp = { workload_kind: 'aws_iam' };

    it('is the schema it was written for, with every partition the gateway accepts', () => {
        expect(c.schema).toBe('brutor/aws-role-arn-cases/1');
        expect(c.partitions).toEqual(['aws', 'aws-us-gov', 'aws-cn']);
    });

    it.each(c?.valid ?? [])('accepts %s, as the Control Plane does', (subject) => {
        expect(subjectProblem(idp, subject)).toBeNull();
    });

    it.each(c?.invalid ?? [])('refuses %j, as the Control Plane does', (subject) => {
        expect(subjectProblem(idp, subject)).not.toBeNull();
    });
});

describe.skipIf(cases === null)('the SPIFFE ID reader, on the gateway core\'s cases', () => {
    const c = cases as SpiffeCases;

    it('is the schema it was written for, with every reason in rule order', () => {
        expect(c.schema).toBe('brutor/spiffe-id-cases/1');
        expect(c.reasons).toEqual([
            'too_long', 'scheme', 'query_or_fragment', 'trust_domain_empty', 'trust_domain_too_long',
            'trust_domain_char', 'path_trailing_slash', 'path_empty_segment', 'path_dot_segment', 'path_char',
        ]);
    });

    it.each(c?.valid ?? [])('reads $trust_domain from a valid ID', ({ id, trust_domain, path: p, has_path }) => {
        expect(parseSpiffeId(id)).toEqual({ ok: true, trustDomain: trust_domain, path: p, hasPath: has_path });
    });

    it.each(c?.invalid ?? [])('refuses an invalid ID for $reason', ({ id, reason }) => {
        expect(parseSpiffeId(id)).toEqual({ ok: false, reason });
    });

    it.each(c?.subject_cases ?? [])('judges $id as a subject of $issuer_trust_domain: $expect', ({ id, issuer_trust_domain, expect: expected }) => {
        expect(spiffeSubjectCheck(id, issuer_trust_domain)).toBe(expected);
    });
});

describe('the kinds', () => {
    it('are the seven workload issuer kinds, two of them for the token exchange only', () => {
        expect(WORKLOAD_KINDS).toEqual(['spiffe', 'kubernetes', 'github_actions', 'gcp', 'entra', 'aws_iam', 'generic_oidc']);
        expect(EXCHANGE_ONLY_KINDS).toEqual(['entra', 'aws_iam']);
        expect(Object.keys(WORKLOAD_PRESETS)).toEqual([...WORKLOAD_KINDS]);
        expect(isWorkloadKind('spiffe')).toBe(true);
        expect(isWorkloadKind('oidc')).toBe(false);
        expect(isWorkloadKind(null)).toBe(false);
    });

    it('reads the kind of a stored provider; anything else is not a workload issuer', () => {
        expect(workloadKindOf({ workload_kind: 'gcp' })).toBe('gcp');
        expect(workloadKindOf({ workload_kind: null })).toBeNull();
        expect(workloadKindOf({ workload_kind: 'saml' })).toBeNull();
        expect(workloadKindOf({})).toBeNull();
        expect(workloadKindOf(null)).toBeNull();
    });

    it('link each kind to its own setup page of the docs', () => {
        expect(WORKLOAD_KINDS.map(presetGuideUrl)).toEqual([
            'https://docs.brutor.ai/build-demo-system-agent/identity/spire/',
            'https://docs.brutor.ai/build-demo-system-agent/identity/kubernetes/',
            'https://docs.brutor.ai/build-demo-system-agent/identity/github-actions/',
            'https://docs.brutor.ai/build-demo-system-agent/identity/google-cloud/',
            'https://docs.brutor.ai/build-demo-system-agent/identity/entra/',
            'https://docs.brutor.ai/build-demo-system-agent/identity/aws-iam/',
            'https://docs.brutor.ai/build-demo-system-agent/identity/generic-oidc/',
        ]);
    });
});

describe('pre-fills', () => {
    it('are those of each kind', () => {
        expect(prefillFor('spiffe')).toEqual({ max_token_lifetime_s: 900 });
        expect(prefillFor('kubernetes')).toEqual({ max_token_lifetime_s: 3600, workload_audiences: ['brutor'] });
        expect(prefillFor('github_actions')).toEqual({
            issuer: 'https://token.actions.githubusercontent.com',
            jwks_uri: 'https://token.actions.githubusercontent.com/.well-known/jwks',
        });
        expect(prefillFor('gcp')).toEqual({ issuer: 'https://accounts.google.com', jwks_uri: 'https://www.googleapis.com/oauth2/v3/certs' });
        expect(prefillFor('entra')).toEqual({ max_token_lifetime_s: 86400 });
        expect(prefillFor('aws_iam')).toEqual({});
        expect(prefillFor('generic_oidc')).toEqual({});
    });

    it('give a GitHub Enterprise issuer its own key set', () => {
        expect(prefillFor('github_actions', 'https://token.actions.githubusercontent.com/acme')).toEqual({
            jwks_uri: 'https://token.actions.githubusercontent.com/acme/.well-known/jwks',
        });
    });

    it('generate an AWS server id the Control Plane accepts, and its issuer', () => {
        const id = generateAwsServerId('default', () => 0xab);
        expect(id).toBe('brutor:default:abababab');
        expect(generateAwsServerId('acme')).toMatch(/^brutor:acme:[0-9a-f]{8}$/);
        expect(generateAwsServerId('acme')).not.toBe(generateAwsServerId('acme'));
        expect(awsIssuer(id)).toBe('urn:brutor:aws-iam:brutor:default:abababab');
    });
});

describe('the fields a kind requires', () => {
    const OK_SPIFFE = { issuer: 'https://spire.example.org', jwks_uri: 'https://spire.example.org/keys', spiffe_trust_domain: 'example.org', workload_audiences: ['brutor'] };

    it('passes a complete provider of each kind', () => {
        expect(presetFieldProblems('spiffe', OK_SPIFFE)).toEqual({});
        expect(presetFieldProblems('github_actions', { ...prefillFor('github_actions'), workload_audiences: ['brutor'] })).toEqual({});
        expect(presetFieldProblems('github_actions', { issuer: 'https://ghe.acme.com/_services/token', jwks_uri: 'https://ghe.acme.com/_services/token/.well-known/jwks', workload_audiences: ['b'] })).toEqual({});
        expect(presetFieldProblems('entra', { issuer: 'https://login.microsoftonline.com/0b9c7d3e-1111-4c2a-9e3f-1234567890ab/v2.0', jwks_uri: 'https://login.microsoftonline.com/common/discovery/v2.0/keys', workload_audiences: ['api://brutor'] })).toEqual({});
        expect(presetFieldProblems('entra', { issuer: 'https://sts.windows.net/0b9c7d3e-1111-4c2a-9e3f-1234567890ab/', jwks_uri: 'https://x/keys', workload_audiences: ['a'], max_token_lifetime_s: 86400 })).toEqual({});
        expect(presetFieldProblems('aws_iam', { aws_server_id: 'brutor:default:0123abcd' })).toEqual({});
        expect(presetFieldProblems(null, {})).toEqual({});
    });

    it('names what a provider of a kind lacks', () => {
        expect(presetFieldProblems('spiffe', { ...OK_SPIFFE, spiffe_trust_domain: 'Example.org' })).toHaveProperty('spiffe_trust_domain');
        expect(presetFieldProblems('spiffe', { ...OK_SPIFFE, spiffe_trust_domain: '' })).toHaveProperty('spiffe_trust_domain');
        expect(presetFieldProblems('spiffe', { ...OK_SPIFFE, jwks_uri: '' })).toHaveProperty('jwks_uri');
        expect(presetFieldProblems('kubernetes', { ...OK_SPIFFE, issuer: 'http://k8s.local' })).toHaveProperty('issuer');
        expect(presetFieldProblems('kubernetes', { ...OK_SPIFFE, workload_audiences: [] })).toHaveProperty('workload_audiences');
        expect(presetFieldProblems('github_actions', { ...OK_SPIFFE, issuer: 'https://github.com' })).toHaveProperty('issuer');
        expect(presetFieldProblems('gcp', { ...OK_SPIFFE, issuer: 'https://accounts.google.com/x' })).toHaveProperty('issuer');
        expect(presetFieldProblems('entra', { ...OK_SPIFFE, issuer: 'https://login.microsoftonline.com/common/v2.0' })).toHaveProperty('issuer');
        expect(presetFieldProblems('aws_iam', { aws_server_id: 'x' })).toHaveProperty('aws_server_id');
        expect(presetFieldProblems('aws_iam', { aws_server_id: '' })).toHaveProperty('aws_server_id');
    });

    it('holds the lifetime ceiling to its range: up to an hour, a day for Entra', () => {
        expect(presetFieldProblems('spiffe', { ...OK_SPIFFE, max_token_lifetime_s: 59 })).toHaveProperty('max_token_lifetime_s');
        expect(presetFieldProblems('spiffe', { ...OK_SPIFFE, max_token_lifetime_s: 3601 })).toHaveProperty('max_token_lifetime_s');
        expect(presetFieldProblems('spiffe', { ...OK_SPIFFE, max_token_lifetime_s: 3600 })).toEqual({});
        expect(presetFieldProblems('spiffe', { ...OK_SPIFFE, max_token_lifetime_s: null })).toEqual({});
        expect(presetFieldProblems('entra', { issuer: 'https://sts.windows.net/0b9c7d3e-1111-4c2a-9e3f-1234567890ab/', jwks_uri: 'https://x/k', workload_audiences: ['a'], max_token_lifetime_s: 86401 })).toHaveProperty('max_token_lifetime_s');
    });
});

describe('the subject of an agent, per kind', () => {
    const spiffeIdp = { workload_kind: 'spiffe', spiffe_trust_domain: 'example.org' };

    it('is a SPIFFE ID with a path in the provider\'s trust domain', () => {
        expect(subjectProblem(spiffeIdp, 'spiffe://example.org/agents/billing')).toBeNull();
        expect(subjectProblem(spiffeIdp, 'spiffe://example.org')).toMatch(/path/i);
        expect(subjectProblem(spiffeIdp, 'spiffe://other.org/x')).toMatch(/example\.org/);
        expect(subjectProblem(spiffeIdp, 'https://example.org/x')).toMatch(/spiffe:\/\//);
    });

    it('is a service account for Kubernetes', () => {
        const idp = { workload_kind: 'kubernetes' };
        expect(subjectProblem(idp, 'system:serviceaccount:loans:screener')).toBeNull();
        expect(subjectProblem(idp, 'system:serviceaccount:Loans:screener')).not.toBeNull();
        expect(subjectProblem(idp, `system:serviceaccount:${'a'.repeat(64)}:sa`)).not.toBeNull();
        expect(subjectProblem(idp, 'screener')).toMatch(/system:serviceaccount/);
    });

    it('is the numeric unique ID of a Google service account', () => {
        expect(subjectProblem({ workload_kind: 'gcp' }, '112233445566778899')).toBeNull();
        expect(subjectProblem({ workload_kind: 'gcp' }, 'bot@acme.iam.gserviceaccount.com')).toMatch(/unique ID/i);
    });

    it('is a role ARN without a path for AWS', () => {
        const idp = { workload_kind: 'aws_iam' };
        expect(subjectProblem(idp, 'arn:aws:iam::123456789012:role/screener')).toBeNull();
        expect(subjectProblem(idp, 'arn:aws:iam::123456789012:role/team/screener')).not.toBeNull();
        expect(subjectProblem(idp, 'arn:aws:iam::123456789012:user/alice')).not.toBeNull();
        expect(subjectProblem(idp, 'arn:aws:iam::1234:role/x')).not.toBeNull();
    });

    it('is not checked for the other kinds, or with no subject', () => {
        expect(subjectProblem({ workload_kind: 'github_actions' }, 'repo:acme/x:environment:prod')).toBeNull();
        expect(subjectProblem({ workload_kind: 'generic_oidc' }, 'anything')).toBeNull();
        expect(subjectProblem({ workload_kind: null }, 'anything')).toBeNull();
        expect(subjectProblem(spiffeIdp, '')).toBeNull();
    });
});

describe('pinned claims', () => {
    it('round-trips stored claims through rows, keeping each value\'s type', () => {
        const stored = { repository: 'acme/loans', repository_id: 123, ref_protected: true };
        const rows = claimRowsOf(stored);
        expect(rows).toEqual([
            { name: 'repository', type: 'string', value: 'acme/loans' },
            { name: 'repository_id', type: 'integer', value: '123' },
            { name: 'ref_protected', type: 'boolean', value: 'true' },
        ]);
        expect(claimsFromRows(rows)).toEqual({ claims: stored, problems: [] });
        expect(claimRowsOf(null)).toEqual([]);
        expect(claimRowsOf('x')).toEqual([]);
    });

    it('sends null for no rows, and skips a row left wholly empty', () => {
        expect(claimsFromRows([])).toEqual({ claims: null, problems: [] });
        expect(claimsFromRows([{ name: '', type: 'string', value: '' }])).toEqual({ claims: null, problems: [] });
    });

    it('only turns the rows into the JSON the Control Plane judges: a value that is not of its type, or a name entered twice, cannot be sent', () => {
        const problems = (rows: Parameters<typeof claimsFromRows>[0]) => claimsFromRows(rows).problems;
        expect(problems([{ name: 'a', type: 'integer', value: 'twelve' }])[0]).toMatch(/number/);
        expect(problems([{ name: 'a', type: 'integer', value: '' }])[0]).toMatch(/number/);
        expect(problems([{ name: 'a', type: 'integer', value: '1e400' }])[0]).toMatch(/number/);
        expect(problems([{ name: 'a', type: 'boolean', value: 'yes' }])[0]).toMatch(/true or false/);
        expect(problems([{ name: 'a', type: 'string', value: '1' }, { name: 'a', type: 'string', value: '2' }])[0]).toMatch(/twice/);
    });

    it('applies no rule of its own: every rule of a claim set is the Control Plane\'s', () => {
        // The contract allows an empty string as a pinned value; the reserved
        // names, the lengths and the count are judged by the server alone.
        const sent = (rows: Parameters<typeof claimsFromRows>[0]) => claimsFromRows(rows);
        expect(sent([{ name: 'environment', type: 'string', value: '' }])).toEqual({ claims: { environment: '' }, problems: [] });
        expect(sent([{ name: 'exp', type: 'integer', value: '1' }])).toEqual({ claims: { exp: 1 }, problems: [] });
        expect(sent([{ name: 'x'.repeat(129), type: 'string', value: 'x'.repeat(1025) }]).problems).toEqual([]);
        expect(sent(Array.from({ length: 21 }, (_, i) => ({ name: `c${i}`, type: 'string' as const, value: 'v' }))).problems).toEqual([]);
        expect(sent([{ name: '', type: 'string', value: 'v' }])).toEqual({ claims: { '': 'v' }, problems: [] });
        expect(sent([{ name: ' repository ', type: 'string', value: 'acme/x' }]).claims).toEqual({ ' repository ': 'acme/x' });
    });

    it('keeps "123" and 123 apart', () => {
        expect(claimsFromRows([{ name: 'id', type: 'string', value: '123' }]).claims).toEqual({ id: '123' });
        expect(claimsFromRows([{ name: 'id', type: 'integer', value: '123' }]).claims).toEqual({ id: 123 });
    });

    it('pre-fills what Entra and GitHub Actions identities pin, the Entra tenant from the issuer', () => {
        const guid = '0b9c7d3e-1111-4c2a-9e3f-1234567890ab';
        const issuer = `https://login.microsoftonline.com/${guid}/v2.0`;
        expect(entraTenantOf(issuer)).toBe(guid);
        expect(entraTenantOf(`https://sts.windows.net/${guid}/`)).toBe(guid);
        expect(entraTenantOf('https://accounts.google.com')).toBeNull();
        expect(prefilledClaimRows('entra', issuer)).toEqual([{ name: 'tid', type: 'string', value: guid }]);
        expect(prefilledClaimRows('github_actions', issuer)).toEqual([
            { name: 'repository', type: 'string', value: '' },
            { name: 'environment', type: 'string', value: '' },
        ]);
        expect(prefilledClaimRows('spiffe', issuer)).toEqual([]);
    });
});

describe('a refusal of the Control Plane', () => {
    const refused = (status: number, detail: unknown) => new GatewayAPIError(`HTTP ${status}`, status, undefined, { detail });

    it('is read by the one reader, with its code and what it names', () => {
        expect(serverRefusal(refused(422, { code: 'idp_preset_invalid', message: 'm', field: 'issuer', problem: 'not_https' }))).toEqual({
            code: 'idp_preset_invalid', message: 'm', context: { field: 'issuer', problem: 'not_https' },
        });
        expect(serverRefusal(refused(422, 'plain'))).toBeNull();
        expect(serverRefusal(new Error('x'))).toBeNull();
    });

    it('is put in a sentence that says what to do', () => {
        expect(identityRefusalSentence({ code: 'idp_change_orphans_agents', context: { agent_ids: ['a1', 'a2', 3] } })).toMatch(/a1, a2\./);
        expect(identityRefusalSentence({ code: 'idp_change_orphans_agents', context: { agent_ids: ['a1', 'a2'], agents_total: 14 } })).toMatch(/a1, a2, and 12 more\./);
        expect(identityRefusalSentence({ code: 'aws_server_id_exists', context: {} })).toMatch(/server id/i);
        expect(identityRefusalSentence({ code: 'idp_preset_invalid', context: { field: 'issuer', problem: 'not_https' } })).toMatch(/issuer.*not_https/);
        expect(identityRefusalSentence({ code: 'verify_token_core_unavailable', context: {} })).toMatch(/gateway/i);
        expect(identityRefusalSentence({ code: 'something_new', message: 'The server says so.', context: {} })).toBe('The server says so.');
    });
});

describe('a "verify a token" answer', () => {
    const ANSWER = {
        verified: true,
        usable_on: 'governed_routes',
        checks: VERIFY_CHECKS.map((check) => ({ check, status: 'pass', detail: null })),
        claims: { iss: 'https://spire', sub: 'spiffe://example.org/x', aud: ['brutor'], iat: 1, exp: 2, nbf: null, kid: 'k', alg: 'ES256', extra: 'dropped' },
        agent: { id: 'a1', name: 'billing', stands: true },
        acting_group: { id: 'g1', name: 'Loans' },
        level: 'workload',
        verdict: { outcome: 'met', reason: null, required: 'workload', ai_system_id: 'g1' },
    };

    it('lists the checks in the fixed order', () => {
        expect(VERIFY_CHECKS).toEqual([
            'format', 'idp', 'issuer', 'key', 'algorithm', 'signature', 'audience', 'expiry', 'not_before', 'issued_at',
            'lifetime', 'subject', 'spiffe_id', 'trust_domain', 'aws_request', 'aws_sts', 'aws_principal', 'agent',
            'required_claims', 'acting_group', 'policy',
        ]);
    });

    it('is read, keeping only the registered claims', () => {
        const read = verifyTokenResultOf(ANSWER);
        expect(read.verified).toBe(true);
        expect(read.usableOn).toBe('governed_routes');
        expect(read.checks).toHaveLength(VERIFY_CHECKS.length);
        expect(read.claims).toEqual({ iss: 'https://spire', sub: 'spiffe://example.org/x', aud: ['brutor'], iat: 1, exp: 2, kid: 'k', alg: 'ES256' });
        expect(read.agent).toEqual({ id: 'a1', name: 'billing', stands: true });
        expect(read.actingGroup).toEqual({ id: 'g1', name: 'Loans' });
        expect(read.level).toBe('workload');
        expect(read.verdict).toEqual({ outcome: 'met', reason: null, required: 'workload', aiSystemId: 'g1' });
    });

    it('reads a failed verification with what is missing as null', () => {
        const read = verifyTokenResultOf({ verified: false, usable_on: null, checks: [{ check: 'format', status: 'fail', detail: 'not a JWT' }, { check: 'idp', status: 'skipped' }] });
        expect(read).toEqual({
            verified: false, usableOn: null,
            checks: [{ check: 'format', status: 'fail', detail: 'not a JWT' }, { check: 'idp', status: 'skipped', detail: null }],
            claims: null, agent: null, actingGroup: null, level: null, verdict: null,
        });
    });

    it('refuses an answer it cannot read', () => {
        expect(() => verifyTokenResultOf({ checks: [] })).toThrow(/verif/i);
        expect(() => verifyTokenResultOf({ verified: true, checks: [{ check: 'format', status: 'maybe' }] })).toThrow(/verif/i);
        expect(() => verifyTokenResultOf(null)).toThrow();
    });
});
