/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The Admin Console and the User Portal build against this package, and it
 * ships in the public repository. The product is Brutor Agent Control; its components
 * are the Control Plane, the Core Gateway, the Admin Console and the User
 * Portal. An earlier name, a component name in another spelling, an internal
 * document number or a written-out password fails here.
 *
 * Everything is scanned, comments included: a comment here is read by
 * whoever reads either app.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const THIS = fileURLToPath(import.meta.url);

const SCANNED = ['src', 'scripts', 'tests', 'README.md', 'package.json', 'tsconfig.json', 'vitest.config.ts'];
const SKIP_DIRS = new Set(['node_modules', 'coverage', '.vitest', 'fixtures']);

const RETIRED =
    /\bcore proxy\b|\bAI Gateway\b|\bAI Control Plane\b|\bAdmin UI\b|\bLiteLLM\b|\bSprint #?\d|\bPortkey\b|\bHelicone\b|\bRFC[ -]?0\d{3}\b|\bADR[ -]?\d/gi;
const COMPONENTS = ['Control Plane', 'Core Gateway', 'Admin Console', 'User Portal'];
const COMPONENT = new RegExp(COMPONENTS.map((n) => `\\b${n}\\b`).join('|'), 'gi');
// The shape every stock password of the product had: Word123 / Word123!
const STOCK_PASSWORD = /\b[A-Z][A-Za-z]{2,}123\b!?/g;

function files(path, out = []) {
    if (statSync(path).isDirectory()) {
        for (const entry of readdirSync(path)) {
            if (!SKIP_DIRS.has(entry)) files(join(path, entry), out);
        }
    } else if (path !== THIS && /\.(ts|tsx|js|mjs|css|json|md)$/.test(path)) {
        out.push(path);
    }
    return out;
}

/** [what is wrong, ...] for one line of text. */
export function offences(line) {
    const found = [];
    for (const m of line.matchAll(RETIRED)) found.push(`retired name '${m[0]}'`);
    for (const m of line.matchAll(COMPONENT)) {
        if (!COMPONENTS.includes(m[0])) {
            found.push(`'${m[0]}' is written '${COMPONENTS.find((c) => c.toLowerCase() === m[0].toLowerCase())}'`);
        }
    }
    if (STOCK_PASSWORD.test(line)) found.push('a written-out password');
    STOCK_PASSWORD.lastIndex = 0;
    return found;
}

// ── References to private records ──────────────────────────────────────
//
// Design documents, review findings, plan steps and decision records are
// kept outside the repositories. A comment, a test name or a message that
// cites one by number tells the reader nothing, so the rule or the reason
// is written out where it applies and the citation is not. Published
// standards are different: anyone can look them up, and the ones that may
// be cited are listed here with their titles.
//
// Every tracked text file is read, comments included, as one stream: a line
// break and the comment marker after it count as one space, so a citation
// split over two lines is found. Letter case and the punctuation between
// the word and the number make no difference. The rules are the same in
// every repository of the product.

/** Published RFCs that may be cited. Any other RFC number is taken for an internal document. */
export const PUBLIC_RFCS = {
    1918: 'Address Allocation for Private Internets',
    2119: 'Key words for use in RFCs to Indicate Requirement Levels',
    3339: 'Date and Time on the Internet: Timestamps',
    3986: 'Uniform Resource Identifier (URI): Generic Syntax',
    4122: 'A Universally Unique IDentifier (UUID) URN Namespace',
    4648: 'The Base16, Base32, and Base64 Data Encodings',
    5280: 'Internet X.509 Public Key Infrastructure Certificate and CRL Profile',
    6238: 'TOTP: Time-Based One-Time Password Algorithm',
    6749: 'The OAuth 2.0 Authorization Framework',
    6750: 'The OAuth 2.0 Authorization Framework: Bearer Token Usage',
    6890: 'Special-Purpose IP Address Registries',
    6901: 'JavaScript Object Notation (JSON) Pointer',
    7009: 'OAuth 2.0 Token Revocation',
    7515: 'JSON Web Signature (JWS)',
    7517: 'JSON Web Key (JWK)',
    7518: 'JSON Web Algorithms (JWA)',
    7519: 'JSON Web Token (JWT)',
    7591: 'OAuth 2.0 Dynamic Client Registration Protocol',
    7636: 'Proof Key for Code Exchange by OAuth Public Clients',
    7662: 'OAuth 2.0 Token Introspection',
    8032: 'Edwards-Curve Digital Signature Algorithm (EdDSA)',
    8259: 'The JavaScript Object Notation (JSON) Data Interchange Format',
    8414: 'OAuth 2.0 Authorization Server Metadata',
    8446: 'The Transport Layer Security (TLS) Protocol Version 1.3',
    8628: 'OAuth 2.0 Device Authorization Grant',
    8693: 'OAuth 2.0 Token Exchange',
    8707: 'Resource Indicators for OAuth 2.0',
    8785: 'JSON Canonicalization Scheme (JCS)',
    9068: 'JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens',
    9110: 'HTTP Semantics',
    9207: 'OAuth 2.0 Authorization Server Issuer Identification',
    9457: 'Problem Details for HTTP APIs',
    9562: 'Universally Unique IDentifiers (UUIDs)',
    9728: 'OAuth 2.0 Protected Resource Metadata',
};

/** A capital letter and a number that name a public thing, not a plan step. */
export const PUBLIC_TERMS = {
    S3: 'Amazon S3 object storage and its API',
    R2: 'Cloudflare R2 object storage',
    A2: 'the first half of A2A, the Agent2Agent protocol',
};

/** Dates that are the published version of a public interface. */
export const PUBLIC_DATES = {
    '2024-11-05': 'Model Context Protocol specification revision',
    '2025-03-26': 'Model Context Protocol specification revision',
    '2025-06-18': 'Model Context Protocol specification revision',
    '2025-11-25': 'Model Context Protocol specification revision',
    '2026-07-28': 'Model Context Protocol specification revision',
    '2022-11-28': 'GitHub REST API version',
    '2022-06-28': 'Notion API version',
};

/** Paths and names that lead into a private repository or record. */
const PRIVATE_PATHS = [
    'brutor-rfcs',
    'brutor-scripts',
    'impl/rfc',
    'docs/plans/',
    'rename-list',
    'env-registry.md',
    'impl contracts',
    'implementation contracts',
    'implementation-contracts',
    'engineering-assurance',
    'engineering assurance',
];

/** Wording that tells how a rule came about instead of what it is. */
const HISTORY_PHRASES = ["owner's decision", "owner's instruction", "owner's ruling", 'owner decided', '(was:'];

/**
 * A decision cited instead of the rule it made: what the owner decided (`owner decision L1`,
 * `owner ruling`), a numbered answer (`legal answer 5`), the day it was made (`decided on
 * 2026-11-16`) and a numbered decision (`decision 11`, `Decision Q12`). The words the owner spoke
 * in: each followed by an id (a number, or up to six capitals and a number) or not.
 */
const OWNER_WORDS = ['decision', 'ruling', 'instruction', 'answer'];
const DATE_WORDS = ['on', 'in', 'of', 'from'];

/** Prefixes of numbered records kept outside the repositories: [prefix, fewest digits, kind]. */
const TRACKED_PREFIXES = [
    ['D-', 1, 'plan step or decision id'],
    ['E-', 2, 'engineering-assurance id'],
    ['S-', 2, 'engineering-assurance id'],
    ['INV-', 1, 'engineering-assurance id'],
    ['CTL-', 1, 'engineering-assurance id'],
    ['CHG-', 1, 'engineering-assurance id'],
    ['OVR-', 1, 'engineering-assurance id'],
    ['PERF-', 1, 'engineering-assurance id'],
    ['CORE-', 1, 'engineering-assurance id'],
    ['ADMIN-', 1, 'engineering-assurance id'],
    ['PORTAL-', 1, 'engineering-assurance id'],
    ['CONTROL-', 1, 'engineering-assurance id'],
    ['KBCONN-', 1, 'engineering-assurance id'],
];

/** Words that, before `#12`, make it an entry of an internal work list. */
const WORK_ITEMS = ['task', 'regression', 'bug', 'defect', 'ticket'];

const COMMENT_MARKERS = ['//!', '///', '//', '/*', '*/', '<!--', '*', '#', '>', '|'];

/** `word` in any letter case, as a pattern. */
function anyCase(word) {
    return [...word]
        .map((c) => (/[a-z]/i.test(c) ? `[${c.toLowerCase()}${c.toUpperCase()}]` : c.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')))
        .join('');
}

/** `word` where a word starts: after a non-letter, or as the capitalised part of a camelCase name. */
function wordStart(word) {
    return `(?:(?<![A-Za-z])${anyCase(word)}|(?<=[a-z])${word[0].toUpperCase()}${anyCase(word.slice(1))})`;
}

const ALONE_BEFORE = '(?<![\\w\\-#./])';
const ALONE_AFTER = '(?!\\w)(?![.\\-]\\w)';
const DECISION_ID = '[ \\-#]*(?:\\d+|[A-Z]{1,6}-?\\d+)(?!\\w)';
const DECISION = [
    `${wordStart('owner')}[ \\-]+(?:${OWNER_WORDS.map(anyCase).join('|')})[sS]?(?![A-Za-z])(?:${DECISION_ID})?`,
    `${wordStart('legal')}[ \\-]+${anyCase('answer')}[sS]?[ \\-#]*\\d+(?!\\w)`,
    `(?:${wordStart('decided')}|${wordStart('decision')}[sS]?)[ \\-]+(?:(?:${DATE_WORDS.map(anyCase).join('|')})[ \\-]+)?20\\d\\d-\\d\\d-\\d\\d(?!\\w)`,
    `${wordStart('decision')}[sS]?${DECISION_ID}`,
].join('|');

/** Every reference to a private record in `text`. */
export function privateReferences(text) {
    // The stream: one space per line break, comment markers dropped.
    let s = '';
    const lineAt = [];
    text.split('\n').forEach((raw, index) => {
        let line = raw.trim();
        for (let stripped = true; stripped; ) {
            stripped = false;
            for (const marker of COMMENT_MARKERS) {
                if (line.startsWith(marker)) {
                    line = line.slice(marker.length).trimStart();
                    stripped = true;
                    break;
                }
            }
        }
        line = line.replace(/\s+/g, ' ');
        if (!line) return;
        s += `${line} `;
        while (lineAt.length < s.length) lineAt.push(index + 1);
    });

    const found = [];
    let order = 0;
    const add = (at, to, kind) => {
        found.push({ at, order: order++, line: lineAt[at], kind, cited: s.slice(at, to).trim().replace(/\.+$/, '') });
    };
    const quoted = (at, to) => /["']/.test(s[at - 1] ?? ' ') && /["']/.test(s[to] ?? ' ');
    const each = (pattern, visit) => {
        const re = new RegExp(pattern, 'g');
        for (let m = re.exec(s); m; m = re.exec(s)) visit(m.index, m.index + m[0].length, m);
    };

    // RFC 0021, RFC-0021, rfc0021, rfc 21, RFCs 0010; RFC §3.
    const internalRfc = [];
    const publicRfcEnds = [];
    each(`${wordStart('rfc')}[sS]?[ \\-_#]*(?:§[\\d.]*|(\\d+)(?![A-Za-z\\d])( *§[\\d.]*)?)`, (at, to, m) => {
        if (m[1] !== undefined && m[1].length > 5) return;
        if (m[1] !== undefined && PUBLIC_RFCS[Number(m[1])]) {
            publicRfcEnds.push(at + m[0].length - (m[2]?.length ?? 0));
            return;
        }
        internalRfc.push([at, to]);
        add(at, to, 'internal RFC');
    });

    // §4.2: a section of a document that is not in this repository.
    each('§[\\d.]*', (at, to) => {
        if (internalRfc.some(([from, end]) => at >= from && at < end)) return;
        if (publicRfcEnds.some((end) => at >= end && at <= end + 2)) return;
        add(at, to, 'section of an outside document');
    });

    // F245, finding 245.
    each(`${ALONE_BEFORE}F\\d{2,4}${ALONE_AFTER}`, (at, to) => {
        if (!quoted(at, to)) add(at, to, 'finding number');
    });
    each(`${wordStart('finding')}s?[ #]*\\d+`, (at, to) => add(at, to, 'finding number'));

    // ADR 0003, adr-3, Assessment 0001.
    each(`${wordStart('adr')}[ \\-_#]*\\d+`, (at, to) => add(at, to, 'ADR number'));
    each(`${wordStart('assessment')}[ \\-_#]*\\d+`, (at, to) => add(at, to, 'assessment number'));

    // Phase 3, phase-2, sub-phase 1.4, Phase I; Sprint 12, sprint #12.
    each(`${wordStart('phase')}(?:[ \\-]*\\d[\\d.]*|[ \\-]+[IVX]+(?!\\w))`, (at, to) => add(at, to, 'phase of an internal plan'));
    each(`${wordStart('sprint')}[ #]*\\d[\\d.]*`, (at, to) => add(at, to, 'sprint number'));

    // P3-11, R4-3: a step of a plan or a numbered decision. S6, M8, R7, K4, D15, A4.
    each(`${ALONE_BEFORE}[A-Z]\\d{1,2}-\\d{1,2}${ALONE_AFTER}`, (at, to) => {
        if (!quoted(at, to)) add(at, to, 'plan step or decision id');
    });
    each(`${ALONE_BEFORE}[ADKMPRS]\\d{1,2}${ALONE_AFTER}(?![ ,](?:\\d|[\\-.]\\d))`, (at, to) => {
        if (!quoted(at, to) && !PUBLIC_TERMS[s.slice(at, to)]) add(at, to, 'plan step or decision id');
    });

    // D-12; E-03, S-07; INV-12, PORTAL-26, KBCONN-1.
    for (const [prefix, least, kind] of TRACKED_PREFIXES) {
        each(`${ALONE_BEFORE}${prefix}\\d{${least},4}${ALONE_AFTER}`, (at, to) => {
            if (!quoted(at, to)) add(at, to, kind);
        });
    }

    // task #503, regression #14, REGRESSION (#11), (#4).
    each(`(?:(?<=(?<![A-Za-z])(?:${WORK_ITEMS.map(anyCase).join('|')})[ (]*)|(?<=\\()(?=#\\d+\\)))#\\d+`, (at, to) =>
        add(at, to, 'numbered work item'),
    );

    // a193: the nickname of an internal build.
    each(`${ALONE_BEFORE}a\\d{3}${ALONE_AFTER}`, (at, to) => {
        if (!quoted(at, to)) add(at, to, 'internal build nickname');
    });

    // A path into a private repository; wording that tells history.
    for (const phrase of PRIVATE_PATHS) each(anyCase(phrase), (at, to) => add(at, to, 'private repository or record'));
    for (const phrase of HISTORY_PHRASES) each(anyCase(phrase), (at, to) => add(at, to, 'history note'));

    // "owner decision L1", "legal answer 5", "decided on 2026-11-16", "(decision 11)": a decision
    // cited instead of the rule it made. Its date is part of it.
    const decided = [];
    each(DECISION, (at, to) => {
        decided.push([at, to]);
        add(at, to, 'cited decision');
    });

    // "(2026-10-26)", "policy 2026-10-05", "since 2026-09-06": the day something
    // was decided or happened. A quoted date, a timestamp and a `name: date`
    // or `--flag date` value are data.
    each('(?<!\\w)20\\d\\d-\\d\\d-\\d\\d(?!\\w)(?!-\\d)', (at, to) => {
        if (PUBLIC_DATES[s.slice(at, to)]) return;
        if (decided.some(([from, end]) => at >= from && at < end)) return;
        const before = s[at - 1] ?? ' ';
        const word = s.slice(s.lastIndexOf(' ', at - 2) + 1, Math.max(at - 1, 0));
        if (before === '(' || (before === ' ' && /^[A-Za-z,(]+$/.test(word))) add(at, to, 'history note');
    });

    return found.sort((a, b) => a.at - b.at || a.order - b.order).map(({ line, kind, cited }) => ({ line, kind, cited }));
}

/** What the scanner must find, and what it must leave alone. The same examples in every repository. */
export const SCANNER_EXAMPLES = [
    [
        '// the notice of RFC 0021 §10\n// see RFC-0019 §5.1, rfc 21, RFC0021 and `rfc-0023`',
        ['1: internal RFC: RFC 0021 §10', '2: internal RFC: RFC-0019 §5.1', '2: internal RFC: rfc 21', '2: internal RFC: RFC0021', '2: internal RFC: rfc-0023'],
    ],
    [
        'fn rfc0021_notice() {}\nfn noticeRfc0021() {}\nthe RFC §3.1 layout',
        ['1: internal RFC: rfc0021', '2: internal RFC: Rfc0021', '3: internal RFC: RFC §3.1'],
    ],
    [
        'fixed (F1027), see finding F245 and finding 12; findings are listed',
        ['1: finding number: F1027', '1: finding number: F245', '1: finding number: finding 12'],
    ],
    ['ADR 0003 and adr-2; Assessment 0001', ['1: ADR number: ADR 0003', '1: ADR number: adr-2', '1: assessment number: Assessment 0001']],
    [
        'Phase 3 K4, P3-11, step S6, M8 and R7; sub-phase 1.4',
        [
            '1: phase of an internal plan: Phase 3',
            '1: plan step or decision id: K4',
            '1: plan step or decision id: P3-11',
            '1: plan step or decision id: S6',
            '1: plan step or decision id: M8',
            '1: plan step or decision id: R7',
            '1: phase of an internal plan: phase 1.4',
        ],
    ],
    [
        'D15, D18 §4, D19, R4-3 and D-12',
        [
            '1: plan step or decision id: D15',
            '1: plan step or decision id: D18',
            '1: section of an outside document: §4',
            '1: plan step or decision id: D19',
            '1: plan step or decision id: R4-3',
            '1: plan step or decision id: D-12',
        ],
    ],
    [
        'built in Sprint #663; isolation work E-03; build a193',
        ['1: sprint number: Sprint #663', '1: engineering-assurance id: E-03', '1: internal build nickname: a193'],
    ],
    [
        'PORTAL-26, KBCONN-1 columns, INV-12; task #503, REGRESSION (#11), Phase I (#2)',
        [
            '1: engineering-assurance id: PORTAL-26',
            '1: engineering-assurance id: KBCONN-1',
            '1: engineering-assurance id: INV-12',
            '1: numbered work item: #503',
            '1: numbered work item: #11',
            '1: phase of an internal plan: Phase I',
            '1: numbered work item: #2',
        ],
    ],
    [
        'see brutor-rfcs/impl/rfc-0029/phase-3-plan.md',
        [
            '1: private repository or record: brutor-rfcs',
            '1: private repository or record: impl/rfc',
            '1: internal RFC: rfc-0029',
            '1: phase of an internal plan: phase-3',
        ],
    ],
    [
        "one run per ref (cost policy 2026-10-05)\nthe owner's decision, 2026-11-13\n(was: OLD_NAME)",
        ['1: history note: 2026-10-05', "2: history note: owner's decision", '2: history note: 2026-11-13', '3: history note: (was:'],
    ],
    // A citation split over a line break, with the comment marker between.
    ['// the conversation handle of RFC\n// 0021 is a ULID', ['1: internal RFC: RFC 0021']],
    ['    /// closes finding\n    /// F245 for good', ['2: finding number: F245']],
    ['# decided in Phase\n# 3 of the plan', ['1: phase of an internal plan: Phase 3']],
    ['// Widened 2026-09-09 to measure more; found live on\n// 2026-09-26', ['1: history note: 2026-09-09', '2: history note: 2026-09-26']],
    // Public standards, public names and data stay.
    ['a Bearer token (RFC 6750), a JWT (RFC 7519 §4.1), canonical JSON (RFC 8785)', []],
    ['RFC 9207, RFC 9728 and https://www.rfc-editor.org/rfc/rfc8414', []],
    ['DateTime::parse_from_rfc3339(s) and to_rfc3339()', []],
    ['Ed25519 (RFC 8032); private ranges (RFC 1918)', []],
    ['a presigned S3 URL; MiniMax M2.x; BRUTOR-V1-<base64url>', []],
    ['the L3 call runs one script from the L2 manifest', []],
    ['<c r="A1"/> with handle \'H1\' and id "U-1"', []],
    ['color: #F63; background: #a193ff; key 5fa193b2', []],
    ['"X-GitHub-Api-Version", "2022-11-28"', []],
    ['Issued:  2026-03-14 and --expires 2027-03-14', []],
    ['"updated_at": "2026-05-23T10:00:00Z"', []],
    ['MCP protocol version 2025-06-18', []],
    ['each finding is listed; a sprint of work; one phase at a time', []],
    ['<!-- env-registry:begin (generated from src/env_vars.rs) -->', []],
    ['issue #42 and PR #43 of the repository; `&#169;`; SHA-256, UTF-8, SEP-1024', []],
    ['a two-phase commit; Phase Inversion', []],
    // A decision cited instead of the rule it made.
    [
        '# Owner decision (legal answer 5, 2026-11-16): ship them unmodified\n# (owner decision\n# L1); decided on 2026-11-16, decision of 2026-11-17',
        [
            '1: cited decision: Owner decision',
            '1: cited decision: legal answer 5',
            '2: cited decision: owner decision L1',
            '3: cited decision: decided on 2026-11-16',
            '3: cited decision: decision of 2026-11-17',
        ],
    ],
    [
        'the chunk size (decision 13), Decision Q12 and decisions 5; owner ruling, legal answers #4',
        [
            '1: cited decision: decision 13',
            '1: cited decision: Decision Q12',
            '1: cited decision: decisions 5',
            '1: cited decision: owner ruling',
            '1: cited decision: legal answers #4',
        ],
    ],
    [
        'a decision tree; the caller decides; decisions are logged; decided on the order\nwaits for a decision: 1 to 300 seconds; decision_1 = 0; the owner of a decision; the resource owner decides; a legal answer',
        [],
    ],
    ['<path d="M12 9v2m0 4h.01 M4 6h16 M4,12 S3 -1.5 2"/>', []],
];

const LOCK_FILES = new Set(['Cargo.lock', 'package-lock.json', 'uv.lock', 'poetry.lock']);
const UNTRACKED_DIRS = new Set(['.git', 'target', 'node_modules', 'dist', 'coverage', 'keys', '.venv', '__pycache__']);

/** Every tracked file of the repository at `root`, relative to it. Without git the disk is walked. */
function trackedFiles(root) {
    try {
        const listed = execFileSync('git', ['-C', root, 'ls-files', '-z'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024 });
        if (listed) return listed.split('\0').filter(Boolean);
    } catch {
        // Not a git checkout: fall through to the disk.
    }
    const out = [];
    const walk = (dir) => {
        for (const entry of readdirSync(dir)) {
            const full = join(dir, entry);
            if (statSync(full).isDirectory()) {
                if (!UNTRACKED_DIRS.has(entry)) walk(full);
            } else {
                out.push(relative(root, full).split('\\').join('/'));
            }
        }
    };
    walk(root);
    return out;
}

/**
 * The references to private records in the repository at `root`, as
 * `file:line: kind: cited text`, and the number of files read. `leftOut`
 * names tracked paths (a file, or a directory with a trailing slash) that
 * are not scanned. Lock files and files that are not text are never read.
 */
export function scanForPrivateReferences(root, leftOut) {
    const report = [];
    let read = 0;
    for (const name of trackedFiles(root).sort()) {
        const base = name.slice(name.lastIndexOf('/') + 1);
        if (LOCK_FILES.has(base) || name.startsWith('keys/')) continue;
        if (leftOut.some((l) => name === l || (l.endsWith('/') && name.startsWith(l)))) continue;
        const full = join(root, name);
        if (!existsSync(full)) continue;
        const bytes = readFileSync(full);
        if (bytes.includes(0)) continue;
        read += 1;
        for (const { line, kind, cited } of privateReferences(bytes.toString('utf8'))) report.push(`${name}:${line}: ${kind}: ${cited}`);
    }
    return { report, read };
}

/** Tracked files the private-reference scan does not read: this file spells out what the scan looks for. */
const NOT_SCANNED_FOR_REFERENCES = ['tests/names.test.mjs'];

describe('nothing cites a record the reader cannot open', () => {
    it('no tracked file cites an internal document, finding, plan step, decision or work item', () => {
        const { report, read } = scanForPrivateReferences(ROOT, NOT_SCANNED_FOR_REFERENCES);
        expect(read).toBeGreaterThan(35);
        const message = report.length
            ? `${report.length} references to private records (write the rule out, or delete):\n${report.join('\n')}`
            : '';
        expect(message).toBe('');
    });

    it.each(SCANNER_EXAMPLES)('the scan reads %j', (text, expected) => {
        expect(privateReferences(text).map((r) => `${r.line}: ${r.kind}: ${r.cited}`)).toEqual(expected);
    });

    it('every public standard on the list has a title', () => {
        for (const title of Object.values(PUBLIC_RFCS)) expect(title.length).toBeGreaterThan(8);
    });
});

describe('names', () => {
    const scanned = SCANNED.flatMap((p) => files(join(ROOT, p)));

    it('scans the whole package', () => {
        const names = scanned.map((f) => relative(ROOT, f));
        expect(names.length).toBeGreaterThan(35);
        expect(names).toEqual(
            expect.arrayContaining([
                'README.md',
                'package.json',
                'src/theme/branding.ts',
                'src/react/TenantBrandingProvider.tsx',
                'src/css/components.css',
                'scripts/generate.mjs',
            ]),
        );
    });

    it('nothing carries a retired name, a component name in another spelling, an internal document or a password', () => {
        const offenders = [];
        for (const file of scanned) {
            readFileSync(file, 'utf8')
                .split('\n')
                .forEach((line, i) => {
                    for (const what of offences(line)) offenders.push(`${relative(ROOT, file)}:${i + 1}: ${what}`);
                });
        }
        expect(offenders.join('\n')).toBe('');
    });

    it.each([
        ['e.g. `Brutor AI Gateway - Admin`', ["retired name 'AI Gateway'"]],
        ['the portal reads them from the core proxy', ["retired name 'core proxy'"]],
        ['ported from a standalone admin UI', ["retired name 'admin UI'"]],
        ['see RFC 0029 and ADR 0003', ["retired name 'RFC 0029'", "retired name 'ADR 0'"]],
        ['built in Sprint 12', ["retired name 'Sprint 1'"]],
        ['the admin console reads theme variants from the control plane', [
            "'admin console' is written 'Admin Console'",
            "'control plane' is written 'Control Plane'",
        ]],
        ['the user portal and the core gateway', [
            "'user portal' is written 'User Portal'",
            "'core gateway' is written 'Core Gateway'",
        ]],
        ['sign in with ' + 'Admin' + '123!', ['a written-out password']],
        ['Brutor Agent Control: the Control Plane, the Core Gateway, the Admin Console, the User Portal', []],
        ['RFC 7517 is a public standard; the portal offers three themes', []],
    ])('the scan reads %j', (line, expected) => {
        expect(offences(line)).toEqual(expected);
    });
});
