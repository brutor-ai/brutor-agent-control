# Commands

Generated from `brutor commands --json`, which prints the same tree as JSON: every command, its arguments and flags, the kind of the document it writes (`--json`) and the exit codes it can end with. Every command takes the global flags.

## Global flags

| Flag | Meaning |
|---|---|
| `--output FORMAT` | Output format: table (default), yaml, json, or jsonl [env: BRUTOR_OUTPUT] (one of: table, yaml, json, jsonl) |
| `--json` | Same as --output json |
| `--output-version VERSION` | Version of the output documents (default v1 = ai.brutor/cli/v1) (one of: v1, ai.brutor/cli/v1) |
| `--no-input` | Never prompt: input that is needed is an error naming the flag to pass [env: BRUTOR_NO_INPUT, CI] |
| `-q, --quiet` | No notes or progress on stderr (errors are still written) |
| `-v, --verbose` | Log requests and decisions on stderr, credentials redacted |
| `--color WHEN` | Colour on stderr: auto (default), always, or never [env: NO_COLOR] (one of: auto, always, never) |
| `--timeout DURATION` | Time budget of each server call, retries included (default 60s): 30s, 2m, 500ms |
| `--profile NAME` | The profile to use [env: BRUTOR_PROFILE] |
| `--control-plane URL` | The control plane's URL, instead of the profile's [env: BRUTOR_CONTROL_PLANE_URL] |
| `--gateway URL` | The gateway's URL, instead of the profile's [env: BRUTOR_GATEWAY_URL] |
| `--tenant TENANT` | The tenant (an Enterprise system administrator's choice; refused by a Community server) [env: BRUTOR_TENANT] |
| `--strict-version` | Fail with exit 12 when the server's version or API differs from this CLI's |

## brutor commands

Print the command tree: every command group, its subcommands, and the edition feature each needs

Usage: `brutor commands`

Writes: `CommandTree`.
Exit codes: 0, 1, 2, 130.

## brutor login

Sign in: the device flow in the browser, or a password, a token or a runtime key from stdin

Usage: `brutor login [URL] [FLAGS]`

- `URL`: The control plane's URL (a new profile needs one; same as --control-plane)

| Flag | Meaning |
|---|---|
| `--password-stdin` | Sign in a tenant administrator with the password read from stdin (a host without a browser); needs --username. A system administrator signs in with the device sign-in only |
| `--username NAME` | The administrator's user name, for --password-stdin |
| `--otp-stdin` | With --password-stdin: read the two-factor code from the line after the password |
| `--with-token` | Store a service-account token read from stdin (a long-lived operations host) |
| `--runtime-key-stdin` | Store the gateway's runtime key read from stdin (a resource group's API key) |
| `--read-only` | Ask for a session with the read-only permissions only; the profile becomes read-only |
| `--scope PERMISSION` | Ask for these permissions only (repeat, or separate with commas) (repeatable) |
| `--no-browser` | Do not open the browser: print the address and the code only |
| `--insecure-file-storage` | Keep the credential in a file only you can read instead of the OS keychain (warned on every use) |

Writes: `Login`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor logout

Sign out: end the session on the server and remove the stored credential

Usage: `brutor logout [FLAGS]`

| Flag | Meaning |
|---|---|
| `--runtime` | Also remove the stored runtime key (it is not revoked: it is the group's key) |

Writes: `Logout`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor whoami

Who the profile's credential is: principal, tenant, session, scope, servers and edition

Usage: `brutor whoami`

Writes: `Whoami`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor auth

Credential helpers for other tools: print a credential to a pipe, never to a terminal

### brutor auth admin-token

Print the profile's admin credential to a pipe (a read-only profile's is read-only)

Usage: `brutor auth admin-token`

Writes: `Credential`.
Exit codes: 0, 1, 2, 3, 4, 130.

### brutor auth runtime-key

Print the profile's runtime key to a pipe (for a tool's credential helper)

Usage: `brutor auth runtime-key [FLAGS]`

| Flag | Meaning |
|---|---|
| `--mcp-headers` | Print the HTTP headers an MCP client sends, as one JSON object ({"Authorization": "Bearer ..."}): Claude Code's headersHelper |

Writes: `Credential`.
Exit codes: 0, 1, 2, 3, 130.

## brutor profile

Profiles: named connections to a Brutor installation (no credential is ever shown)

### brutor profile list

List the profiles

Usage: `brutor profile list`

Writes: `ProfileList`.
Exit codes: 0, 1, 2, 130.

### brutor profile show

Show a profile (default: the one in use)

Usage: `brutor profile show [NAME]`

- `NAME`: The profile

Writes: `Profile`.
Exit codes: 0, 1, 2, 5, 130.

### brutor profile use

Make a profile the one used when none is named

Usage: `brutor profile use NAME`

- `NAME`: The profile

Writes: `Profile`.
Exit codes: 0, 1, 2, 5, 130.

### brutor profile set

Set a setting of the profile in use (--profile names another; created when new)

Usage: `brutor profile set KEY VALUE`

- `KEY`: control_plane, gateway, tenant, read_only, ca_file, services.<name>, or config_providers (comma-separated provider names)
- `VALUE`: 

Writes: `Profile`.
Exit codes: 0, 1, 2, 130.

### brutor profile unset

Remove a setting of the profile in use

Usage: `brutor profile unset KEY`

- `KEY`: control_plane, gateway, tenant, read_only, ca_file, services.<name>, or config_providers (comma-separated provider names)

Writes: `Profile`.
Exit codes: 0, 1, 2, 5, 130.

### brutor profile delete

Delete a profile: end its session, remove its credentials and its settings

Usage: `brutor profile delete NAME [FLAGS]`

- `NAME`: The profile

| Flag | Meaning |
|---|---|
| `--yes` | Do not ask for confirmation |

Writes: `ProfileDeleted`.
Exit codes: 0, 1, 2, 5, 130.

## brutor version

This CLI's version, and the servers' versions, editions and APIs compared with it

Usage: `brutor version`

Writes: `Version`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor doctor

Check the profile, the credential store, the servers, TLS, the sign-in and the versions

Usage: `brutor doctor`

Writes: `DoctorReport`.
Exit codes: 0, 1, 2, 9, 130.

## brutor approvals

Tool calls held for a person's decision: list, show and watch them; approve or reject one at a terminal

### brutor approvals list

Held tool calls, newest first (pending by default)

Usage: `brutor approvals list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--status STATUS` | Only those with this status (approved includes consumed; expired includes pending past the deadline) (one of: pending, approved, consumed, rejected, expired, all) |
| `--group GROUP` | Only the requests of this resource group |
| `--trace-root ID` | Only the requests one call raised (its trace root) |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `ApprovalList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor approvals show

One request: capability, server, requester, arguments, deadline, decision

Usage: `brutor approvals show APPROVAL_ID`

- `APPROVAL_ID`: The request's id (`brutor approvals list`)

Writes: `Approval`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor approvals watch

Stream each new pending request as it arrives (JSON Lines with --output jsonl); polls with backoff

Usage: `brutor approvals watch [FLAGS]`

| Flag | Meaning |
|---|---|
| `--group GROUP` | Only the requests of this resource group |
| `--interval SECONDS` | Seconds between polls (2 to 3600) |
| `--new-only` | Skip the requests already pending when watch starts |
| `--count N` | Stop after N requests (default: until interrupted) |

Writes: `PendingApproval`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor approvals approve

Approve a request: at a terminal only, with its confirmation code and, for a CLI session, a fresh code of your authenticator

Usage: `brutor approvals approve APPROVAL_ID [FLAGS]`

- `APPROVAL_ID`: The request's id (`brutor approvals list`)

| Flag | Meaning |
|---|---|
| `--note TEXT` | A note recorded with the decision (at most 1000 characters) |

Writes: `ApprovalDecision`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor approvals reject

Reject a request with its reason: at a terminal only, with its confirmation code and, for a CLI session, a fresh code of your authenticator

Usage: `brutor approvals reject APPROVAL_ID [FLAGS]`

- `APPROVAL_ID`: The request's id (`brutor approvals list`)

| Flag | Meaning |
|---|---|
| `--note TEXT` | Why the call is rejected (recorded with the decision; at most 1000 characters) (required) |

Writes: `ApprovalDecision`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor assurance

The release gate, the Assurance Report, snapshots and certificates of an AI System

### brutor assurance gate

The release gate: exit 0 when the AI System meets what the release requires, 9 when it does not

Usage: `brutor assurance gate SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id

| Flag | Meaning |
|---|---|
| `--require STATUS` | The weakest assurance status the release accepts (strongest first: assured, assured_with_exceptions, conditionally_assured) (one of: assured, assured_with_exceptions, conditionally_assured) (required) |
| `--period DURATION` | The report's period: hours or days, as 168h or 7d (1h to 365d) |
| `--max-open-drift N` | At most N unexplained drift findings open in the period |
| `--require-current-contract` | An approved contract must be in force and match the configuration that runs |
| `--snapshot` | Capture an immutable snapshot for the release record and decide over it (needs resourcegroup:update) |
| `--certificate FILE` | Write the snapshot's Assurance Certificate to FILE, passed or not (needs --snapshot) |

Writes: `GateResult`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 12, 130.

### brutor assurance report

The live Assurance Report, as the server builds it

Usage: `brutor assurance report SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id

| Flag | Meaning |
|---|---|
| `--period DURATION` | The report's period: hours or days, as 168h or 7d (1h to 365d) |

Writes: `AssuranceReport`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor assurance snapshot

Capture an immutable snapshot of the Assurance Report (needs resourcegroup:update)

Usage: `brutor assurance snapshot SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id

| Flag | Meaning |
|---|---|
| `--period DURATION` | The report's period: hours or days, as 168h or 7d (1h to 365d) |

Writes: `AssuranceSnapshot`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor assurance history

The AI System's assurance snapshots, newest first

Usage: `brutor assurance history SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `AssuranceSnapshotList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor assurance certificate

A snapshot as the portable Assurance Certificate (verifiable with sha256sum and any Ed25519 library)

Usage: `brutor assurance certificate SYSTEM SNAPSHOT_ID [FLAGS]`

- `SYSTEM`: The AI System's id
- `SNAPSHOT_ID`: The snapshot's id (`brutor assurance history`)

| Flag | Meaning |
|---|---|
| `-o, --output-file FILE` | Write the certificate to FILE (`-`: stdout, the certificate alone) |

Writes: `AssuranceCertificate`.
With --output-file FILE: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor evidence

Evidence bundles, the signing keys to pin, and offline verification

### brutor evidence records

The sealed action records, newest first

Usage: `brutor evidence records [FLAGS]`

| Flag | Meaning |
|---|---|
| `--system SYSTEM` | Only this AI System's |
| `--run ROOT_TASK_ID` | Only this run's |
| `--verdict VERDICT` | Only this verdict (executed, denied, ...) |
| `--kind KIND` | Only this kind (one of: decide, fyi) |
| `--surface SURFACE` | Only this surface (mcp, a2a, skill, llm, ...) |
| `--since TIME` | Records at or after (RFC 3339) |
| `--until TIME` | Records at or before (RFC 3339) |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `EvidenceRecordList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor evidence show

One sealed record with its body and Signed Statement, as the server keeps them

Usage: `brutor evidence show RECORD_ID`

- `RECORD_ID`: The record's id (`brutor evidence records`)

Writes: `EvidenceRecord`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor evidence proof

A record's RFC 6962 inclusion proof in the tenant log

Usage: `brutor evidence proof RECORD_ID [FLAGS]`

- `RECORD_ID`: The record's id (`brutor evidence records`)

| Flag | Meaning |
|---|---|
| `--tree-size N` | Prove against an earlier tree size (default: the log's current size) |

Writes: `EvidenceRecordProof`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor evidence bundle

Build an evidence bundle (ai.brutor/evidence-bundle/v1) through the core and write it to a file

Usage: `brutor evidence bundle [FLAGS]`

| Flag | Meaning |
|---|---|
| `--system SYSTEM` | Every record of this AI System between --from and --to |
| `--from TIME` | The window's start (RFC 3339) |
| `--to TIME` | The window's end (RFC 3339) |
| `--run ROOT_TASK_ID` | Every record of one run |
| `--record RECORD_ID` | These records (repeatable) (repeatable) |
| `--audience AUDIENCE` | Seal a disclosure record naming who receives the bundle (stored as a digest) |
| `--framework FRAMEWORK` | The compliance framework the bundle is for |
| `--closure-depth N` | How many levels of parent records to include (default: the server's, 1) |
| `-o, --output-file FILE` | Write the bundle to FILE (`-`: stdout, the bundle alone) (required) |

Writes: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor evidence keys

The evidence signing keys, active and retired with their windows; with -o, a keys file an auditor pins for --offline

Usage: `brutor evidence keys [FLAGS]`

| Flag | Meaning |
|---|---|
| `-o, --output-file FILE` | Write every key as a keys document to FILE (`-`: stdout) |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `EvidenceKeyList`.
With --output-file FILE: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor evidence verify

Verify an evidence bundle: exit 0 when it verifies, 9 when it does not

Usage: `brutor evidence verify FILE [FLAGS]`

- `FILE`: The bundle (as `brutor evidence bundle` wrote it)

| Flag | Meaning |
|---|---|
| `--offline` | Verify here, with no network, against the keys you pin (--keys, --key) |
| `--keys FILE` | A keys document to trust (`brutor evidence keys -o`; repeatable) (repeatable) |
| `--key HEX` | A key to trust, in hex (repeatable) (repeatable) |
| `--expected-digest HEX` | The digest the producer sealed, from a channel you trust |
| `--witness-key HEX` | A witness key whose receipts to check (repeatable) (repeatable) |
| `--tsa-pin PEM-FILE|HEX` | A timestamp authority certificate to trust: a PEM file or the SHA-256 of its DER (repeatable) (repeatable) |

Writes: `EvidenceVerification`.
Exit codes: 0, 1, 2, 3, 4, 5, 7, 9, 11, 12, 130.

## brutor reports

Compliance Evidence Reports and their evidence bundles

### brutor reports list

The Evidence Reports, newest first

Usage: `brutor reports list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--framework FRAMEWORK` | Only this framework's |
| `--system SYSTEM` | Only this AI System's |
| `--cadence CADENCE` | Only this cadence's (monthly, quarterly, ...) |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `EvidenceReportList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor reports generate

Generate an Evidence Report now (the same period again returns the report it already has)

Usage: `brutor reports generate [FLAGS]`

| Flag | Meaning |
|---|---|
| `--framework FRAMEWORK` | The framework (required) |
| `--system SYSTEM` | One AI System (default: the tenant) |
| `--cadence CADENCE` | The cadence (default: the server's) |
| `--period-start DATE` | The period's first day (default: the current period) |
| `--force` | Regenerate a report the period already has |

Writes: `EvidenceReportGeneration`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor reports show

One Evidence Report with its rows

Usage: `brutor reports show REPORT_ID`

- `REPORT_ID`: The report's id (`brutor reports list`)

Writes: `EvidenceReport`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor reports bundle

Write a report's evidence bundle to a file (verify it with `brutor evidence verify`)

Usage: `brutor reports bundle REPORT_ID [FLAGS]`

- `REPORT_ID`: The report's id (`brutor reports list`)

| Flag | Meaning |
|---|---|
| `-o, --output-file FILE` | Write the bundle to FILE (`-`: stdout, the bundle alone) (required) |

Writes: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor skills

Agent Skills: author, validate, import, export, publish, and choose the version callers get

### brutor skills init

Write a new skill directory: a SKILL.md with the specification's fields and a brutor.skill.yaml

Usage: `brutor skills init NAME [FLAGS]`

- `NAME`: The skill's name, which is also its directory's (lower-case letters, digits and hyphens)

| Flag | Meaning |
|---|---|
| `--dir DIR` | Create it in DIR (default: the current directory) |
| `--description TEXT` | What the skill does and when to use it, one line (default: a placeholder to replace) |
| `--skill-version X.Y.Z` | The first version |

Writes: `SkillScaffold`.
Exit codes: 0, 1, 2, 130.

### brutor skills validate

Check skills against the Agent Skills format: the safe-archive checks here, then the server's dry run (nothing is stored)

Usage: `brutor skills validate PATHS...`

- `PATHS`: Skill directories (packed as the import packs them) or zips

Writes: `SkillConformance`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills import

Import skills as new draft versions (not enabled, in no group, until published)

Usage: `brutor skills import PATHS...`

- `PATHS`: Skill directories (packed) or zips; a zip may hold one skill per top-level folder

Writes: `SkillImport`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills export

Write a version as a portable zip: SKILL.md, its files, and brutor.skill.yaml with its bundle digest

Usage: `brutor skills export VERSION [FLAGS]`

- `VERSION`: The version (default: the active version, else the highest)

| Flag | Meaning |
|---|---|
| `-o, --output-file FILE` | Write the zip to FILE (default: NAME-VERSION.zip; `-`: stdout, the zip alone) |

Writes: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills publish

Publish a version through admission (a draft is validated in the same step); its content is then fixed

Usage: `brutor skills publish VERSION`

- `VERSION`: The version to publish

Writes: `AgentSkill`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills versions

Every version of a skill name, its active version and its pins; without a name, every skill version

Usage: `brutor skills versions [NAME] [FLAGS]`

- `NAME`: The skill name

| Flag | Meaning |
|---|---|
| `--status STATUS` | Without a name: only versions of this status (draft, validated, published, deprecated, archived, revoked) |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `SkillVersions`.
Without NAME (a page of every skill's versions): `AgentSkillList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills activate

Select the version the tenant's groups reach by this name (an older one is a rollback), or clear the selection

Usage: `brutor skills activate VERSION [FLAGS]`

- `VERSION`: The published version; with --clear, the name alone

| Flag | Meaning |
|---|---|
| `--reason TEXT` | Why, recorded with the selection |
| `--clear` | Clear the selection: groups reach the highest published version assigned to them |

Writes: `SkillSelection`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills pin

Pin a group to a version of a name (it must be published and assigned to the group), or remove the pin

Usage: `brutor skills pin VERSION [FLAGS]`

- `VERSION`: The version; with --remove, the name alone

| Flag | Meaning |
|---|---|
| `--group GROUP` | The resource group's id (required) |
| `--remove` | Remove the group's pin on the name |

Writes: `SkillPin`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills scan

Queue a scan of a version's exact content by each scanner (exit 10 while any is pending)

Usage: `brutor skills scan VERSION [FLAGS]`

- `VERSION`: The version to scan (not a draft)

| Flag | Meaning |
|---|---|
| `--scanner ID` | Only this scanner (repeatable; default: every one) (repeatable) |
| `--wait` | Wait until no scan is queued or running |
| `--wait-timeout SECONDS` | With --wait: give up after SECONDS (exit 10) |

Writes: `SkillScan`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 130.

### brutor skills scans

A version's scan evidence, newest first: scanner, status, highest severity, findings

Usage: `brutor skills scans VERSION [FLAGS]`

- `VERSION`: The version

| Flag | Meaning |
|---|---|
| `--current` | Only scans of the version's current content hash |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `SkillScanList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills distribution

Show, or switch on or off, a version's standard distribution to the callers who may use it

Usage: `brutor skills distribution VERSION [SWITCH]`

- `VERSION`: The version
- `SWITCH`: Switch it (default: show it)

Writes: `SkillDistribution`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor skills available

The skills your runtime key may install: what the gateway's standard distribution serves it

Usage: `brutor skills available`

Writes: `AvailableSkillList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 11, 12, 130.

### brutor skills check

Compare the skills on this computer with the approved versions (reads only; exit 9 when one is not approved)

Usage: `brutor skills check [FLAGS]`

| Flag | Meaning |
|---|---|
| `--tool TOOL` | Only the directories this tool reads (repeatable; default: every tool's) (one of: claude-code, codex, cursor, vscode, gemini, agents) (repeatable) |
| `--dir DIR` | Look in DIR, a directory of skills or one skill (repeatable; without --tool, only there) (repeatable) |

Writes: `SkillCheck`.
Exit codes: 0, 1, 2, 3, 4, 7, 9, 11, 12, 13, 130.

### brutor skills install

Install a skill into a local tool's skills directory, as the gateway serves it to your runtime key

Usage: `brutor skills install NAME [FLAGS]`

- `NAME`: The skill's name

| Flag | Meaning |
|---|---|
| `--tool TOOL` | The tool whose skills directory to write: claude-code (~/.claude/skills, default), vscode (~/.copilot/skills), or codex, cursor, gemini, agents (~/.agents/skills, which all four read) (one of: claude-code, codex, cursor, vscode, gemini, agents) |
| `--dir DIR` | Write into DIR/<name> instead of a tool's skills directory |

Writes: `SkillInstall`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 11, 12, 130.

### brutor skills update

Install again each skill installed here whose served content changed (a new active version)

Usage: `brutor skills update [NAME...]`

- `NAME`: Only these skills (default: every one installed)

Writes: `SkillUpdate`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 11, 12, 130.

### brutor skills uninstall

Remove a skill `brutor skills install` wrote

Usage: `brutor skills uninstall NAME [FLAGS]`

- `NAME`: The skill's name

| Flag | Meaning |
|---|---|
| `--tool TOOL` | The tool whose skills directory to write: claude-code (~/.claude/skills, default), vscode (~/.copilot/skills), or codex, cursor, gemini, agents (~/.agents/skills, which all four read) (one of: claude-code, codex, cursor, vscode, gemini, agents) |
| `--dir DIR` | Write into DIR/<name> instead of a tool's skills directory |

Writes: `SkillUninstall`.
Exit codes: 0, 1, 2, 5, 130.

## brutor models

Models: the ones configured (list, show, probe) and the ones your runtime key may call

### brutor models list

The models configured on the control plane, newest first: name, provider, mode, enabled

Usage: `brutor models list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--provider PROVIDER` | Only this provider's (`openai`, `anthropic`, ...) |
| `--mode MODE` | Only this mode's (`chat`, `embedding`, ...) |
| `--enabled` | Only enabled models |
| `--disabled` | Only disabled models |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `ModelList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor models show

One configured model (credentials are never shown)

Usage: `brutor models show MODEL [FLAGS]`

- `MODEL`: The model's id or its exact name (`brutor models list`)

| Flag | Meaning |
|---|---|
| `--groups` | Include the resource groups it is assigned to |

Writes: `Model`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor models probe

Probe a model's health now (one call to its provider) and record the result: exit 0 when it is healthy, 9 when it is not

Usage: `brutor models probe MODEL`

- `MODEL`: The model's id or its exact name (`brutor models list`)

Writes: `ModelProbe`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 12, 130.

### brutor models available

The models the profile's runtime key may call through the gateway (GET /v1/proxy/llm/models)

Usage: `brutor models available [FLAGS]`

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `AvailableModelList`.
Exit codes: 0, 1, 2, 3, 4, 5, 11, 12, 130.

## brutor mcp

MCP servers: the ones configured (list, show, refresh), the ones your runtime key may use, and connecting a local tool to one

### brutor mcp list

The MCP servers configured on the control plane, newest first: name, URL, enabled, health

Usage: `brutor mcp list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `McpServerList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor mcp show

One configured MCP server (its token is never shown)

Usage: `brutor mcp show SERVER`

- `SERVER`: The server's id or its exact name (`brutor mcp list`)

Writes: `McpServer`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor mcp refresh

Discover a server's tools, resources and prompts again, with the prompt-injection scan and drift check

Usage: `brutor mcp refresh SERVER [FLAGS]`

- `SERVER`: The server's id or its exact name (`brutor mcp list`)

| Flag | Meaning |
|---|---|
| `--accept-metadata SHA256` | Accept the findings of exactly this metadata (the hash a `tool_metadata_injection` refusal names) |
| `--reason TEXT` | Why the findings are accepted (recorded and audited) |

Writes: `McpRefresh`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor mcp available

The MCP servers the profile's runtime key may use: URL, kind, capability counts (GET /v1/proxy/mcp)

Usage: `brutor mcp available [FLAGS]`

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `AvailableMcpServerList`.
Exit codes: 0, 1, 2, 3, 4, 5, 11, 12, 130.

### brutor mcp connect

Write one MCP server into local AI tools' configuration (the key stays out of the files)

Usage: `brutor mcp connect NAME [FLAGS]`

- `NAME`: The server's name, id, or entry name (`brutor-<name>`), as `brutor mcp available` lists it

| Flag | Meaning |
|---|---|
| `--tool TOOL` | The tool to configure (repeatable; default: the tools found on this machine) (one of: claude-code, codex, cursor, vscode, gemini, all) (repeatable) |
| `--dry-run` | Write nothing: show each file's diff |
| `-y, --yes` | Make the changes without asking (needed when not at a terminal) |
| `--replace` | Replace a member that holds a value setup did not write (default: leave the file and report the conflict, exit 6) |

Writes: `SetupResult`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 11, 12, 130.

## brutor keys

Runtime API keys of a resource group: list, create (shown once), rotate, disable, enable, revoke

### brutor keys list

A resource group's API keys, newest first: id, name, prefix, state (never a secret)

Usage: `brutor keys list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--group GROUP` | The resource group: its id or its exact name (required) |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `ApiKeyList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor keys create

Create an API key; its secret is shown once (a terminal, or `--output json` to a pipe), or kept in the keychain with --for-me

Usage: `brutor keys create [FLAGS]`

| Flag | Meaning |
|---|---|
| `--group GROUP` | The resource group: its id or its exact name (required) |
| `--name NAME` | The key's name (default with --for-me: `brutor-cli on HOST (PROFILE)`) |
| `--description TEXT` | What the key is for |
| `--allowed-cidr CIDR` | A network the key may be used from (repeatable; `10.1.2.0/24`) (repeatable) |
| `--agent AGENT` | Bind the key to an agent identity (calls are attributed to it) |
| `--disabled` | Create it disabled (`brutor keys enable` later) |
| `--for-me` | Keep the key as this profile's runtime key in the OS keychain; it is never printed |
| `--expires-at TIME` | When the key stops working (ISO 8601, `2027-01-31T00:00:00Z`) |
| `--expires-in PERIOD` | The key stops working after PERIOD (`720h`, `30d`) |

Writes: `ApiKeyCreated`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor keys rotate

Issue a successor key (shown once, as `create` shows it); the old one keeps working for the overlap, then stops

Usage: `brutor keys rotate KEY_ID [FLAGS]`

- `KEY_ID`: The key's id (`brutor keys list --group G`)

| Flag | Meaning |
|---|---|
| `--overlap-hours HOURS` | How long the old key keeps working (default: the server's) |
| `--expires-at TIME` | When the key stops working (ISO 8601, `2027-01-31T00:00:00Z`) |
| `--expires-in PERIOD` | The key stops working after PERIOD (`720h`, `30d`) |

Writes: `ApiKeyCreated`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor keys disable

Disable a key (it is refused until enabled)

Usage: `brutor keys disable KEY_ID`

- `KEY_ID`: The key's id (`brutor keys list --group G`)

Writes: `ApiKeyChange`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor keys enable

Enable a disabled key

Usage: `brutor keys enable KEY_ID`

- `KEY_ID`: The key's id (`brutor keys list --group G`)

Writes: `ApiKeyChange`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor keys revoke

Revoke a key for good (asks for confirmation; `--yes` when not at a terminal)

Usage: `brutor keys revoke KEY_ID [FLAGS]`

- `KEY_ID`: The key's id (`brutor keys list --group G`)

| Flag | Meaning |
|---|---|
| `--reason TEXT` | Why, recorded with the revocation |
| `--yes` | Do not ask |

Writes: `ApiKeyChange`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor service-accounts

Service accounts for CI and automation: least-privilege permissions (from a saved plan), tokens shown once

### brutor service-accounts list

The service accounts: name, whether active, permissions, last use

Usage: `brutor service-accounts list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `ServiceAccountList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor service-accounts show

A service account and its tokens (never their secrets)

Usage: `brutor service-accounts show ACCOUNT`

- `ACCOUNT`: The service account: its id or its exact name

Writes: `ServiceAccount`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor service-accounts create

Create a service account with exactly the permissions given, or those a saved plan needs

Usage: `brutor service-accounts create NAME [FLAGS]`

- `NAME`: Its name

| Flag | Meaning |
|---|---|
| `--description TEXT` | What it is for |
| `--permission PERMISSION` | A permission (repeatable): the whole set (repeatable) |
| `--from-plan PLAN` | Exactly the permissions a saved plan needs (`brutor diff --save-plan PLAN`), and no more |
| `--dry-run` | With --from-plan: show the proposed permissions, change nothing |

Writes: `ServiceAccount`.
With --dry-run and --from-plan: `ServiceAccountProposal`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor service-accounts update

Change a service account: its permissions (the whole set), description, or whether it may sign in

Usage: `brutor service-accounts update ACCOUNT [FLAGS]`

- `ACCOUNT`: The service account: its id or its exact name

| Flag | Meaning |
|---|---|
| `--description TEXT` | What it is for |
| `--disable` | Its tokens stop working until enabled |
| `--enable` | Its tokens work again |
| `--permission PERMISSION` | A permission (repeatable): the whole set (repeatable) |
| `--from-plan PLAN` | Exactly the permissions a saved plan needs (`brutor diff --save-plan PLAN`), and no more |
| `--dry-run` | With --from-plan: show the proposed permissions, change nothing |

Writes: `ServiceAccount`.
With --dry-run and --from-plan: `ServiceAccountProposal`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor service-accounts delete

Delete a service account and its tokens (asks for confirmation; `--yes` when not at a terminal)

Usage: `brutor service-accounts delete ACCOUNT [FLAGS]`

- `ACCOUNT`: The service account: its id or its exact name

| Flag | Meaning |
|---|---|
| `--yes` | Do not ask |

Writes: `ServiceAccountDeleted`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor service-accounts token issue

Issue a token (`bsa_…`), shown once (a terminal, or `--output json` to a pipe); optionally narrower than its account

Usage: `brutor service-accounts token issue ACCOUNT [FLAGS]`

- `ACCOUNT`: The service account: its id or its exact name

| Flag | Meaning |
|---|---|
| `--name NAME` | The token's name (where it is used: `github-release`) (required) |
| `--expires-in-days DAYS` | Days until it expires (default and ceiling: the server's) |
| `--permission PERMISSION` | A permission (repeatable): the whole set (repeatable) |
| `--from-plan PLAN` | Exactly the permissions a saved plan needs (`brutor diff --save-plan PLAN`), and no more |
| `--dry-run` | With --from-plan: show the proposed permissions, change nothing |

Writes: `ServiceAccountToken`.
With --dry-run and --from-plan: `ServiceAccountProposal`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor service-accounts token revoke

Revoke a token (asks for confirmation; `--yes` when not at a terminal)

Usage: `brutor service-accounts token revoke ACCOUNT TOKEN_ID [FLAGS]`

- `ACCOUNT`: The service account: its id or its exact name
- `TOKEN_ID`: The token's id (`brutor service-accounts show`)

| Flag | Meaning |
|---|---|
| `--yes` | Do not ask |

Writes: `ServiceAccountTokenRevoked`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor audit

The administrators' audit trail: list, export to a file, count by column; filter by channel and client

### brutor audit list

The audit trail, newest first: time, channel, client, action, resource, outcome

Usage: `brutor audit list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |
| `--channel CHANNEL` | Only rows of this channel (repeatable; verified by the server) (one of: console, cli, api_token, service_account, system, unrecorded) (repeatable) |
| `--client LABEL` | Only rows of this client label, exactly (repeatable; self-reported: `brutor-cli/0.12.0; agent=claude-code`) (repeatable) |
| `--admin ADMIN` | Only rows of this administrator's id (repeatable) (repeatable) |
| `--action ACTION` | Only rows of this action, exactly (repeatable) (repeatable) |
| `--resource-type TYPE` | Only rows about this resource type (repeatable) (repeatable) |
| `--ip ADDRESS` | Only rows from this IP address (repeatable) (repeatable) |
| `--method METHOD` | Only rows of this HTTP method (repeatable) (repeatable) |
| `--succeeded` | Only actions that succeeded |
| `--failed` | Only actions that failed |
| `--since PERIOD` | Only the last PERIOD (`24h`, `7d`) |
| `--from TIME` | Only rows at or after TIME (ISO 8601) |
| `--to TIME` | Only rows at or before TIME (ISO 8601) |
| `--query TEXT` | Free text over action, resource, IP address, path and client |

Writes: `AuditLogList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor audit export

Write the filtered trail to a file: CSV or JSON Lines, with the server's metadata header (at most 50,000 rows)

Usage: `brutor audit export [FLAGS]`

| Flag | Meaning |
|---|---|
| `--format FORMAT` | The file's format (one of: csv, jsonl) |
| `-o, --output-file FILE` | Write the file to FILE (`-`: stdout, the file alone) (required) |
| `--channel CHANNEL` | Only rows of this channel (repeatable; verified by the server) (one of: console, cli, api_token, service_account, system, unrecorded) (repeatable) |
| `--client LABEL` | Only rows of this client label, exactly (repeatable; self-reported: `brutor-cli/0.12.0; agent=claude-code`) (repeatable) |
| `--admin ADMIN` | Only rows of this administrator's id (repeatable) (repeatable) |
| `--action ACTION` | Only rows of this action, exactly (repeatable) (repeatable) |
| `--resource-type TYPE` | Only rows about this resource type (repeatable) (repeatable) |
| `--ip ADDRESS` | Only rows from this IP address (repeatable) (repeatable) |
| `--method METHOD` | Only rows of this HTTP method (repeatable) (repeatable) |
| `--succeeded` | Only actions that succeeded |
| `--failed` | Only actions that failed |
| `--since PERIOD` | Only the last PERIOD (`24h`, `7d`) |
| `--from TIME` | Only rows at or after TIME (ISO 8601) |
| `--to TIME` | Only rows at or before TIME (ISO 8601) |
| `--query TEXT` | Free text over action, resource, IP address, path and client |

Writes: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor audit facets

The most frequent values of each column among the filtered rows, with their counts

Usage: `brutor audit facets [FLAGS]`

| Flag | Meaning |
|---|---|
| `--field COLUMN` | Only this column (repeatable; default: every one) (one of: admin_id, action, resource_type, success, ip_address, request_method, channel, client) (repeatable) |
| `--top N` | At most N values per column (default: the server's, 50) |
| `--channel CHANNEL` | Only rows of this channel (repeatable; verified by the server) (one of: console, cli, api_token, service_account, system, unrecorded) (repeatable) |
| `--client LABEL` | Only rows of this client label, exactly (repeatable; self-reported: `brutor-cli/0.12.0; agent=claude-code`) (repeatable) |
| `--admin ADMIN` | Only rows of this administrator's id (repeatable) (repeatable) |
| `--action ACTION` | Only rows of this action, exactly (repeatable) (repeatable) |
| `--resource-type TYPE` | Only rows about this resource type (repeatable) (repeatable) |
| `--ip ADDRESS` | Only rows from this IP address (repeatable) (repeatable) |
| `--method METHOD` | Only rows of this HTTP method (repeatable) (repeatable) |
| `--succeeded` | Only actions that succeeded |
| `--failed` | Only actions that failed |
| `--since PERIOD` | Only the last PERIOD (`24h`, `7d`) |
| `--from TIME` | Only rows at or after TIME (ISO 8601) |
| `--to TIME` | Only rows at or before TIME (ISO 8601) |
| `--query TEXT` | Free text over action, resource, IP address, path and client |

Writes: `AuditFacets`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor setup

Point local AI tools (Claude Code, Codex, Cursor, VS Code, Gemini CLI) at the gateway, keeping the key out of their files; or install the brutor-cli Agent Skill for coding agents

Usage: `brutor setup [FLAGS]`

| Flag | Meaning |
|---|---|
| `--tool TOOL` | The tool to configure (repeatable; `all`; default: the tools found on this machine; `agents`, the shared ~/.agents/skills, with --agent-skill only) (one of: claude-code, codex, cursor, vscode, gemini, agents, all) (repeatable) |
| `--agent-skill` | Install the brutor-cli Agent Skill into each coding agent's skills directory, and create the read-only profile it tells the agent to use (no server, no key); with --undo, remove the skill |
| `--agent-profile NAME` | With --agent-skill: the read-only profile to create for the agent (default: agent), copied from the profile in use |
| `--undo` | Put back what setup changed: a file nothing changed since byte for byte, else only setup's members |
| `--dry-run` | Write nothing: show each file's diff |
| `-y, --yes` | Make the changes without asking (needed when not at a terminal) |
| `--replace` | Replace a member that holds a value setup did not write (default: leave the file and report the conflict, exit 6) |

Writes: `SetupResult`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 11, 12, 130.

## brutor validate

Check configuration files without applying them: syntax, kinds, the server's JSON Schemas (this CLI's own offline), secrets, labels, skill directories

Usage: `brutor validate [FLAGS]`

| Flag | Meaning |
|---|---|
| `-f, --filename PATH` | Configuration files or directories (`-` reads standard input), repeatable (required) (repeatable) |
| `--offline` | Do not ask the server for its schemas: use the profile's cached ones, else this CLI's own |

Writes: `ConfigValidation`.
Exit codes: 0, 1, 2, 12, 130.

## brutor diff

Plan configuration files against the live configuration and show what an apply would change

Usage: `brutor diff [FLAGS]`

| Flag | Meaning |
|---|---|
| `-f, --filename PATH` | Configuration files or directories (`-` reads standard input), repeatable (required) (repeatable) |
| `--stack STACK` | The stack, when neither a document's metadata.stack nor a Stack document names it |
| `--prune` | Delete the resources the stack owns that the documents no longer name (default: the Stack document's spec.prune, else keep them) |
| `--adopt` | Take over resources of the same name that no stack owns (otherwise the apply refuses them) |
| `--mint-contracts` | After the commit, mint a draft contract for each AI System whose resolved configuration changed |
| `--exit-code` | Exit 8 when the plan has changes (0: none) |
| `--save-plan FILE` | Save the plan to FILE for `brutor apply --plan FILE` (valid for an hour; it holds no secret) |

Writes: `Plan`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 130.

## brutor apply

Apply configuration files (or a saved plan): Agent Control first, then each provider, each in one transaction

Usage: `brutor apply [FLAGS]`

| Flag | Meaning |
|---|---|
| `-f, --filename PATH` | Configuration files or directories (`-` reads standard input), repeatable (repeatable) |
| `--stack STACK` | The stack, when neither a document's metadata.stack nor a Stack document names it |
| `--prune` | Delete the resources the stack owns that the documents no longer name (default: the Stack document's spec.prune, else keep them) |
| `--adopt` | Take over resources of the same name that no stack owns (otherwise the apply refuses them) |
| `--mint-contracts` | After the commit, mint a draft contract for each AI System whose resolved configuration changed |
| `--plan FILE` | Apply a saved plan (`diff --save-plan`): refused when anything it was made against changed |
| `--yes` | Do not ask for confirmation (needed when brutor cannot ask and the plan deletes or adopts) |
| `--confirm STACK` | The stack's name, typed: the confirmation a provider asks for when the apply changes a prod-class environment (needed when brutor cannot ask; --yes never gives it) |
| `--dry-run` | Plan only: the same as `brutor diff` |
| `--wait` | Wait for the follow-ups the apply leaves waiting (skill scans and publication), applying again when admission clears; exit 10 on timeout |
| `--wait-timeout SECONDS` | With --wait: give up after SECONDS |

Writes: `ApplyResult`.
With --dry-run: `Plan`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 130.

## brutor export

Export the live configuration as documents, or as files with skill directories (`-o DIR`)

Usage: `brutor export [FLAGS]`

| Flag | Meaning |
|---|---|
| `--kind KIND` | Only this kind (repeatable; an Agent Control kind or a provider's) (repeatable) |
| `--stack STACK` | Only the resources this stack owns |
| `--name NAME` | Only the resources of this name |
| `--full` | Every field, defaults included |
| `--generated WHICH` | Documents a tool generated (ai.brutor/generated-by): all, only them, or none of them (one of: all, only, exclude) |
| `-o, --output-dir DIR|-` | Write one file per document under DIR (with each skill's directory), or `-`: the documents alone as YAML on stdout |

Writes: `ConfigExport`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor get

Show the configuration documents of a kind, or one of them

Usage: `brutor get KIND [NAME] [FLAGS]`

- `KIND`: The kind (Guardrail, AISystem, ..., or a provider's)
- `NAME`: One resource of the kind

| Flag | Meaning |
|---|---|
| `--full` | Every field, defaults included |

Writes: `ConfigDocumentList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor delete

Delete one resource a stack owns (an apply that prunes it alone)

Usage: `brutor delete KIND NAME [FLAGS]`

- `KIND`: The kind
- `NAME`: The resource's name

| Flag | Meaning |
|---|---|
| `--stack STACK` | The stack that owns it (default: the one that does) |
| `--yes` | Do not ask for confirmation (needed when brutor cannot ask) |
| `--confirm STACK` | The stack's name, typed: the confirmation a provider asks for when the apply changes a prod-class environment (needed when brutor cannot ask; --yes never gives it) |

Writes: `ApplyResult`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 130.

## brutor stacks

The configuration stacks: each one's Stack document and what it owns; release one (gives up ownership and deletes its Stack document, no resource)

### brutor stacks list

The stacks and what each owns

Usage: `brutor stacks list`

Writes: `ConfigStackList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor stacks show

One stack: each resource it owns

Usage: `brutor stacks show STACK`

- `STACK`: 

Writes: `ConfigStack`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor stacks release

Give up a stack's ownership of everything it owns and delete its Stack document; no resource is deleted

Usage: `brutor stacks release STACK [FLAGS]`

- `STACK`: 

| Flag | Meaning |
|---|---|
| `--yes` | Do not ask for confirmation (needed when brutor cannot ask) |

Writes: `ConfigStackReleased`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor systems

AI Systems: list and show them, their health, the lifecycle and its gate, gate exceptions and documentation

### brutor systems list

The AI Systems, with their stage, risk tier, owner and health

Usage: `brutor systems list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--stage STAGE` | Only AI Systems at this lifecycle stage (one of: proposed, approved, active, deprecated, retired) |
| `--risk-tier TIER` | Only AI Systems of this EU AI Act risk tier (minimal, limited, high, prohibited) |
| `--owner OWNER` | Only AI Systems with this owner |
| `--kind KIND` | Only AI Systems of this kind (agent, assistant, workflow, ...) |
| `--undocumented` | Only AI Systems with governance gaps in their documentation |
| `--include-inactive` | Include deactivated AI Systems |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `AiSystemList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor systems show

One AI System, as the server describes it

Usage: `brutor systems show SYSTEM`

- `SYSTEM`: The AI System's id (`brutor systems list`)

Writes: `AiSystem`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor systems health

The AI System's health score, its components and the reasons behind it

Usage: `brutor systems health SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)

| Flag | Meaning |
|---|---|
| `--refresh` | Compute it now instead of reading the last computed score |

Writes: `AiSystemHealth`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor systems lifecycle

The lifecycle: what each move requires and what is missing; with --to, move (or with --check, ask the gate)

Usage: `brutor systems lifecycle SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)

| Flag | Meaning |
|---|---|
| `--to STAGE` | Move the AI System to STAGE through the lifecycle gate (needs resourcegroup:update) (one of: proposed, approved, active, deprecated, retired) |
| `--check` | Ask the gate about the move without making it: exit 0 when it would be made, 9 when not |
| `--approved-by NAME` | The accountable approver, when it is not you (recorded beside you as the recorder) |
| `--successor SYSTEM` | The AI System that takes over (a move to deprecated or retired) |
| `--no-successor` | State that no AI System takes over |

Writes: `Lifecycle`.
With --to: `LifecycleTransition`.
With --to and --check: `LifecycleCheck`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 12, 130.

### brutor systems gate-exceptions list

The AI System's gate exceptions, active and past

Usage: `brutor systems gate-exceptions list SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `GateExceptionList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor systems gate-exceptions grant

Grant an exception: a requirement held at a lower level, with a reason, until a time (needs identity_policy:manage)

Usage: `brutor systems gate-exceptions grant SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)

| Flag | Meaning |
|---|---|
| `--requirement REQUIREMENT` | The requirement the exception lowers (one of: workload_identity_enforced) (required) |
| `--level LEVEL` | The level the requirement is held to instead (one of: bound_key) (required) |
| `--justification TEXT` | Why: recorded with the exception and every transition it lets through (required) |
| `--expires TIME` | When the exception lapses, RFC 3339 (2027-01-31T00:00:00Z) (required) |

Writes: `GateException`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor systems gate-exceptions revoke

Revoke an exception before it lapses (needs identity_policy:manage)

Usage: `brutor systems gate-exceptions revoke SYSTEM EXCEPTION`

- `SYSTEM`: The AI System's id (`brutor systems list`)
- `EXCEPTION`: The exception's id (`brutor systems gate-exceptions list`)

Writes: `GateExceptionRevoked`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor systems documentation

The AI System's compliance documentation skeleton for a framework, sealed as evidence (needs compliance:read)

Usage: `brutor systems documentation SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)

| Flag | Meaning |
|---|---|
| `--framework FRAMEWORK` | The framework's id (eu-ai-act, iso-42001, nist-ai-rmf, ...) (required) |
| `-o, --output-file FILE` | Write the document to FILE as the server sent it (`-`: stdout, the document alone) |

Writes: `Documentation`.
With --output-file FILE: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor contracts

AI System contracts: list, show, diff and export versions; mint a draft; approve, reject or promote one (a person at a terminal)

### brutor contracts list

The AI System's contract versions, newest first

Usage: `brutor contracts list SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `ContractList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor contracts show

One contract version with the closure it pins (default: the one in force)

Usage: `brutor contracts show SYSTEM [VERSION]`

- `SYSTEM`: The AI System's id (`brutor systems list`)
- `VERSION`: The contract version (default: the one in force)

Writes: `Contract`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor contracts diff

What the version changed from the one before it: widened, narrowed, changed

Usage: `brutor contracts diff SYSTEM VERSION`

- `SYSTEM`: The AI System's id (`brutor systems list`)
- `VERSION`: The contract version (`brutor contracts list SYSTEM`)

Writes: `ContractDiff`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor contracts export

The version as the portable contract document, byte for byte as the server built it (its hash verifies)

Usage: `brutor contracts export SYSTEM VERSION [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)
- `VERSION`: The contract version (`brutor contracts list SYSTEM`)

| Flag | Meaning |
|---|---|
| `-o, --output-file FILE` | Write the document to FILE (`-`: stdout, the document alone) |

Writes: `ContractDocument`.
With --output-file FILE: `ExportedFile`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor contracts mint

Mint a draft from the AI System's configuration as it resolves now (needs resourcegroup:update)

Usage: `brutor contracts mint SYSTEM [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)

| Flag | Meaning |
|---|---|
| `--force` | Mint even when the configuration matches the latest version (a re-attestation: an empty diff) |

Writes: `ContractMinted`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor contracts approve

Approve a draft: a person at a terminal, a typed confirmation, step-up; never the person who minted it (needs ai_system_contract:approve)

Usage: `brutor contracts approve SYSTEM VERSION [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)
- `VERSION`: The contract version (`brutor contracts list SYSTEM`)

| Flag | Meaning |
|---|---|
| `--note TEXT` | A note recorded with the approval |

Writes: `Contract`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor contracts reject

Reject a draft: a person at a terminal, a typed confirmation, step-up (needs ai_system_contract:approve)

Usage: `brutor contracts reject SYSTEM VERSION [FLAGS]`

- `SYSTEM`: The AI System's id (`brutor systems list`)
- `VERSION`: The contract version (`brutor contracts list SYSTEM`)

| Flag | Meaning |
|---|---|
| `--reason TEXT` | Why: recorded with the rejection (required) |

Writes: `Contract`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor contracts promote

Make an approved version the one that governs runs: a person at a terminal, a typed confirmation, step-up; never the person who minted it (needs ai_system_contract:approve)

Usage: `brutor contracts promote SYSTEM VERSION`

- `SYSTEM`: The AI System's id (`brutor systems list`)
- `VERSION`: The contract version (`brutor contracts list SYSTEM`)

Writes: `Contract`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

## brutor runs

Runs: list and inspect an AI System's runs; open and end one with the runtime key

### brutor runs list

An AI System's runs, newest first

Usage: `brutor runs list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--system SYSTEM` | The AI System's id (`brutor systems list`) (required) |
| `--period DURATION` | Runs of this period: hours or days, as 24h or 7d (1h to 365d) |
| `--state STATE` | Only runs that ended in this state (completed, completed_degraded, errored, exhausted, cancelled, abandoned) |
| `--class CLASS` | Only runs of this class (success, no_work, deviation, failed, not_decisive) |
| `--search TEXT` | Only runs whose id, root task, agent or client matches TEXT |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `RunList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor runs show

One run: how it ended, cost, tokens, actions, contract and conformance

Usage: `brutor runs show RUN`

- `RUN`: The run's id, or its root task id (`brutor runs list`)

Writes: `Run`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor runs events

The run's history in sequence: each step, its decision, outcome, inputs and facts

Usage: `brutor runs events RUN [FLAGS]`

- `RUN`: The run's id, or its root task id (`brutor runs list`)

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |
| `-f, --follow` | Print each event as it is recorded, one document per line, until the run is finalized |
| `--interval SECONDS` | With --follow: how often to ask for new events |

Writes: `RunEventList`.
With --follow (JSON Lines: one document per line): `RunEvent`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor runs trajectory

The run's steps and turns, with their actions, tokens and cost

Usage: `brutor runs trajectory RUN [FLAGS]`

- `RUN`: The run's id, or its root task id (`brutor runs list`)

| Flag | Meaning |
|---|---|
| `--step STEP` | Only this step's turns |

Writes: `RunTrajectory`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor runs policy-decisions

Every run-policy verdict on the run's steps, with the events each relied on

Usage: `brutor runs policy-decisions RUN [FLAGS]`

- `RUN`: The run's id, or its root task id (`brutor runs list`)

| Flag | Meaning |
|---|---|
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `RunPolicyDecisionList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor runs consequences

The run's guardrail trips and the actions that followed them

Usage: `brutor runs consequences RUN [FLAGS]`

- `RUN`: The run's id, or its root task id (`brutor runs list`)

| Flag | Meaning |
|---|---|
| `--within N` | Only actions at most N actions after a trip |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `RunConsequenceList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor runs open

Open a run through the gateway with the runtime key; send its handle as X-Brutor-Run-Id on each call of the run

Usage: `brutor runs open [FLAGS]`

| Flag | Meaning |
|---|---|
| `--group GROUP` | The acting resource group, for a caller that is a member of several (X-Resource-Group) |

Writes: `RunOpened`.
Exit codes: 0, 1, 2, 3, 4, 5, 11, 12, 130.

### brutor runs end

End a run through the gateway with the runtime key, and record how it ended

Usage: `brutor runs end RUN [FLAGS]`

- `RUN`: The run handle `brutor runs open` printed, or the run's root task id

| Flag | Meaning |
|---|---|
| `--state STATE` | How it ended (default: the gateway infers it); exhausted is the one it cannot observe (one of: completed, completed_degraded, errored, exhausted, cancelled) |
| `--outcome OUTCOME` | The outcome it ended in, as the AI System's contract declares it (`<outcome>` or `<outcome>.<variant>`) |

Writes: `RunEnded`.
Exit codes: 0, 1, 2, 3, 4, 5, 11, 12, 130.

## brutor drift

Drift findings: list and show them, acknowledge, resolve with a kind, or mark a false positive

### brutor drift list

Drift findings, newest first: tenant-wide (open ones by default), or one AI System's (every status by default)

Usage: `brutor drift list [FLAGS]`

| Flag | Meaning |
|---|---|
| `--system SYSTEM` | Only this AI System's findings |
| `--status STATUS` | Only findings with this status (one of: active, acknowledged, resolved, false_positive) |
| `--class CLASS` | Only findings of this drift class (behavioural, cost, dependency, model, input, conformance, contract, agent, ...) |
| `--period DURATION` | Findings detected in this period: hours or days, as 168h or 7d (1h to 365d) |
| `--limit N` | At most N items per page (the server's maximum when larger) |
| `--cursor CURSOR` | The page after a previous document's `next` |
| `--all` | Every page, as one document (`next` is null) |

Writes: `DriftFindingList`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor drift show

One finding, whatever its status or age

Usage: `brutor drift show FINDING`

- `FINDING`: The finding's id (`brutor drift list`)

Writes: `DriftFinding`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor drift ack

Acknowledge a finding: someone is looking at it (it stays open; needs resourcegroup:update)

Usage: `brutor drift ack FINDING [FLAGS]`

- `FINDING`: The finding's id (`brutor drift list`)

| Flag | Meaning |
|---|---|
| `--note TEXT` | A note recorded on the finding |

Writes: `DriftFinding`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor drift resolve

Close a finding with a kind: accepted_change (the new normal) or cause_fixed (an incident, excluded from judgement); needs resourcegroup:update

Usage: `brutor drift resolve FINDING [FLAGS]`

- `FINDING`: The finding's id (`brutor drift list`)

| Flag | Meaning |
|---|---|
| `--kind KIND` | accepted_change: a baseline epoch starts at the change point; cause_fixed: an incident window [change point, now] is excluded (a false positive: `brutor drift false-positive`) (one of: accepted_change, cause_fixed) (required) |
| `--note TEXT` | Why: recorded with the resolution and sealed (1 to 2000 characters) (required) |
| `--window-start TIME` | cause_fixed: the incident window's start, RFC 3339 (default: the change point) |
| `--window-end TIME` | cause_fixed: the incident window's end, exclusive, RFC 3339 (default: now) |
| `--cause-category CATEGORY` | cause_fixed: what the incident was (default: other) (one of: provider_outage, platform_incident, maintenance, other) |
| `--tenant-wide` | cause_fixed: the window covers every AI System of the tenant (a provider outage) |
| `--incident-window WINDOW` | cause_fixed: attach the finding to this existing incident window instead of declaring one |

Writes: `DriftResolution`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.

### brutor drift false-positive

Close a finding as a false positive: the detector was wrong, and only this outcome tunes it (needs resourcegroup:update)

Usage: `brutor drift false-positive FINDING [FLAGS]`

- `FINDING`: The finding's id (`brutor drift list`)

| Flag | Meaning |
|---|---|
| `--note TEXT` | Why: recorded with the resolution and sealed (1 to 2000 characters) (required) |

Writes: `DriftResolution`.
Exit codes: 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 130.
