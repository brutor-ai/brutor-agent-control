---
name: "brutor-cli"
description: "Operate Brutor Agent Control with the `brutor` command line: read AI Systems, runs, approvals, drift, evidence, assurance verdicts, skills, models and MCP servers as JSON; validate and diff configuration as code and propose the change in a pull request. Use when the user asks about a Brutor installation, why the Brutor gateway refused a call, whether an AI System passes its release gate, or wants Brutor configuration inspected or changed."
license: "Apache-2.0"
compatibility: "Needs the brutor CLI on PATH and a profile signed in to a Brutor control plane; agents use a read-only profile."
---

# Brutor CLI

`brutor` is the command line of Brutor Agent Control, the governance platform
that sits between AI agents and their models, MCP servers and skills. You use
the same commands a person uses. This skill tells you how to call them so the
answers are reliable, and which decisions are never yours.

## Before anything else: the profile

Use the read-only profile the person set up for you, and pass it on every
command:

```bash
brutor profile list --json          # a profile with "read_only": true is yours
brutor whoami --json --profile agent
```

`brutor setup --agent-skill` names it `agent` unless the person chose another
name. Check that `whoami` answers `"read_only": true`. If there is no
read-only profile, or it is not signed in (exit 3), stop and ask the person to
run `brutor login --profile agent --read-only` themselves. Never sign in, never
use another profile, never change `read_only`, never pass a token.

A read-only profile cannot change anything on the server: a command that would
is refused with exit 4. That refusal is the expected answer, not something to
work around.

## The contract: JSON, error codes, exit codes

- Add `--json` to every command (or `--output json`; `--output jsonl` for
  streams such as `approvals watch` or `runs events --follow`). Never parse the
  table output: it is for people and changes.
- Standard output holds one document: `apiVersion` (`ai.brutor/cli/v1`),
  `kind`, and its fields. Lists have `items` and `next` (pass `--cursor NEXT`,
  or `--all` for every page).
- A failure writes nothing on standard output and one `Error` document on
  standard error: `error.code` (a stable code), `error.message`,
  `error.exit_code`, `error.hint` (what to do), and, when a server refused,
  `error.http_status`, `error.operation` and `error.request_id`. Branch on
  `error.code` and the exit code, never on the message.
- Nothing prompts when standard input is not a terminal (`--no-input` is
  implied): input that is needed is an `input_required` error naming the flag.
- Some commands write their document and then end with a verdict code (6, 7,
  8, 9 or 10 below): read the document, it says why.
- `brutor commands --json` prints the whole command tree (every command, flag,
  argument, output kind, exit code and edition feature). Use it instead of
  scraping `--help`. `references/commands.md` is the same tree as a page.
  `references/errors.md` lists every error code.

### Exit codes

| Exit | Name | Meaning |
|---|---|---|
| 0 | `ok` | Success; for `diff --exit-code` and `assurance gate`: no difference, the gate passed |
| 1 | `unexpected` | Unexpected error: a bug, or an answer the CLI cannot interpret |
| 2 | `usage` | Usage: bad flags, input missing in non-interactive mode, an unreadable or invalid file |
| 3 | `not_authenticated` | Not authenticated or the session ended (401), or no credential for the profile |
| 4 | `permission_denied` | Permission denied (403), including self-approval |
| 5 | `not_found` | Not found (404), or expired (410) |
| 6 | `conflict` | Conflict (409): a stale plan, owned by another stack, an unowned resource, already decided |
| 7 | `refused` | Refused by the server's validation (400, 422) or plan: a document the server will not accept |
| 8 | `changes` | `diff --exit-code`: there are changes |
| 9 | `gate_failed` | Gate failed: the assurance gate, `lifecycle --check` with missing requirements, evidence that does not verify, a `doctor` check, a `models probe` of a model that is not healthy, or a skill on this computer that is not an approved one (`skills check`) |
| 10 | `pending` | Accepted but pending: admission, a scan, a backtest, or `--wait` timed out before completion |
| 11 | `unavailable` | Unavailable: network, TLS, a server error (5xx but 501), or rate-limited (429) after the retry budget |
| 12 | `not_available` | Not available here: the feature is not on this server or not licensed, or the server lacks the operation (405, 501) |
| 13 | `incomplete` | Incomplete: `skills check` could not look at every skill, and found nothing wrong in the rest |
| 130 | `interrupted` | Interrupted (SIGINT, Ctrl-C) |

## The safe workflow for a configuration change

Brutor configuration is code: YAML documents of `apiVersion:
ai.brutor/config/v1`, one `kind` each (Guardrail, Model, MCPServer,
ResourceGroup, AISystem, RunPolicy, Skill, ...), owned by stacks.

1. Read what is there: `brutor export --json --kind KIND` or
   `brutor get KIND NAME --json`, or the repository's existing files.
2. Edit the files.
3. `brutor validate -f DIR --json`: syntax, kinds, schemas, secrets, offline.
4. `brutor diff -f DIR --exit-code --json`: the plan against the live
   configuration (exit 0 no change, 8 changes). Save it for the person with
   `--save-plan plan.json` (valid for an hour, holds no secret).
5. Propose the change in a pull request with the plan's summary. Stop there.

`brutor apply` is the person's: run it only when the person tells you to, and
then only with the saved plan they reviewed (`brutor apply --plan plan.json`),
from a profile they chose. Your read-only profile is refused anyway.

Secrets are never literals in a document: they are references
(`secretRef`), which `validate` checks. Never write a key, password or token
into a file.

## Hard rules

- **Never decide.** Approving or rejecting a held tool call
  (`approvals approve|reject`) and approving, rejecting or promoting a contract
  (`contracts approve|reject|promote`) are a person's decisions at a terminal,
  with a confirmation code and step-up. From your read-only profile they exit
  4; from any profile without a person at the terminal, 2. Show the person
  `brutor approvals show ID --json` and let them decide.
- **Never print or move a credential.** Do not run `auth admin-token`,
  `auth runtime-key`, `keys create`, `keys rotate` or
  `service-accounts token issue`, which print secrets. Do not read the
  keychain, the profile's credential files or `BRUTOR_TOKEN`, and never pass
  `--insecure-file-storage`.
- **Never widen what an apply does.** No `--adopt`, `--prune`, `--yes` or
  `delete` unless the person asked for exactly that.
- **Never confirm a prod-class change.** An apply that changes a prod-class
  environment exits 2 with `confirmation_required`: the person types the
  stack's name at a terminal, or passes `--confirm STACK` themselves. Never
  add `--confirm` on your own.
- **Never change the person's machine unasked.** `setup`, `mcp connect` and
  `skills install|update|uninstall` write tool configuration: run them only
  when asked, with `--dry-run` first.
- **Say what the evidence says.** Quote the document's fields (codes, ids,
  verdicts, reasons); do not guess a cause the document does not give.

## Commands

Every command group (each takes `--json`; details in `references/commands.md`):

- `brutor commands`: Print the command tree: every command group, its subcommands, and the edition feature each needs
- `brutor login`: Sign in: the device flow in the browser, or a password, a token or a runtime key from stdin
- `brutor logout`: Sign out: end the session on the server and remove the stored credential
- `brutor whoami`: Who the profile's credential is: principal, tenant, session, scope, servers and edition
- `brutor auth` (admin-token, runtime-key): Credential helpers for other tools: print a credential to a pipe, never to a terminal
- `brutor profile` (list, show, use, set, unset, delete): Profiles: named connections to a Brutor installation (no credential is ever shown)
- `brutor version`: This CLI's version, and the servers' versions, editions and APIs compared with it
- `brutor doctor`: Check the profile, the credential store, the servers, TLS, the sign-in and the versions
- `brutor approvals` (list, show, watch, approve, reject): Tool calls held for a person's decision: list, show and watch them; approve or reject one at a terminal
- `brutor assurance` (gate, report, snapshot, history, certificate): The release gate, the Assurance Report, snapshots and certificates of an AI System
- `brutor evidence` (records, show, proof, bundle, keys, verify): Evidence bundles, the signing keys to pin, and offline verification
- `brutor reports` (list, generate, show, bundle): Compliance Evidence Reports and their evidence bundles
- `brutor skills` (init, validate, import, export, publish, versions, activate, pin, scan, scans, distribution, available, check, install, update, uninstall): Agent Skills: author, validate, import, export, publish, and choose the version callers get
- `brutor models` (list, show, probe, available): Models: the ones configured (list, show, probe) and the ones your runtime key may call
- `brutor mcp` (list, show, refresh, available, connect): MCP servers: the ones configured (list, show, refresh), the ones your runtime key may use, and connecting a local tool to one
- `brutor keys` (list, create, rotate, disable, enable, revoke): Runtime API keys of a resource group: list, create (shown once), rotate, disable, enable, revoke
- `brutor service-accounts` (list, show, create, update, delete, token issue, token revoke): Service accounts for CI and automation: least-privilege permissions (from a saved plan), tokens shown once
- `brutor audit` (list, export, facets): The administrators' audit trail: list, export to a file, count by column; filter by channel and client
- `brutor setup`: Point local AI tools (Claude Code, Codex, Cursor, VS Code, Gemini CLI) at the gateway, keeping the key out of their files; or install the brutor-cli Agent Skill for coding agents
- `brutor validate`: Check configuration files without applying them: syntax, kinds, the server's JSON Schemas (this CLI's own offline), secrets, labels, skill directories
- `brutor diff`: Plan configuration files against the live configuration and show what an apply would change
- `brutor apply`: Apply configuration files (or a saved plan): Agent Control first, then each provider, each in one transaction
- `brutor export`: Export the live configuration as documents, or as files with skill directories (`-o DIR`)
- `brutor get`: Show the configuration documents of a kind, or one of them
- `brutor delete`: Delete one resource a stack owns (an apply that prunes it alone)
- `brutor stacks` (list, show, release): The configuration stacks: each one's Stack document and what it owns; release one (gives up ownership and deletes its Stack document, no resource)
- `brutor systems` (list, show, health, lifecycle, gate-exceptions list, gate-exceptions grant, gate-exceptions revoke, documentation): AI Systems: list and show them, their health, the lifecycle and its gate, gate exceptions and documentation
- `brutor contracts` (list, show, diff, export, mint, approve, reject, promote): AI System contracts: list, show, diff and export versions; mint a draft; approve, reject or promote one (a person at a terminal)
- `brutor runs` (list, show, events, trajectory, policy-decisions, consequences, open, end): Runs: list and inspect an AI System's runs; open and end one with the runtime key
- `brutor drift` (list, show, ack, resolve, false-positive): Drift findings: list and show them, acknowledge, resolve with a kind, or mark a false positive

## Recipes

`references/recipes.md` has worked recipes: debug a refused call from a run's
events, explain an assurance verdict, write a run policy and try it in audit
mode, and find what changed in a drift finding.
