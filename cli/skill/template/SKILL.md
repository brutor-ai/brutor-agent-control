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

{{exit_codes}}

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

{{commands}}

## Recipes

`references/recipes.md` has worked recipes: debug a refused call from a run's
events, explain an assurance verdict, write a run policy and try it in audit
mode, and find what changed in a drift finding.
