# Recipes

Each recipe uses the read-only profile (`--profile agent` here) and `--json`.
Quote the fields you read; never guess a cause the documents do not state.

## Debug a refused call

The person says an agent's call was refused or held.

1. Find the run: `brutor runs list --system SYSTEM --period 24h --json`
   (`--search TEXT` matches a run id, root task, agent or client). Without the
   system, `brutor systems list --json` lists them.
2. Read its history in order: `brutor runs events RUN --all --json`. Each item
   is one step: `seq`, `action`, `decision` (`allowed`, `refused` or `held`),
   `phase` (`request`, `response` or `error`), `final_reason`, `status_code`,
   `error_type`, `server_id`, `skill_id`, `inputs` and `facts`.
3. The first item whose `decision` is not `allowed` is the answer. Report its
   `seq`, `action`, `decision` and `final_reason` verbatim.
4. Why the rule fired:
   - a run policy: `brutor runs policy-decisions RUN --all --json` gives each
     verdict and the earlier events it relied on;
   - a guardrail: `brutor runs consequences RUN --json` gives each trip and the
     actions after it;
   - `held`: a person's approval is pending. `brutor approvals list --json`
     shows it; deciding it is the person's, never yours.
5. If the fix is configuration, follow the safe workflow of SKILL.md (export,
   edit, validate, diff, pull request).

## Explain an assurance verdict

The person asks whether an AI System may be released, or why the gate failed.

1. `brutor assurance gate SYSTEM --json`: exit 0 passed, 9 failed. The document
   has `passed`, `status`, `failures` (the conditions that failed, in order) and
   `conditions` (every condition evaluated). Each condition has `condition`,
   `passed`, `observed`, `required`, `detail`, `evidence_ref` and
   `unmet_requirements`.
2. Explain each failure as observed against required, with its `detail`.
3. For the full picture: `brutor assurance report SYSTEM --json`, and
   `brutor systems lifecycle SYSTEM --json` (what each lifecycle move requires
   and what is missing), `brutor drift list --system SYSTEM --json` (open drift
   findings), `brutor contracts show SYSTEM --json` (the contract in force).
4. Do not take a snapshot, grant a gate exception or move the lifecycle: those
   change the server, and the profile refuses them. Say which command the
   person would run.

## Write a run policy and try it in audit mode

A run policy is a rule over what happened earlier in the same run (kinds
`requires`, `forbids_after`, `at_most`, `sum_at_most`, `exclusive`,
`once_per`, `consumes`).

1. Read the system's policies: `brutor export --kind RunPolicy --json`.
2. Write the new document beside the others:

   ```yaml
   apiVersion: ai.brutor/config/v1
   kind: RunPolicy
   metadata:
     name: no-refund-after-escalation
   spec:
     systemRef: {name: support-agent}
     rule:
       kind: forbids_after
       appliesTo: {action: "mcp:payments/refund"}
       event: {action: "mcp:crm/escalate_case", phase: response}
       correlate: {eventFact: case_id, actionArg: /case_id}
       effect: deny
       mode: audit
       message: A refund is not issued once the case has been escalated
   ```

   The members are the run-policy grammar's, in camelCase like every member of
   a file (the Admin Console's editor and the REST route name them in
   snake_case: `applies_to` is `appliesTo` here); a rule that reads a fact
   (`eventFact`, `where.fact`) needs a `FactExtractor` that declares it, and the plan says
   when one is missing (with the path, such as `spec.rule.correlate`).

   Keep `mode: audit` (the default): the rule is judged and recorded on every
   run, and nothing is refused, so it can be watched on live traffic first.
   `effect` is `deny`, `approval_required` or `warn`.
3. `brutor validate -f FILE --json`, then
   `brutor diff -f DIR --exit-code --save-plan plan.json --json`.
4. Propose it in a pull request. After the person applies it, its verdicts
   appear in `brutor runs policy-decisions RUN --json`.
5. A backtest over past runs is started from the Admin Console's run policy
   editor; the CLI has no backtest command. Changing `mode` to enforce is a
   later pull request, reviewed by the person.

## Find what a drift finding says changed

1. `brutor drift list --system SYSTEM --json` (open findings by default for
   the tenant; every status for one system).
2. `brutor drift show FINDING --json` for one finding.
3. `brutor contracts diff SYSTEM --json` shows what the contract version
   widened, narrowed or changed from the one before it.
4. Acknowledging or resolving a finding (`drift ack`, `drift resolve`,
   `drift false-positive`) is the person's: tell them which and why.
