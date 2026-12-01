/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What a run-policy condition can read, drawn from the schema the Control
 * Plane relays from the gateway: the variables and members of the condition's
 * profile, the functions, the budgets and, for the chosen action, the facts
 * its extractors declare. The console lists none of these itself, so a
 * variable the gateway adds appears here without a console release. The
 * examples are shown only when the profile has the variables they use.
 */

import { limitLabel, type ConditionSchema } from '../../lib/runPolicyChecks';

export type ConditionProfileName = 'run_policy_rule' | 'run_policy_event';

interface Props {
    schema: ConditionSchema | null;
    /** The reason the schema could not be read, shown in its place. */
    unavailable?: string;
    profile: ConditionProfileName;
    /** The event the matcher reads: its facts are listed. */
    action?: string;
    phase?: string;
}

interface Example {
    title: string;
    expression: string;
    /** Variables the expression uses: it is shown only when the profile offers all of them. */
    uses: readonly string[];
}

const EXAMPLES: readonly Example[] = [
    { title: 'An amount threshold', expression: 'has(action.args.amount) && action.args.amount > 10000', uses: ['action'] },
    { title: 'An event fact against the pending argument', expression: 'has(event.facts.approved_amount) && event.facts.approved_amount >= action.args.amount', uses: ['event', 'action'] },
    { title: 'A has() guard for an argument that may be absent', expression: 'has(action.args.currency) && action.args.currency == "EUR"', uses: ['action'] },
];

export const RESTRICTIVE_SENTENCE =
    'A condition only narrows a rule. If it cannot be evaluated (an argument it reads is absent, or it runs over budget), the rule resolves restrictively: a rule that requires something treats it as unmet, a rule that forbids something treats it as applying. Guard what may be absent with has().';

export default function RunPolicyConditionHelp({ schema, unavailable, profile, action, phase }: Props) {
    if (!schema) {
        return <p className="text-xs text-muted" data-testid="rp-cond-help-unavailable">{unavailable || 'Loading what a condition can read.'}</p>;
    }
    const found = schema.profiles.find((p) => p.name === profile);
    const variables = found?.variables ?? [];
    const names = new Set(variables.map((v) => v.name));
    const facts = action && phase ? (schema.boundActions.find((a) => a.action === action)?.facts[phase] ?? []) : [];
    const examples = EXAMPLES.filter((e) => e.uses.every((u) => names.has(u)));
    return (
        <div className="rounded-lg border border-default p-3 space-y-3 text-xs" data-testid="rp-cond-help">
            <section className="space-y-1">
                <p className="font-medium text-secondary">Variables</p>
                {variables.length === 0 && <p className="text-muted">This condition reads no variable.</p>}
                <ul className="space-y-0.5">
                    {variables.map((v) => (
                        <li key={v.name} data-testid={`rp-cond-var-${v.name}`}>
                            <code className="font-mono text-default">{v.name}</code>
                            {v.members.length > 0 && (
                                <span className="text-secondary">
                                    {': '}
                                    {v.members.map((m, i) => (
                                        <span key={m.name}>
                                            {i > 0 && ', '}
                                            <code className="font-mono">{m.name}</code>
                                            {m.type && <span className="text-muted"> ({m.type})</span>}
                                        </span>
                                    ))}
                                </span>
                            )}
                            {schema.chargeTimeVariables.length > 0 && !schema.chargeTimeVariables.includes(v.name) && profile === 'run_policy_event' && (
                                <span className="text-muted"> (not available in a matcher judged when its event is charged)</span>
                            )}
                        </li>
                    ))}
                </ul>
            </section>
            {facts.length > 0 && (
                <section className="space-y-1" data-testid="rp-cond-facts">
                    <p className="font-medium text-secondary">Facts of {action} ({phase})</p>
                    <ul className="flex flex-wrap gap-1.5">
                        {facts.map((f) => (
                            <li key={f.name} className="px-2 py-0.5 rounded-full border border-default font-mono" data-testid={`rp-cond-fact-${f.name}`}>
                                {f.name}{f.type ? `: ${f.type}` : ''}{f.sensitive ? ' (sensitive: cannot be read)' : ''}
                            </li>
                        ))}
                    </ul>
                </section>
            )}
            <section className="space-y-1">
                <p className="font-medium text-secondary">Functions</p>
                <p className="font-mono" data-testid="rp-cond-functions">{schema.functions.join(', ') || 'none'}</p>
            </section>
            {schema.limits.length > 0 && (
                <section className="space-y-1">
                    <p className="font-medium text-secondary">Budgets</p>
                    <dl className="grid grid-cols-[1fr_auto] gap-x-4 gap-y-0.5" data-testid="rp-cond-limits">
                        {schema.limits.map((l) => (
                            <div key={l.name} className="contents">
                                <dt className="text-secondary">{limitLabel(l.name)}</dt>
                                <dd className="font-mono text-right">{l.value}</dd>
                            </div>
                        ))}
                    </dl>
                </section>
            )}
            {examples.length > 0 && (
                <section className="space-y-1.5" data-testid="rp-cond-examples">
                    <p className="font-medium text-secondary">Examples</p>
                    {examples.map((e) => (
                        <div key={e.title}>
                            <p className="text-muted">{e.title}</p>
                            <code className="block font-mono break-all bg-surface-hover rounded px-2 py-1">{e.expression}</code>
                        </div>
                    ))}
                </section>
            )}
            <p className="text-secondary" data-testid="rp-cond-restrictive">{RESTRICTIVE_SENTENCE}</p>
        </div>
    );
}
