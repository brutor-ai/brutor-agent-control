/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Where this system is in the **assurance lifecycle** — the continuous loop,
 * not the governance stage (that rail lives on the Lifecycle tab and is a
 * different state machine with a shared word).
 *
 *   governed calls → run ledger → learned normal → seven signals →
 *   one worst-of verdict → a human decides → a signed report,
 *   and the verdict feeds back into response, replay and the inbox.
 *
 * The loop runs all the time; what moves is how far the evidence has got.
 * A system with no runs is stuck at the ledger, one whose baselines are
 * still learning is stuck at normal, one with open findings is waiting on
 * a person. The first node that is not yet satisfied is marked — the same
 * convention as the stage rail — and every node states the number it rests
 * on, so "you are here" is a fact, not a decoration.
 *
 * Drawn as a rail (`RailDiagram`): HTML text in the theme's colours, laid out
 * by the width it is given.
 */

import { loopNodes, type AssuranceLoopFacts, type LoopNodeState } from '../../lib/assuranceLoop';
import { RailDiagram, type RailStep, type RailTone } from './RailDiagram';

const TONE: Record<LoopNodeState, RailTone> = { done: 'ok', here: 'wait', ahead: 'neutral' };

export default function AssuranceLifecycleDiagram({
    facts,
    onOpenInbox,
}: {
    facts: AssuranceLoopFacts;
    /** "N findings open" becomes a button that takes the person to the Inbox. */
    onOpenInbox?: () => void;
}) {
    const nodes = loopNodes(facts);
    const openFindings = facts.findingsOpen ?? 0;
    const here = nodes.find((n) => n.state === 'here');

    return (
        <div className="border border-default rounded-lg bg-surface-alt px-3 pt-2 pb-3 max-w-5xl">
            <RailDiagram
                testId="assurance-lifecycle-diagram"
                attrs={{ 'data-here': here?.id ?? 'running' }}
                title="The assurance lifecycle — evidence re-earns trust continuously"
                // The feedback: the verdict drives response, replay and the
                // inbox, which change the traffic the ledger records next.
                aside={<><span aria-hidden="true">↺ </span>The verdict feeds back into response, replay and the inbox, which change the evidence the ledger records next.</>}
                steps={nodes.map((n): RailStep => {
                    // The one node a person can act on from here: the count is
                    // the button, and it lands in the Inbox.
                    const action = n.id === 'review' && openFindings > 0 && onOpenInbox;
                    return {
                        key: n.id,
                        label: n.label,
                        tone: TONE[n.state],
                        strong: n.state === 'here',
                        marker: n.state === 'here' ? '▲ this system is here' : undefined,
                        markerTone: 'wait',
                        items: action ? undefined : [{ key: 'fact', text: n.fact, tone: n.state === 'ahead' ? 'dim' : 'plain' }],
                        extra: action ? (
                            <button
                                type="button"
                                onClick={onOpenInbox}
                                className="rail-action"
                                data-testid="loop-review-open"
                                aria-label={`${n.fact} — open the Inbox`}
                            >
                                {n.fact} →
                            </button>
                        ) : undefined,
                        attrs: { 'data-testid': `loop-${n.id}`, 'data-state': n.state },
                    };
                })}
                links={nodes.slice(1).map((n) => ({ key: n.id }))}
                footer={
                    <p className="rail-foot">
                        Not the governance stage — that rail is on the Lifecycle tab. This loop runs at every
                        stage; what moves is how far the evidence has got.
                    </p>
                }
            />
        </div>
    );
}
