/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What Brutor's own check of a version's files found (the decision's
 * `content_check`): commands that some hosts run when they load the skill,
 * and shells or interpreters that `allowed-tools` pre-approves without
 * limits. Files and lines only: the Control Plane never sends a command's
 * text. Files that could not be read are said, never shown as clean.
 */

import React from 'react';
import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import {
    COMMANDS_ON_LOAD_HELP,
    PREAPPROVED_SHELLS_HELP,
    preapprovedShellWords,
    unreadableWords,
    type AdmissionRequirement,
    type ContentCheckResult,
} from '../../lib/skillAdmission';
import { HelpTip } from '../ui/HelpTip';

interface Props {
    result: ContentCheckResult;
    /** The decision's requirements: one that is there blocks, one that is not only reports. */
    requirements: readonly AdmissionRequirement[];
}

/** What the policy does about a finding. */
function effect(requirement: AdmissionRequirement | undefined): string {
    if (!requirement) return 'Reported only: the policy does not block it for this origin.';
    return requirement.satisfied ? 'Accepted by an exception for this exact content.' : 'Blocks publication and distribution.';
}

const Check: React.FC<{
    title: string;
    help: string;
    none: string;
    count: number;
    read: boolean;
    requirement: AdmissionRequirement | undefined;
    testId: string;
    children: React.ReactNode;
}> = ({ title, help, none, count, read, requirement, testId, children }) => (
    <div className="border border-default rounded-lg px-3 py-2 text-xs space-y-1" data-testid={testId}>
        <div className="flex items-center gap-1.5">
            {count > 0 || !read
                ? <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0" aria-hidden="true" />
                : <CheckCircle2 className="w-3.5 h-3.5 text-green-600 shrink-0" aria-hidden="true" />}
            <span className="font-medium text-default">{title}</span>
            <HelpTip title={title} text={help} iconClassName="w-3.5 h-3.5" testId={`${testId}-help`} />
            <span className="ml-auto text-muted">{count > 0 ? `${count} found` : read ? none : 'Not fully checked'}</span>
        </div>
        {count > 0 && (
            <>
                <ul className="list-disc ml-5 text-secondary">{children}</ul>
                <p className="text-muted" data-testid={`${testId}-effect`}>{effect(requirement)}</p>
            </>
        )}
    </div>
);

const SkillContentCheck: React.FC<Props> = ({ result, requirements }) => {
    const { commands_on_load: commands, preapproved_shells: shells } = result;
    const of = (name: string) => requirements.find((r) => r.requirement === name);
    return (
        <section className="space-y-2" data-testid="content-check">
            <h4 className="text-sm font-semibold text-default">What a copy of this skill could do by itself</h4>
            <p className="text-xs text-muted">
                Brutor&apos;s own check of the skill&apos;s files. It looks for what the scanners do not report, needs no scanner and never shows a command&apos;s text.
            </p>
            {result.combined && (
                <p className="text-xs text-red-700" data-testid="content-check-combined">
                    The skill does both: it runs a command when it loads, and it pre-approves a shell without limits. A host that honours both runs the
                    command and asks nobody.
                </p>
            )}
            {!result.read && (
                <div className="text-xs text-amber-800" data-testid="content-check-unreadable">
                    <p className="font-medium">Not everything could be checked: this is not a clean result.</p>
                    <ul className="list-disc ml-5">
                        {result.unreadable.map((u) => <li key={`${u.file}-${u.reason}`}><code className="font-mono break-all">{u.file}</code>: {unreadableWords(u.reason)}</li>)}
                    </ul>
                </div>
            )}
            <Check
                title="Commands run on load"
                help={COMMANDS_ON_LOAD_HELP}
                none="None"
                count={commands.count}
                read={result.read}
                requirement={of('commands_on_load')}
                testId="content-check-commands"
            >
                {commands.locations.map((c, i) => (
                    <li key={`${c.file}-${c.line}-${i}`}><code className="font-mono break-all">{c.file}</code>, line {c.line}{c.form === 'block' ? ' (a code block)' : ''}</li>
                ))}
                {commands.truncated && <li>and more: only the first {commands.locations.length} are listed</li>}
            </Check>
            <Check
                title="Pre-approved shells"
                help={PREAPPROVED_SHELLS_HELP}
                none="None without limits"
                count={shells.count}
                read={result.read}
                requirement={of('preapproved_shells')}
                testId="content-check-shells"
            >
                {shells.grants.map((g, i) => (
                    <li key={`${g.file}-${g.line}-${i}`}>{preapprovedShellWords(g)} <span className="text-muted">(<code className="font-mono break-all">{g.file}</code>, line {g.line})</span></li>
                ))}
                {shells.truncated && <li>and more: only the first {shells.grants.length} are listed</li>}
            </Check>
        </section>
    );
};

export default SkillContentCheck;
