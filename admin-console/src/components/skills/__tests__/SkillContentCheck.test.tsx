/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The content check in the Admission tab: what was found, where, what the policy does about it, and never "none" when a file could not be read. */

import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';

import SkillContentCheck from '../SkillContentCheck';
import type { AdmissionRequirement, ContentCheckResult } from '../../../lib/skillAdmission';

const result = (over: Partial<ContentCheckResult> = {}): ContentCheckResult => ({
    check: 'brutor-content-check',
    version: '1',
    content_hash: 'a'.repeat(64),
    read: true,
    unreadable: [],
    commands_on_load: { count: 0, truncated: false, locations: [] },
    preapproved_shells: { count: 0, truncated: false, grants: [] },
    combined: false,
    ...over,
});
const COMMAND = { count: 1, truncated: false, locations: [{ file: 'SKILL.md', line: 12, form: 'inline' as const }] };
const SHELL = { count: 1, truncated: false, grants: [{ file: 'SKILL.md', line: 4, kind: 'interpreter' as const, tool: 'bash', program: 'node' }] };
const blocks = (satisfied: boolean): AdmissionRequirement[] => [{ requirement: 'commands_on_load', satisfied, state: 'found' }];

afterEach(cleanup);

describe('SkillContentCheck', () => {
    it('says that nothing was found', () => {
        render(<SkillContentCheck result={result()} requirements={[]} />);
        expect(screen.getByTestId('content-check-commands')).toHaveTextContent('None');
        expect(screen.getByTestId('content-check-shells')).toHaveTextContent('None without limits');
        expect(screen.queryByTestId('content-check-combined')).toBeNull();
    });

    it('names the file and the line, and what the policy does', () => {
        const { rerender } = render(<SkillContentCheck result={result({ commands_on_load: COMMAND })} requirements={blocks(false)} />);
        expect(screen.getByTestId('content-check-commands')).toHaveTextContent('SKILL.md, line 12');
        expect(screen.getByTestId('content-check-commands-effect')).toHaveTextContent('Blocks publication and distribution');
        rerender(<SkillContentCheck result={result({ commands_on_load: COMMAND })} requirements={blocks(true)} />);
        expect(screen.getByTestId('content-check-commands-effect')).toHaveTextContent('Accepted by an exception');
        rerender(<SkillContentCheck result={result({ commands_on_load: COMMAND })} requirements={[]} />);
        expect(screen.getByTestId('content-check-commands-effect')).toHaveTextContent('Reported only');
    });

    it('says when the two are found together', () => {
        render(<SkillContentCheck result={result({ commands_on_load: COMMAND, preapproved_shells: SHELL, combined: true })} requirements={[]} />);
        expect(screen.getByTestId('content-check-combined')).toHaveTextContent('asks nobody');
        expect(screen.getByTestId('content-check-shells')).toHaveTextContent('bash (node): any program for this interpreter');
    });

    it('never reads as none when a file could not be read', () => {
        render(<SkillContentCheck result={result({ read: false, unreadable: [{ file: 'a/SKILL.md', reason: 'not_readable' }] })} requirements={[]} />);
        expect(screen.getByTestId('content-check-unreadable')).toHaveTextContent('not a clean result');
        expect(screen.getByTestId('content-check-commands')).toHaveTextContent('Not fully checked');
        expect(screen.getByTestId('content-check-commands')).not.toHaveTextContent('None');
    });

    it('explains itself when asked', () => {
        render(<SkillContentCheck result={result()} requirements={[]} />);
        fireEvent.click(screen.getByTestId('content-check-commands-help'));
        expect(screen.getByTestId('content-check-commands-help-popover')).toHaveTextContent('as soon as the skill loads');
    });
});
