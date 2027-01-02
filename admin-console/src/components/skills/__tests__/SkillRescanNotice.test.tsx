/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The mark a bad rescan leaves on a published version: whether it is still on, what to do, and that copies are not recalled. */

import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';

import SkillRescanNotice from '../SkillRescanNotice';

const FINDING = {
    scanner_id: 'cisco-skill-scanner', evidence_id: 'scan-1', max_severity: 'critical', findings_count: 2,
    scanned_at: '2026-12-29T10:00:00Z', switched_off: false,
};

afterEach(cleanup);

describe('SkillRescanNotice', () => {
    it('says that the policy left the version on, and what to do', () => {
        render(<SkillRescanNotice finding={FINDING} />);
        const notice = screen.getByTestId('skill-rescan-finding');
        expect(notice).toHaveTextContent('findings the admission policy blocks (2, the worst critical)');
        expect(notice).toHaveTextContent('The policy did not switch it off');
        expect(notice).toHaveTextContent('Switch the version off or revoke it');
        expect(notice).toHaveTextContent('Copies that were already distributed or exported are not recalled.');
    });

    it('says that the policy switched it off', () => {
        render(<SkillRescanNotice finding={{ ...FINDING, switched_off: true }} />);
        const notice = screen.getByTestId('skill-rescan-finding');
        expect(notice).toHaveTextContent('The policy switched it off');
        expect(notice).toHaveTextContent('Grant an exception there before you switch the version on again');
    });

    it('is short in a list', () => {
        const { rerender } = render(<SkillRescanNotice compact finding={FINDING} />);
        expect(screen.getByTestId('skill-rescan-finding')).toHaveTextContent(/^A new scan has findings$/);
        rerender(<SkillRescanNotice compact finding={{ ...FINDING, switched_off: true }} />);
        expect(screen.getByTestId('skill-rescan-finding')).toHaveTextContent(/^Switched off: a new scan has findings$/);
    });
});
