/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import RunPolicyChecks, { RunPolicyCheckBadges } from '../RunPolicyChecks';
import { parseRunPolicyChecks } from '../../../lib/runPolicyChecks';

const CHECKS = parseRunPolicyChecks([
    { code: 'contradiction', severity: 'blocking_in_enforce', reason: 'exclusive_requires', message: 'Rule other forbids what this rule requires.', field: '', related_policy_ids: ['other'], docs_url: 'https://docs.brutor.ai/governance/run-policies/#contradiction' },
    { code: 'never_applies', severity: 'warning', reason: 'condition_false', message: 'The condition is always false.', field: '/condition', related_policy_ids: [], docs_url: 'https://docs.brutor.ai/governance/run-policies/#never_applies' },
]);

describe('RunPolicyChecks', () => {
    it('renders nothing when there is nothing to say', () => {
        const { container } = render(<RunPolicyChecks checks={[]} />);
        expect(container).toBeEmptyDOMElement();
    });

    it('groups what blocks enforce apart from the advice', () => {
        render(<RunPolicyChecks checks={CHECKS} />);
        expect(screen.getByTestId('rp-checks-blocking-badge')).toHaveTextContent('Blocks enforce');
        expect(screen.getByTestId('rp-checks-blocking')).toHaveTextContent('Rule other forbids');
        expect(screen.getByTestId('rp-checks-blocking')).not.toHaveTextContent('always false');
        expect(screen.getByTestId('rp-checks-warnings')).toHaveTextContent('always false');
        expect(screen.getByTestId('rp-checks-warnings')).toHaveTextContent('/condition');
    });

    it('links the documentation of each code, and only to the docs site', () => {
        render(<RunPolicyChecks checks={[...CHECKS, ...parseRunPolicyChecks([{ code: 'x', severity: 'warning', message: 'm', docs_url: 'https://evil.example/#x' }])]} />);
        expect(screen.getByTestId('rp-checks-contradiction-exclusive_requires-docs')).toHaveAttribute('href', 'https://docs.brutor.ai/governance/run-policies/#contradiction');
        expect(screen.queryByTestId('rp-checks-x-docs')).toBeNull();
    });

    it('opens the rule a check names, or shows its id as text', () => {
        const open = vi.fn();
        const { unmount } = render(<RunPolicyChecks checks={CHECKS} onOpenPolicy={open} />);
        fireEvent.click(screen.getByTestId('rp-checks-contradiction-exclusive_requires-rule-other'));
        expect(open).toHaveBeenCalledWith('other');
        unmount();
        render(<RunPolicyChecks checks={CHECKS} />);
        expect(screen.getByTestId('rp-checks-contradiction-exclusive_requires-rule-other').tagName).toBe('SPAN');
    });

    it('shows a check it could not read as a warning, not as nothing', () => {
        render(<RunPolicyChecks checks={parseRunPolicyChecks([{ nonsense: true }])} />);
        expect(screen.getByTestId('rp-checks-warnings')).toHaveTextContent(/could not read/);
    });
});

describe('RunPolicyCheckBadges', () => {
    it('shows the count of checks and the go-live badge with its reason', () => {
        render(<RunPolicyCheckBadges policyId="kyc" checks={CHECKS} goLive={{ policyId: 'kyc', code: 'contradiction', reason: null, message: 'Cannot pass.' }} />);
        expect(screen.getByTestId('rp-checks-count-kyc')).toHaveTextContent('2 checks');
        expect(screen.getByTestId('rp-golive-kyc')).toHaveTextContent('Blocks go-live');
        expect(screen.getByTestId('rp-golive-kyc')).toHaveAttribute('title', 'Cannot pass.');
    });

    it('shows nothing for a rule with no check that blocks nothing', () => {
        render(<RunPolicyCheckBadges policyId="kyc" checks={[]} goLive={null} />);
        expect(screen.queryByTestId('rp-golive-kyc')).toBeNull();
        expect(screen.queryByTestId('rp-checks-count-kyc')).toBeNull();
    });

    it('says "1 check" for one', () => {
        render(<RunPolicyCheckBadges policyId="kyc" checks={CHECKS.slice(1)} goLive={null} />);
        expect(screen.getByTestId('rp-checks-count-kyc')).toHaveTextContent(/^1 check$/);
    });
});
