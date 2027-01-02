/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Where an administrator chooses how agents authenticate, the console shows
 * the options side by side: what each proves, what a copy of it can do, and
 * its pros and cons, and the guide that compares them. Short, and accurate
 * to the levels the gateway assigns: only the options offered are shown.
 */

import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';

import { KeyTradeOffs, LevelTradeOffs, PresetTradeOffs, TradeOffList } from '../IdentityTradeOffs';
import { ASSURANCE_LEVELS, CHOOSING_IDENTITY_URL, LEVEL_TRADE_OFFS } from '../../../lib/identityPolicy';
import { presetGuideUrl, WORKLOAD_KINDS, WORKLOAD_PRESETS } from '../../../lib/workloadPresets';

describe('the choosing guide', () => {
    it('is the docs page that compares the options', () => {
        expect(CHOOSING_IDENTITY_URL).toBe('https://docs.brutor.ai/build-demo-system-agent/identity/choosing/');
    });
});

describe('LevelTradeOffs', () => {
    it('lists every credential level a credential can reach, weakest first, with what it proves and what a copy can do', () => {
        expect(LEVEL_TRADE_OFFS.map((row) => row.option)).toEqual([...ASSURANCE_LEVELS]);
        render(<LevelTradeOffs />);
        const table = screen.getByTestId('trade-offs-levels');
        expect(within(table).getAllByTestId(/^trade-off-[a-z_]+$/).map((row) => row.dataset.testid)).toEqual(ASSURANCE_LEVELS.map((level) => `trade-off-${level}`));
        expect(within(table).getByTestId('trade-off-key')).toHaveTextContent(/anywhere until it is revoked/);
        expect(within(table).getByTestId('trade-off-workload')).toHaveTextContent(/until the token expires/);
        expect(within(table).getByTestId('trade-off-workload_pop')).toHaveTextContent(/Useless without the private key/);
    });

    it('offers the levels the policy can be given under its floor, and no other', () => {
        render(<LevelTradeOffs floor="bound_key" />);
        const shown = within(screen.getByTestId('trade-offs-levels')).getAllByTestId(/^trade-off-[a-z_]+$/).map((row) => row.dataset.testid);
        expect(shown).toEqual(['trade-off-bound_key', 'trade-off-workload', 'trade-off-workload_pop']);
    });

    it('explains the bound key level, and that traffic from another system on its networks is attributed to the agent', () => {
        render(<LevelTradeOffs selected="bound_key" />);
        expect(screen.getByTestId('trade-off-bound_key')).toHaveAttribute('data-selected', 'true');
        expect(screen.getByTestId('trade-off-bound_key')).toHaveTextContent(/allowed network.*not which workload/);
        expect(screen.getByTestId('trade-off-bound_key-cons')).toHaveTextContent(/same network .* attributed to this agent/);
    });

    it('marks the level the policy requires, and links the guide', () => {
        render(<LevelTradeOffs selected="workload" />);
        expect(screen.getByTestId('trade-off-workload')).toHaveAttribute('data-selected', 'true');
        expect(screen.getByTestId('trade-off-key')).toHaveAttribute('data-selected', 'false');
        const link = screen.getByRole('link', { name: /choosing how agents authenticate/i });
        expect(link).toHaveAttribute('href', CHOOSING_IDENTITY_URL);
        expect(link).toHaveAttribute('target', '_blank');
        expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
    });
});

describe('KeyTradeOffs', () => {
    it('answers the same four questions of an API key and of workload identity', () => {
        render(<KeyTradeOffs />);
        const box = screen.getByTestId('trade-offs-keys');
        expect(within(box).getAllByRole('heading').map((h) => h.textContent)).toEqual(['API key', 'Workload identity']);
        const questions = (id: string) => [...within(box).getByTestId(id).querySelectorAll('dt')].map((q) => q.textContent);
        expect(questions('trade-off-key')).toEqual(['To set up', 'Proves', 'A stolen copy', 'In production']);
        expect(questions('trade-off-workload')).toEqual(questions('trade-off-key'));
        expect(within(box).getByRole('link')).toHaveAttribute('href', CHOOSING_IDENTITY_URL);
    });

    it('says what holds of a key, one bound to networks included', () => {
        render(<KeyTradeOffs />);
        const key = screen.getByTestId('trade-off-key');
        expect(key).toHaveTextContent('Works from anywhere until the key is revoked, or only from the networks you allow.');
        expect(key).toHaveTextContent('Refused, unless the key is bound to networks and your rules allow it.');
        const workload = screen.getByTestId('trade-off-workload');
        expect(workload).toHaveTextContent('Works until the token expires, after minutes.');
        expect(workload).toHaveTextContent('Accepted at every stage.');
    });

    it('is short: no answer is longer than one sentence', () => {
        render(<KeyTradeOffs />);
        const answers = screen.getByTestId('trade-offs-keys').querySelectorAll('dd');
        expect(answers).toHaveLength(8);
        for (const answer of answers) {
            expect(answer.textContent.length).toBeLessThan(90);
            expect(answer.textContent).toMatch(/^[^.]+\.$/);
        }
    });
});

describe('TradeOffList', () => {
    it('renders any options it is given: the identity provider presets use it too', () => {
        render(
            <TradeOffList
                testId="trade-offs-presets"
                rows={[{ option: 'spiffe', label: 'SPIFFE', proves: 'p', copied: 'c' }]}
                note="n"
            />,
        );
        expect(screen.getByTestId('trade-offs-presets')).toHaveTextContent('SPIFFE');
        expect(screen.getByTestId('trade-offs-note')).toHaveTextContent('n');
        expect(screen.getByRole('link')).toHaveAttribute('href', CHOOSING_IDENTITY_URL);
    });

    it('shows the pros and cons a row is given', () => {
        render(
            <TradeOffList
                testId="trade-offs-any"
                rows={[{ option: 'x', label: 'X', proves: 'p', copied: 'c', pros: ['fast', 'cheap'], cons: ['fragile'] }]}
            />,
        );
        expect(screen.getByTestId('trade-off-x-pros')).toHaveTextContent('Pros: fast; cheap.');
        expect(screen.getByTestId('trade-off-x-cons')).toHaveTextContent('Cons: fragile.');
    });
});

describe('every credential option is a choice with its pros and cons', () => {
    it('the credential levels, each with what it proves, a copy, where it works, the stages, and pros and cons', () => {
        render(<LevelTradeOffs selected="bound_key" />);
        for (const level of ASSURANCE_LEVELS) {
            const row = screen.getByTestId(`trade-off-${level}`);
            expect(row.textContent).not.toBe('');
            expect(screen.getByTestId(`trade-off-${level}-pros`).textContent).toMatch(/^Pros: .+/);
            expect(screen.getByTestId(`trade-off-${level}-cons`).textContent).toMatch(/^Cons: .+/);
            expect(screen.getByTestId(`trade-off-${level}-facts`).textContent).toMatch(/Works .+Stages: .+Report: .+/);
        }
    });

    it('a bound key names how it reaches production, and how it is shown there', () => {
        render(<LevelTradeOffs selected="bound_key" />);
        const cons = screen.getByTestId('trade-off-bound_key-cons');
        expect(cons).toHaveTextContent(/gate exception/);
        expect(cons).toHaveTextContent(/tenant setting/);
        expect(screen.getByTestId('trade-off-bound_key-facts')).toHaveTextContent(/network-attributed/);
    });
});

describe('PresetTradeOffs', () => {
    it('lists every workload issuer kind and "not a workload issuer", each with its pros and cons', () => {
        render(<PresetTradeOffs selected={null} />);
        const box = screen.getByTestId('trade-offs-presets');
        expect(within(box).getAllByTestId(/^trade-off-[a-z_]+$/).map((row) => row.dataset.testid)).toEqual(
            [...WORKLOAD_KINDS, 'none'].map((option) => `trade-off-${option}`),
        );
        for (const kind of WORKLOAD_KINDS) {
            expect(within(box).getByTestId(`trade-off-${kind}`)).toHaveTextContent(WORKLOAD_PRESETS[kind].label);
            expect(within(box).getByTestId(`trade-off-${kind}-pros`).textContent).toMatch(/^Pros: .+/);
            expect(within(box).getByTestId(`trade-off-${kind}-cons`).textContent).toMatch(/^Cons: .+/);
            expect(within(box).getByTestId(`trade-off-${kind}-facts`).textContent).toMatch(/Works .+Stages: .+Report: .+/);
        }
        expect(within(box).getByTestId('trade-off-none')).toHaveAttribute('data-selected', 'true');
        expect(within(box).getByTestId('trade-off-none')).toHaveTextContent(/authenticates no agent/);
    });

    it('says the exchange-only kinds work at the token exchange only', () => {
        render(<PresetTradeOffs selected="aws_iam" />);
        expect(screen.getByTestId('trade-off-aws_iam')).toHaveAttribute('data-selected', 'true');
        expect(screen.getByTestId('trade-off-aws_iam-facts')).toHaveTextContent(/token exchange/);
        expect(screen.getByTestId('trade-off-entra-facts')).toHaveTextContent(/token exchange/);
        expect(screen.getByTestId('trade-offs-note')).toHaveTextContent(/Entra and AWS IAM/);
    });

    it('links the guide and the chosen kind\'s own setup page', () => {
        render(<PresetTradeOffs selected="kubernetes" />);
        const links = screen.getAllByRole('link');
        expect(links.map((a) => a.getAttribute('href'))).toEqual([CHOOSING_IDENTITY_URL, presetGuideUrl('kubernetes')]);
        expect(links[1]).toHaveTextContent(/Set up Kubernetes service account/);
    });
});
