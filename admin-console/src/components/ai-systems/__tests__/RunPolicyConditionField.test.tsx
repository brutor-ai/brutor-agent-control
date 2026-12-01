/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import RunPolicyConditionField from '../RunPolicyConditionField';
import { parseConditionSchema } from '../../../lib/runPolicyChecks';

const SCHEMA = parseConditionSchema({
    functions: ['has'],
    profiles: [{ name: 'run_policy_rule', variables: [{ name: 'action', members: [{ name: 'args', type: 'map' }] }] }],
});

function field(props: Partial<React.ComponentProps<typeof RunPolicyConditionField>> = {}) {
    const onChange = vi.fn();
    render(<RunPolicyConditionField name="rule" title="Condition (advanced)" profile="run_policy_rule" value="" onChange={onChange} schema={SCHEMA} problems={[]} {...props} />);
    return onChange;
}

describe('RunPolicyConditionField', () => {
    it('is collapsed until opened', () => {
        field();
        expect(screen.queryByTestId('rp-cond-rule-text')).toBeNull();
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        expect(screen.getByTestId('rp-cond-rule-text')).toBeInTheDocument();
    });

    it('is open when it holds a condition, and cannot be hidden while it has a problem', () => {
        field({ value: 'has(action.args.a)', problems: ['no such key'] });
        expect(screen.getByTestId('rp-cond-rule-text')).toHaveValue('has(action.args.a)');
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        expect(screen.getByTestId('rp-cond-rule-text')).toBeInTheDocument();
        expect(screen.getByTestId('rp-cond-rule-problem')).toHaveTextContent('no such key');
    });

    it('reports typing as typed', () => {
        const onChange = field();
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        fireEvent.change(screen.getByTestId('rp-cond-rule-text'), { target: { value: ' a > 1 ' } });
        expect(onChange).toHaveBeenCalledWith(' a > 1 ');
    });

    it('shows what a condition can read on request', () => {
        field();
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        expect(screen.queryByTestId('rp-cond-help')).toBeNull();
        fireEvent.click(screen.getByTestId('rp-cond-rule-help-toggle'));
        expect(screen.getByTestId('rp-cond-var-action')).toHaveTextContent('args (map)');
    });
});
