/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Network tab says what the Control Plane enforces: public destinations
 * only, private networks are operator-only. It never suggests a private
 * network as an example.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import SkillEgressEditor from '../SkillEgressEditor';

afterEach(cleanup);

describe('SkillEgressEditor', () => {
    it('says private networks are operator-only and names the setting', () => {
        render(<SkillEgressEditor rules={[]} readOnly={false} />);
        const hint = screen.getByTestId('skill-egress-operator-only');
        expect(hint.textContent).toContain('operator-only');
        expect(hint.textContent).toContain('BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS');
        // What the operator setting allows: declared networks and names, and
        // nothing else private; metadata only exactly; loopback never.
        expect(hint.textContent).toMatch(/networks and names the operator declared/);
        expect(hint.textContent).toMatch(/only inside/);
        expect(hint.textContent).toMatch(/metadata address only when the operator declared exactly that address/);
        expect(hint.textContent).toMatch(/[Ll]oopback never/);
        expect(screen.getByTestId('skill-egress-editor').textContent).not.toMatch(/unless a network rule names a private/);
    });

    it('suggests a public network, not a private one', () => {
        render(<SkillEgressEditor rules={[{ cidr: '8.8.4.0/24', ports: [443] }]} readOnly={false} />);
        fireEvent.change(screen.getByLabelText('Kind of rule 1'), { target: { value: 'cidr' } });
        const input = screen.getByLabelText('Host or network of rule 1');
        fireEvent.change(input, { target: { value: '' } });
        const placeholder = input.getAttribute('placeholder') ?? '';
        expect(placeholder).not.toMatch(/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/);
        expect(placeholder).toBe('8.8.4.0/24');
    });
});
