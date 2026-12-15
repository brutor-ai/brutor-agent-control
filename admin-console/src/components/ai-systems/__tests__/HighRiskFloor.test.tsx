/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The high-risk floor box on the Lifecycle rail. It is drawn on every
 * system on purpose (an operator on a minimal-risk system still learns the
 * floor exists), but on a system it does not govern it must read as "what
 * a high-risk system would need", never as a label on this system: a risk
 * class that is not set is not high.
 */

import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { StageDiagram } from '../ContractLifecycleDiagram';

describe('the high-risk floor box', () => {
    it('on a system whose risk class is not set, says it does not apply and why', () => {
        render(<StageDiagram currentStage="proposed" riskTier={null} />);
        const box = screen.getByTestId('high-risk-floor');
        expect(box).toHaveAttribute('data-applies', 'false');
        expect(box).toHaveTextContent(/^If this system were high-risk/i);
        expect(screen.getByTestId('high-risk-floor-standing')).toHaveTextContent(
            'Does not apply to this system: its risk class is not set.',
        );
        expect(box).not.toHaveTextContent(/applies to this system/i);
    });

    it('on a lower EU tier, names the tier it has', () => {
        render(<StageDiagram currentStage="proposed" riskTier="limited" />);
        expect(screen.getByTestId('high-risk-floor')).toHaveTextContent(/^If this system were high-risk/i);
        expect(screen.getByTestId('high-risk-floor-standing')).toHaveTextContent(
            'Does not apply to this system: its EU AI Act risk tier is limited.',
        );
    });

    it('on a high-risk system, states the floor as this system’s and draws no hypothetical', () => {
        render(<StageDiagram currentStage="proposed" riskTier="high" />);
        const box = screen.getByTestId('high-risk-floor');
        expect(box).toHaveTextContent(/^High-risk \(EU AI Act: high or unacceptable; Korea: high-impact\)/i);
        expect(box).toHaveTextContent(/applies to this system/i);
        expect(box).not.toHaveTextContent(/if this system were/i);
        expect(screen.queryByTestId('high-risk-floor-standing')).toBeNull();
    });
});
