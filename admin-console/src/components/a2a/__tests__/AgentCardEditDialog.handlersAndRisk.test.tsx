/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A skill's handler, limits and risk classes in the card dialog are the
 * gateway's settings of the skill, never members of the card:
 *
 *   - there is no "acknowledge without executing" handler: no handler means
 *     the gateway refuses an inbound call;
 *   - the stored settings (keyed by skill id) are shown and edited, and the
 *     save sends them as `skill_settings`, keyed by skill id;
 *   - the card body sent is the published card: each skill carries only its
 *     A2A members, and no `region`;
 *   - the region is edited on General and sent beside the card.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, cleanup, fireEvent, waitFor, within } from '@testing-library/react';

const updateA2AAgentCard = vi.fn().mockResolvedValue({});
const gateway = {
    gatewayClient: {
        listGuardrailConfigs: vi.fn().mockResolvedValue({ guardrails: [] }),
        updateA2AAgentCard,
    },
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => true }) }));

import { AgentCardEditDialog } from '../AgentCardEditDialog';
import type { AgentCardDetailResponse } from '../../../lib/a2aTypes';

/** Member names no published card may carry. */
const GATEWAY_SETTINGS = /region|handler|rate|timeout|classification|risk|enabled/i;

const CARD = {
    id: 'card-1',
    name: 'Billing agent',
    version: '1.0',
    description: '',
    trust_tier: 'unsigned',
    enabled: true,
    region: 'eu-west-1',
    card_json: {
        name: 'Billing agent', version: '1.0', description: '',
        supportedInterfaces: [{ url: 'https://a.test', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
        capabilities: {}, defaultInputModes: ['text/plain'], defaultOutputModes: ['text/plain'],
        skills: [
            { id: 'refund', name: 'Refund', description: 'Issue a refund', tags: ['money'], examples: ['refund 3'] },
            { id: 'read', name: 'Read', description: 'Read an invoice', tags: [] },
        ],
    },
    skill_settings: {
        refund: { handler_type: 'skill', handler_ref: 'refund-skill', timeout_secs: 20, risk_classes: ['destructive'] },
    },
    capabilities: [
        { capability_name: 'Refund', skill_id: 'refund', handler_type: 'skill', risk_classes: ['destructive'] },
        { capability_name: 'Read', skill_id: 'read', handler_type: null, risk_classes: null },
    ],
} as unknown as AgentCardDetailResponse;

afterEach(() => {
    cleanup();
    updateA2AAgentCard.mockClear();
});

function openCapabilities() {
    render(<AgentCardEditDialog initial={CARD} onClose={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Capabilities' }));
}

function keys(v: unknown, out: string[] = []): string[] {
    if (Array.isArray(v)) v.forEach(x => keys(x, out));
    else if (v && typeof v === 'object') {
        for (const [k, x] of Object.entries(v)) {
            out.push(k);
            keys(x, out);
        }
    }
    return out;
}

type SavedBody = {
    skill_settings: unknown;
    region: unknown;
    card_json: { skills: Array<Record<string, unknown>> };
};

async function saved(): Promise<SavedBody> {
    fireEvent.click(screen.getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(updateA2AAgentCard).toHaveBeenCalledTimes(1));
    return (updateA2AAgentCard.mock.calls[0] as [string, SavedBody])[1];
}

describe('AgentCardEditDialog: the gateway settings of a skill', () => {
    it('offers no acknowledging no-op handler', () => {
        openCapabilities();
        const options = screen.getAllByRole('option').map(o => o.textContent);
        expect(options).toContain('No handler — inbound calls are refused');
        expect(options.some(o => /noop|acknowledge/i.test(o ?? ''))).toBe(false);
    });

    it('edits the settings by skill id and sends them beside a card that carries none', async () => {
        openCapabilities();
        expect(screen.getAllByLabelText('Skill id').map(i => (i as HTMLInputElement).value)).toEqual(['refund', 'read']);
        expect(screen.getAllByLabelText('Handler ref').map(i => (i as HTMLInputElement).value)).toEqual(['refund-skill', '']);
        const [, readRisk] = screen.getAllByTestId('risk-override');
        expect(readRisk).toHaveTextContent('Not declared: the gateway treats the risk as unknown.');
        fireEvent.click(within(readRisk).getByLabelText('Declare'));
        fireEvent.click(within(screen.getAllByTestId('risk-override')[1]).getByLabelText('read_only'));
        const body = await saved();
        expect(body.skill_settings).toEqual({
            refund: { handler_type: 'skill', handler_ref: 'refund-skill', timeout_secs: 20, risk_classes: ['destructive'] },
            read: { risk_classes: ['read_only'] },
        });
        expect(body.region).toBe('eu-west-1');
        expect(body.card_json.skills).toEqual([
            { id: 'refund', name: 'Refund', description: 'Issue a refund', tags: ['money'], examples: ['refund 3'] },
            { id: 'read', name: 'Read', description: 'Read an invoice', tags: [] },
        ]);
        expect(keys(body.card_json).filter(k => GATEWAY_SETTINGS.test(k))).toEqual([]);
    });

    it('sends the region the administrator edits, and clears it when emptied', async () => {
        render(<AgentCardEditDialog initial={CARD} onClose={vi.fn()} onSaved={vi.fn()} />);
        fireEvent.change(screen.getByLabelText('Region'), { target: { value: '' } });
        const body = await saved();
        expect(body.region).toBeNull();
    });

    it('a skill switched off is sent as not enabled', async () => {
        openCapabilities();
        fireEvent.click(screen.getAllByLabelText(/Enabled \(off: published, never called\)/)[1]);
        const body = await saved();
        expect(body.skill_settings).toMatchObject({ read: { enabled: false } });
    });
});
