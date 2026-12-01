/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect } from 'vitest';

import { emptySkillDraft, publishedSkills, skillDrafts, skillSettingsOf, withV1Members } from '../agentCardSkills';
import type { AgentCardDetailResponse } from '../a2aTypes';

describe('agentCardSkills', () => {
    it('a published skill keeps only its A2A members, whatever the stored entry holds', () => {
        const current = { skills: [{ id: 'a', name: 'A', description: 'd', tags: ['t'], handler_type: 'skill', region: 'x' }] };
        const drafts = [{ ...emptySkillDraft(), id: 'a', name: 'A2', description: 'd2', handler_type: 'skill' as const, handler_ref: 'r' }];
        expect(publishedSkills(current, drafts)).toEqual([{ id: 'a', name: 'A2', description: 'd2', tags: ['t'] }]);
    });

    it('a new skill is published with empty tags; one without an id or name is not', () => {
        const drafts = [{ ...emptySkillDraft(), id: 'n', name: 'N' }, { ...emptySkillDraft(), name: 'no id' }];
        expect(publishedSkills({}, drafts)).toEqual([{ tags: [], id: 'n', name: 'N', description: '' }]);
    });

    it('settings are keyed by skill id and only what is set is sent', () => {
        const drafts = [
            { ...emptySkillDraft(), id: 'a', name: 'A', handler_type: 'multi_turn_demo' as const, handler_ref: 'dialog',
              rate_limit_per_hour: 5, data_classification: ['pii'], risk_classes: [] },
            { ...emptySkillDraft(), id: 'b', name: 'B' },
            { ...emptySkillDraft(), id: 'c', name: 'C', enabled: false, timeout_secs: 9 },
        ];
        expect(skillSettingsOf(drafts)).toEqual({
            a: { handler_type: 'multi_turn_demo', handler_ref: 'dialog', rate_limit_per_hour: 5,
                 data_classification: ['pii'], risk_classes: [] },
            c: { timeout_secs: 9, enabled: false },
        });
        expect(skillSettingsOf([{ ...emptySkillDraft(), id: 'b', name: 'B' }])).toBeNull();
    });

    it('drafts read the stored settings by skill id', () => {
        const card = {
            card_json: { skills: [{ id: 'a', name: 'A', description: 'd', tags: [] }] },
            skill_settings: { a: { handler_type: 'skill', handler_ref: 's', enabled: false, risk_classes: ['read_only'] } },
        } as unknown as AgentCardDetailResponse;
        expect(skillDrafts(card)).toEqual([{
            ...emptySkillDraft(), id: 'a', name: 'A', description: 'd', handler_type: 'skill', handler_ref: 's',
            enabled: false, risk_classes: ['read_only'],
        }]);
    });

    it('the body gets the members a v1.0 card must carry and loses those it has no place for', () => {
        const out = withV1Members({
            name: 'n', version: '1', region: 'eu', protocolVersion: '1.0', capabilities: [{ name: 'x' }],
            supportedInterfaces: [{ url: 'https://a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
        });
        expect(out).toEqual({
            name: 'n', version: '1', description: '', capabilities: {}, defaultInputModes: ['text/plain'],
            defaultOutputModes: ['text/plain'], skills: [],
            supportedInterfaces: [{ url: 'https://a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
        });
    });
});
