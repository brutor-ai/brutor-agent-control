/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { SlotProvider } from '../../../app/SlotProvider';
import AddressReach from '../AddressReach';

const SLOTS = { 'address.reach': [{ id: 'x', render: ({ url }: { url: string }) => <p>{url}</p> }] };
const shown = (urls: (string | null | undefined)[], slots = {}) =>
    [...render(<SlotProvider slots={slots}><AddressReach urls={urls} /></SlotProvider>).container.querySelectorAll('p')].map((p) => p.textContent);

/** The forms where an administrator types the address of a service that is called. */
const FORMS = [
    'mcp/config/server/ServerForm.tsx', 'llm/config/LLModelForm.tsx', 'a2a/AgentCardCreateDialog.tsx', 'a2a/AgentCardImportModal.tsx', 'a2a/AgentCardEditDialog.tsx',
    'idp/IdPServerForm.tsx', 'audit-export/AuditExportForm.tsx', 'configuration/NotificationSettingsTab.tsx', 'configuration/SearchConfigurationTab.tsx',
];

describe('which way an address of a form is reached', () => {
    it('is nothing where nobody contributes it', () => {
        const { container } = render(<AddressReach urls={['https://a.example/x']} />);
        expect(container).toBeEmptyDOMElement();
    });

    it('is asked once for each host and port, and not for what is no address', () => {
        expect(shown(['https://a.example/x', 'https://ada:secret@a.example/y', 'https://a.example:8443/', 'https://', 'spiffe://a.example', '', null, undefined], SLOTS))
            .toEqual(['https://a.example', 'https://a.example:8443']);
    });

    it.each(FORMS)('is in %s', (file) => {
        expect(readFileSync(resolve(__dirname, '../..', file), 'utf8')).toMatch(/<AddressReach [^>]*urls=/);
    });
});
