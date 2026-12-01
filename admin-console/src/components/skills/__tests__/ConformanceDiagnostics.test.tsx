/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The conformance report as per-rule diagnostics, from the import dialog (a zip, dry run) and the skill page. */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

import AgentSkillImportModal from '../AgentSkillImportModal';
import SkillConformancePanel from '../SkillConformancePanel';
import type { ConformanceUploadReport } from '../../../lib/skillAdmission';

const client = { getAgentSkillConformance: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const UP = { repository: 'https://github.com/agentskills/agentskills', revision: '83021e2aaaaaaaaaaaa' };

const REPORT: ConformanceUploadReport = {
    upstream: UP,
    conforms: false,
    archives: [{
        zip_filename: 'refund.zip',
        conforms: false,
        diagnostics: [{ rule: 'archive.entry_type', source: 'brutor', path: 'link', message: 'symbolic links are refused' }],
        skills: [{
            folder: 'refund',
            directory: 'refund',
            name: 'refund',
            conforms: false,
            has_settings: false,
            version: null,
            files_count: 1,
            diagnostics: [{ rule: 'name.consecutive_hyphens', source: 'agentskills', field: 'name', path: 'SKILL.md', message: 'name has consecutive hyphens' }],
        }],
        unassigned_files: [],
        ignored_files: [],
    }],
};

afterEach(cleanup);

describe('import dialog: Check format', () => {
    it('shows each rule broken with its source, field, path and message, and writes nothing', async () => {
        const onCheck = vi.fn().mockResolvedValue(REPORT);
        const onImport = vi.fn();
        render(<AgentSkillImportModal onClose={() => {}} onImport={onImport} onImportComplete={() => {}} onCheck={onCheck} />);
        expect(screen.getByTestId('skill-import-check')).toBeDisabled();

        const input = document.querySelector('input[type="file"]');
        if (!(input instanceof HTMLInputElement)) throw new Error('no file input');
        fireEvent.change(input, { target: { files: [new File(['x'], 'refund.zip')] } });
        fireEvent.click(screen.getByTestId('skill-import-check'));

        const skillRows = await screen.findAllByTestId('conformance-diagnostic');
        expect(skillRows).toHaveLength(2);
        const rule = skillRows.find((r) => within(r).queryByText('name.consecutive_hyphens'));
        if (!rule) throw new Error('no skill diagnostic');
        expect(within(rule).getByTestId('diagnostic-source')).toHaveTextContent('Agent Skills spec');
        expect(within(rule).getByTestId('diagnostic-field')).toHaveTextContent('name');
        expect(within(rule).getByTestId('diagnostic-path')).toHaveTextContent('SKILL.md');
        expect(within(rule).getByTestId('diagnostic-message')).toHaveTextContent('consecutive hyphens');
        expect(screen.getByText('archive.entry_type')).toBeInTheDocument();
        expect(screen.getAllByTestId('diagnostic-source').map((n) => n.textContent)).toContain('Brutor');
        expect(screen.getByTestId('conformance-report')).toHaveTextContent('Nothing was imported');
        expect(onCheck).toHaveBeenCalledTimes(1);
        expect(onImport).not.toHaveBeenCalled();
    });

    it('offers no check where the host gives none', () => {
        render(<AgentSkillImportModal onClose={() => {}} onImport={vi.fn()} onImportComplete={() => {}} />);
        expect(screen.queryByTestId('skill-import-check')).toBeNull();
    });
});

describe('skill page: Conformance', () => {
    it('shows the diagnostics of the stored version', async () => {
        client.getAgentSkillConformance.mockResolvedValue({
            upstream: UP, skill_id: 's1', name: 'refund', version: '1.0.0', status: 'draft', conforms: false,
            diagnostics: [{ rule: 'compatibility.too_long', source: 'agentskills', field: 'compatibility', message: 'too long' }],
        });
        render(<SkillConformancePanel skillId="s1" version="1.0.0" />);
        await waitFor(() => expect(screen.getByTestId('conformance-verdict')).toHaveTextContent('does not conform'));
        expect(screen.getByTestId('diagnostic-rule')).toHaveTextContent('compatibility.too_long');
        expect(client.getAgentSkillConformance).toHaveBeenCalledWith('s1');
    });

    it('says a conforming version conforms and lists nothing', async () => {
        client.getAgentSkillConformance.mockResolvedValue({ upstream: UP, skill_id: 's1', name: 'refund', version: '1.0.0', status: 'draft', conforms: true, diagnostics: [] });
        render(<SkillConformancePanel skillId="s1" version="1.0.0" />);
        await waitFor(() => expect(screen.getByTestId('conformance-verdict')).toHaveTextContent('conforms to the Agent Skills format'));
        expect(screen.queryByTestId('conformance-diagnostic')).toBeNull();
    });
});
