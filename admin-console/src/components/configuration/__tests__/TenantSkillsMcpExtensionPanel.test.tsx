/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Tenant → Agent Skills: the MCP Skills extension (Beta), off by
 * default, saved alone, with what it is (ext-skills v0.1.0, read-only, only
 * distribution-enabled and cleared versions).
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import TenantSkillsMcpExtensionPanel from '../TenantSkillsMcpExtensionPanel';

const client = { updateSkillsMcpExtension: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

beforeEach(() => vi.clearAllMocks());
afterEach(cleanup);

describe('TenantSkillsMcpExtensionPanel', () => {
    it('is off by default and says what the extension is', () => {
        render(<TenantSkillsMcpExtensionPanel tenant={{ id: 'default' }} />);
        expect(screen.getByTestId('tenant-skills-mcp-switch')).not.toBeChecked();
        expect(screen.getByTestId('tenant-skills-mcp-state')).toHaveTextContent('Off');
        expect(screen.getByTestId('tenant-skills-mcp-beta')).toHaveTextContent('Beta');
        const help = screen.getByTestId('tenant-skills-mcp-help');
        expect(help).toHaveTextContent('ext-skills v0.1.0');
        expect(help).toHaveTextContent('read-only');
        expect(help).toHaveTextContent('Only versions whose standard distribution is on and that admission clears are served');
        expect(screen.getByTestId('tenant-skills-mcp-facts')).toHaveTextContent('off by default');
    });

    it('shows the stored switch', () => {
        render(<TenantSkillsMcpExtensionPanel tenant={{ id: 'default', skills_mcp_extension: true }} />);
        expect(screen.getByTestId('tenant-skills-mcp-switch')).toBeChecked();
    });

    it('saves the switch alone and reports it as saved', async () => {
        client.updateSkillsMcpExtension.mockResolvedValue(true);
        const onSaved = vi.fn();
        render(<TenantSkillsMcpExtensionPanel tenant={{ id: 'default', skills_mcp_extension: false }} onSaved={onSaved} />);
        fireEvent.click(screen.getByTestId('tenant-skills-mcp-switch'));
        await waitFor(() => expect(client.updateSkillsMcpExtension).toHaveBeenCalledWith(true));
        expect(await screen.findByTestId('tenant-skills-mcp-notice')).toHaveTextContent('on');
        expect(screen.getByTestId('tenant-skills-mcp-switch')).toBeChecked();
        expect(onSaved).toHaveBeenCalledWith(true);
    });

    it('keeps the stored value and says why when the save is refused', async () => {
        client.updateSkillsMcpExtension.mockRejectedValue(new Error('Insufficient permissions'));
        render(<TenantSkillsMcpExtensionPanel tenant={{ id: 'default', skills_mcp_extension: false }} />);
        fireEvent.click(screen.getByTestId('tenant-skills-mcp-switch'));
        expect(await screen.findByTestId('tenant-skills-mcp-error')).toHaveTextContent('Insufficient permissions');
        expect(screen.getByTestId('tenant-skills-mcp-switch')).not.toBeChecked();
    });
});
