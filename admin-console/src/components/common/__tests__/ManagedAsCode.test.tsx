/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Managed as code": the badge of a resource a configuration stack owns and
 * the warning before the console changes one. The ownership read is
 * advisory: a refusal (403), a missing route (404) or a malformed answer
 * marks nothing and blocks nothing.
 */

import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

import { ManagedAsCodeBadge, ManagedAsCodeBanner } from '../ManagedAsCode';
import { useManagedEditGuard } from '../../../hooks/useManagedEditGuard';
import { useConfigOwnership } from '../../../hooks/useConfigOwnership';
import { parseConfigOwnership } from '../../../lib/configOwnership';
import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const owned = (resourceId: string, stack = 'lending') =>
    parseConfigOwnership({ resources: [{ kind: 'Guardrail', name: `name-${resourceId}`, resource_id: resourceId, stack }] });

/** A page in miniature: a row per id with the badge, an Edit and a Delete button behind the guard. */
const Page: React.FC<{ client: unknown; ids: string[]; onEdit: (id: string) => void; onDelete: (id: string) => void }> = ({ client, ids, onEdit, onDelete }) => {
    const ownership = useConfigOwnership('Guardrail', client);
    const managed = useManagedEditGuard();
    return (
        <div>
            {ids.map((id) => (
                <div key={id} data-testid={`row-${id}`}>
                    <span>{id}</span>
                    <ManagedAsCodeBadge owner={ownership.ownerOf(id)} />
                    <button onClick={() => managed.guard(ownership.ownerOf(id), 'edit', () => onEdit(id))}>edit {id}</button>
                    <button onClick={() => managed.guard(ownership.ownerOf(id), 'delete', () => onDelete(id))}>delete {id}</button>
                </div>
            ))}
            {managed.dialog}
        </div>
    );
};

afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('ManagedAsCodeBadge', () => {
    it('marks an owned resource with its stack, and draws nothing for an unowned one', () => {
        const owner = owned('g1').resources[0];
        const { rerender } = render(<ManagedAsCodeBadge owner={owner} />);
        const badge = screen.getByTestId('managed-as-code-badge');
        expect(badge).toHaveTextContent('Managed as code');
        expect(badge).toHaveTextContent('lending');
        expect(badge).toHaveAttribute('aria-label', 'Managed as code (stack lending)');
        rerender(<ManagedAsCodeBadge owner={undefined} />);
        expect(screen.queryByTestId('managed-as-code-badge')).toBeNull();
    });

    it('the banner says the same, or nothing', () => {
        const { rerender } = render(<ManagedAsCodeBanner owner={owned('g1').resources[0]} />);
        expect(screen.getByRole('note')).toHaveTextContent('Managed as code (stack lending)');
        rerender(<ManagedAsCodeBanner owner={undefined} />);
        expect(screen.queryByRole('note')).toBeNull();
    });
});

describe('useConfigOwnership and the edit warning', () => {
    it('asks for the kind, badges the owned row only, and edits an owned one only after "Edit anyway"', async () => {
        const client = { fetchConfigOwnership: vi.fn().mockResolvedValue(owned('g1')) };
        const onEdit = vi.fn();
        render(<Page client={client} ids={['g1', 'g2']} onEdit={onEdit} onDelete={vi.fn()} />);
        await waitFor(() => expect(screen.getAllByTestId('managed-as-code-badge')).toHaveLength(1));
        expect(client.fetchConfigOwnership).toHaveBeenCalledWith('Guardrail');
        expect(screen.getByTestId('row-g1')).toContainElement(screen.getByTestId('managed-as-code-badge'));

        // Unowned: no question.
        fireEvent.click(screen.getByText('edit g2'));
        expect(onEdit).toHaveBeenCalledWith('g2');

        // Owned: the warning first; Cancel edits nothing.
        onEdit.mockClear();
        fireEvent.click(screen.getByText('edit g1'));
        expect(screen.getByText('Edit a resource managed as code?')).toBeInTheDocument();
        expect(screen.getByText(/configuration stack "lending" owns it/)).toBeInTheDocument();
        expect(onEdit).not.toHaveBeenCalled();
        fireEvent.click(screen.getByText('Cancel'));
        expect(screen.queryByText('Edit a resource managed as code?')).toBeNull();
        expect(onEdit).not.toHaveBeenCalled();

        // Edit anyway: the edit goes on, once.
        fireEvent.click(screen.getByText('edit g1'));
        fireEvent.click(screen.getByText('Edit anyway'));
        expect(onEdit).toHaveBeenCalledTimes(1);
        expect(onEdit).toHaveBeenCalledWith('g1');
        expect(screen.queryByText('Edit a resource managed as code?')).toBeNull();
    });

    it('asks before a delete of an owned resource', async () => {
        const client = { fetchConfigOwnership: vi.fn().mockResolvedValue(owned('g1')) };
        const onDelete = vi.fn();
        render(<Page client={client} ids={['g1']} onEdit={vi.fn()} onDelete={onDelete} />);
        await screen.findByTestId('managed-as-code-badge');
        fireEvent.click(screen.getByText('delete g1'));
        expect(screen.getByText('Delete a resource managed as code?')).toBeInTheDocument();
        expect(screen.getByText(/creates it again/)).toBeInTheDocument();
        expect(onDelete).not.toHaveBeenCalled();
        fireEvent.click(screen.getByText('Delete anyway'));
        expect(onDelete).toHaveBeenCalledWith('g1');
    });

    it.each([
        ['403', new GatewayAPIError('Permission required', 403)],
        ['404', new GatewayAPIError('Not Found', 404)],
        ['a network failure', new TypeError('Failed to fetch')],
    ])('a %s from the ownership read shows no badge and does not block editing', async (_what, error) => {
        const client = { fetchConfigOwnership: vi.fn().mockRejectedValue(error) };
        const onEdit = vi.fn();
        render(<Page client={client} ids={['g1']} onEdit={onEdit} onDelete={vi.fn()} />);
        await waitFor(() => expect(client.fetchConfigOwnership).toHaveBeenCalled());
        expect(screen.queryByTestId('managed-as-code-badge')).toBeNull();
        fireEvent.click(screen.getByText('edit g1'));
        expect(onEdit).toHaveBeenCalledWith('g1');
        expect(screen.queryByText('Edit a resource managed as code?')).toBeNull();
    });

    it('holds what the read rejected with, and whether it was the permission or the route', async () => {
        const seen: Array<{ failure: unknown; forbidden: boolean }> = [];
        const Probe: React.FC<{ client: unknown }> = ({ client }) => {
            const { failure, forbidden } = useConfigOwnership('Guardrail', client);
            seen.push({ failure, forbidden });
            return null;
        };
        const refused = new GatewayAPIError('Permission required', 403);
        render(<Probe client={{ fetchConfigOwnership: vi.fn().mockRejectedValue(refused) }} />);
        await waitFor(() => expect(seen[seen.length - 1]).toEqual({ failure: refused, forbidden: true }));
        cleanup();
        seen.length = 0;
        const broken = new TypeError('Failed to fetch');
        render(<Probe client={{ fetchConfigOwnership: vi.fn().mockRejectedValue(broken) }} />);
        await waitFor(() => expect(seen[seen.length - 1]).toEqual({ failure: broken, forbidden: false }));
    });

    it('a client without the method (a page test, an older composition) asks nothing and marks nothing', () => {
        const onEdit = vi.fn();
        render(<Page client={undefined} ids={['g1']} onEdit={onEdit} onDelete={vi.fn()} />);
        fireEvent.click(screen.getByText('edit g1'));
        expect(onEdit).toHaveBeenCalledWith('g1');
        expect(screen.queryByTestId('managed-as-code-badge')).toBeNull();
    });
});
