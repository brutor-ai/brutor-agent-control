/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * End Users list — what the page gives the items of its `end-users.notices`
 * and `end-users.user-sections` slots (the Portal's sign-in security is
 * one): the notices are shown above the list and the sections in a user's
 * details dialog, given the user's id and name; with nothing contributed the
 * page shows neither.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';

vi.mock('../../../hooks/useGateway', async () => (await import('../../../test/users/endUsersListTab')).useGatewayModule());

import EndUsersListTab from '../EndUsersListTab';
import { SlotProvider } from '../../../app/SlotProvider';
import type { EndUserRef } from '../../../app/slots';
import { ALICE, mockGateway, resetEndUsersList } from '../../../test/users/endUsersListTab';

const given: { user?: EndUserRef; noticeProps?: unknown; sectionProps?: string[] } = {};

const slots = {
    'end-users.notices': [
        {
            id: 'n',
            render: (props: unknown) => {
                given.noticeProps = props;
                return <div>a notice</div>;
            },
        },
    ],
    'end-users.user-sections': [
        {
            id: 's',
            render: (props: { user: EndUserRef }) => {
                const { user } = props;
                given.user = user;
                given.sectionProps = Object.keys(props);
                return <section aria-label="contributed">{`section of ${user.username}`}</section>;
            },
        },
    ],
};

beforeEach(() => {
    resetEndUsersList([ALICE]);
    mockGateway.fetchEndUserDetails.mockResolvedValue(ALICE);
    delete given.user;
    delete given.noticeProps;
    delete given.sectionProps;
});

afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('EndUsersListTab — contributed notices and user sections', () => {
    it('shows the notices above the list, given nothing', async () => {
        render(
            <SlotProvider slots={slots}>
                <EndUsersListTab />
            </SlotProvider>,
        );
        await screen.findByText('Alice A');
        expect(screen.getByText('a notice')).toBeInTheDocument();
        expect(given.noticeProps).toBeUndefined();
    });

    it("gives a section the user's id and name in the details dialog", async () => {
        render(
            <SlotProvider slots={slots}>
                <EndUsersListTab />
            </SlotProvider>,
        );
        await screen.findByText('Alice A');
        expect(screen.queryByText('section of alice')).toBeNull();
        fireEvent.click(screen.getByTitle('View Details'));
        await screen.findByText('section of alice');
        expect(given.user).toEqual({ id: ALICE.id, username: ALICE.username });
        expect(given.sectionProps).toEqual(['user']);
    });

    it('shows neither with nothing contributed', async () => {
        render(<EndUsersListTab />);
        await screen.findByText('Alice A');
        fireEvent.click(screen.getByTitle('View Details'));
        await screen.findByText('User Details');
        expect(screen.queryByText('a notice')).toBeNull();
        expect(screen.queryByRole('region', { name: 'contributed' })).toBeNull();
    });
});
