/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The mark of a published version whose repository holds other files now, and the button that imports them. */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import SkillRepositoryNotice from '../SkillRepositoryNotice';
import type { SkillRepositoryState } from '../../../lib/agentSkillTypes';


const changed: SkillRepositoryState = {
    state: 'changed', source_id: 'sks-1', source_name: 'team skills', commit_sha: 'c0ffee00c0ffee00c0ffee00', checked_at: '2026-12-30T10:00:00Z',
};

afterEach(cleanup);

describe('SkillRepositoryNotice', () => {
    it('says nothing while the files are the same', () => {
        const { container } = render(<SkillRepositoryNotice repository={{ ...changed, state: 'same' }} />);
        expect(container).toBeEmptyDOMElement();
    });

    it('names the source and the commit, explains itself, and imports once', async () => {
        let finish = () => {};
        const onImport = vi.fn(() => new Promise<void>((done) => { finish = done; }));
        render(<SkillRepositoryNotice repository={changed} onImport={onImport} />);
        const notice = screen.getByTestId('skill-repository-changed');
        expect(notice).toHaveTextContent('The repository has changed since this version');
        expect(notice).toHaveTextContent('team skills, commit c0ffee00c0ff');
        fireEvent.click(screen.getByTestId('skill-repository-help'));
        expect(screen.getByTestId('skill-repository-help-popover')).toHaveTextContent('changes something else in the repository is not reported');
        fireEvent.click(screen.getByTestId('skill-repository-import'));
        await waitFor(() => expect(screen.getByTestId('skill-repository-import')).toBeDisabled());
        fireEvent.click(screen.getByTestId('skill-repository-import'));
        expect(onImport).toHaveBeenCalledTimes(1);
        finish();
        await waitFor(() => expect(screen.getByTestId('skill-repository-import')).toBeEnabled());
    });

    it('is one line in a list', () => {
        render(<SkillRepositoryNotice compact repository={changed} />);
        expect(screen.getByTestId('skill-repository-changed')).toHaveTextContent(/^The repository has changed since this version$/);
        expect(screen.queryByTestId('skill-repository-import')).toBeNull();
    });
});
