/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings -> Keys in the Community build: retiring the keying version, the
 * one that keys the asserted run and session ids, splits them only with the
 * box ticked and the danger dialog confirmed. The cases are shared with the
 * Enterprise build (`test/configuration/keysSplit`).
 */

import { vi } from 'vitest';
import { render } from '@testing-library/react';

const doubles = vi.hoisted(() => () => import('../../../test/configuration/keysSplit'));
vi.mock('../../../hooks/useAuth', async () => (await doubles()).authModule());

import KeysSettingsTab from '../KeysSettingsTab';
import { ConfirmationProvider } from '../../common/ConfirmationDialog';
import { describeKeyingVersionRetirement } from '../../../test/configuration/keysSplit';

describeKeyingVersionRetirement('Community', () => {
    render(<ConfirmationProvider><KeysSettingsTab /></ConfirmationProvider>);
});
