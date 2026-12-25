/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// The pages of what the installation shares, for the administrator of an
// installation that has no system administrator: it operates them, from the
// moment it signs in (`src/test/operatorConsole.tsx` says how it is asked).

import { vi } from 'vitest';

vi.mock('reactflow/dist/style.css', () => ({}));
vi.mock('../../monitoring/MissionControlDashboard', () => ({ default: () => null }));

import { describeSystemPages, recordedSessions } from '../../../test/operatorConsole';

const sessions = recordedSessions('tests/fixtures/session_answers_community.json', 'the pages of the operator');

describeSystemPages('a tenant administrator alone', {
    answers: sessions.tenant_administrator_alone,
    operates: true,
    address: '/',
    extensions: [],
});
