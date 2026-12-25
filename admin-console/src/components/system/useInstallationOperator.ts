/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { useAuth } from '../../hooks/useAuth';

/**
 * Whether the signed-in administrator operates what the whole installation
 * shares: the system administrator where the installation has one, else the
 * tenant's administrator. The Control Plane decides and says it on the
 * administrator of every answer that starts or restores a session (each
 * sign-in step and `/v1/admin/users/me`: `is_installation_operator`), and
 * this is the one place the console reads it. A session that does not say is
 * not taken for the operator.
 */
export function useInstallationOperator(): boolean {
    const { user } = useAuth();
    return user?.is_installation_operator === true;
}
