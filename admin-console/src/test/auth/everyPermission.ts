/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** `hooks/useAuth` of an administrator whose role holds everything: for the test of a page that is not about roles. */
export const everyPermissionModule = () => ({ useAuth: () => ({ hasPermission: () => true }) });
