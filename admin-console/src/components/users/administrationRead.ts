/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** What the parts of Admin Users & Roles ask for first; one is enough for the section. */
export const ADMIN_USER_READ = 'admin:user:read';
export const ROLES_READ = 'roles:read';
export const ADMINISTRATION_READ: readonly string[] = [ADMIN_USER_READ, ROLES_READ, 'service_account:read'];
