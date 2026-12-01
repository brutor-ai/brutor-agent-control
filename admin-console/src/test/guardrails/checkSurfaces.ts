/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The surfaces a check may name and a save may add, as a Community Control
 * Plane answers them with the guardrail configurations.
 */

import { ALL_CHECK_SURFACES, type CheckSurfaceVocabulary } from '../../lib/guardrailTypes';

export const COMMUNITY_CHECK_SURFACES: CheckSurfaceVocabulary = { stored: ALL_CHECK_SURFACES, selectable: ALL_CHECK_SURFACES };

/** The two fields of the list and detail answers. */
export const COMMUNITY_CHECK_SURFACE_FIELDS = {
    check_surfaces: [...ALL_CHECK_SURFACES],
    selectable_check_surfaces: [...ALL_CHECK_SURFACES],
};
