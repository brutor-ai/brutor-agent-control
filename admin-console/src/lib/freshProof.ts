/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { components } from './generated/control-plane-api';
import type { PasskeyAnswer } from './passkey';

/** A proof of now that it is the person: what the browser answered about a passkey, a code, or the password of who has neither. */
export type FreshProof = { passkey: PasskeyAnswer } | { code: string } | { current_password: string };

/** What a proof is for: it proves nothing else. */
export type ProvedAct = components['schemas']['ProofRequest']['act'];
