/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the browser does for passkeys (WebAuthn). The Control Plane speaks JSON
 * with Base64 for bytes, the browser speaks buffers. The newer methods of
 * browsers that translate are not in all of them yet, nor in every password
 * manager that takes the browser's place.
 */

import { getRecord, getString, isRecord } from './narrow';

/** Something the person has to read; the browser's own message is for programmers. */
export class PasskeyNotUsed extends Error {}

/** The browser has them, at this address: it hides them where there is no secure page. */
export const canUsePasskeys = (): boolean =>
    window.isSecureContext && typeof window.PublicKeyCredential === 'function' && 'credentials' in navigator;

/** Why there are none here, in words; null where there are. The Control Plane says the same when asked. */
export function whyNoPasskeysHere(): string | null {
    const { protocol, hostname } = window.location;
    if (/^[\d.]+$/.test(hostname) || hostname.startsWith('[')) {
        return 'Browsers have no passkeys at a numeric address. Open the console by its name, or at localhost, or use an authenticator app.';
    }
    if (protocol !== 'https:' && hostname !== 'localhost' && !hostname.endsWith('.localhost')) {
        return (
            'Browsers have passkeys only at an https:// address, and at localhost. This console is open over plain http, ' +
            'so use an authenticator app here. You can add a passkey once the console has a certificate.'
        );
    }
    return canUsePasskeys() ? null : 'This browser cannot use passkeys. A newer version can, or another browser. An authenticator app works in every one.';
}

function toBytes(text: string): Uint8Array<ArrayBuffer> {
    const plain = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(plain, (letter) => letter.charCodeAt(0));
}

function toText(bytes: ArrayBuffer): string {
    const plain = Array.from(new Uint8Array(bytes), (byte) => String.fromCharCode(byte)).join('');
    return btoa(plain).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function known(options: unknown, key: string): PublicKeyCredentialDescriptor[] {
    const list: unknown = isRecord(options) ? options[key] : undefined;
    return (Array.isArray(list) ? (list as unknown[]) : []).map((one) => {
        const transports: unknown = isRecord(one) ? one.transports : undefined;
        return {
            type: 'public-key',
            id: toBytes(getString(one, 'id') ?? ''),
            ...(Array.isArray(transports) ? { transports: transports as AuthenticatorTransport[] } : {}),
        };
    });
}

const challengeOf = (options: unknown) => toBytes(getString(options, 'challenge') ?? '');

function inWords(error: unknown, adding: boolean): PasskeyNotUsed {
    const name = error instanceof Error || error instanceof DOMException ? error.name : '';
    if (name === 'InvalidStateError' && adding) return new PasskeyNotUsed('This device or security key has one of your passkeys already.');
    if (name === 'NotSupportedError' || name === 'ConstraintError') {
        return new PasskeyNotUsed('This device cannot hold a passkey for us: it has to check your fingerprint, your face or a PIN. Use another device, such as your phone.');
    }
    if (name === 'SecurityError') return new PasskeyNotUsed(whyNoPasskeysHere() ?? 'Passkeys do not work at this address. Open the console at its usual address.');
    return new PasskeyNotUsed(
        adding
            ? 'No passkey was added: the window was closed, it took too long, or the device has no fingerprint, face or PIN set up. You can try again.'
            : 'No passkey was used: the window was closed, it took too long, or there is none for you on this device. You can try again or use another way.',
    );
}

/** What a browser answered, for the Control Plane. */
export type PasskeyAnswer = Record<string, unknown>;

/** Make a passkey. The browser asks the person where: this device, a phone, a security key. */
export async function createPasskey(options: unknown): Promise<PasskeyAnswer> {
    const user = getRecord(options, 'user');
    let made: Credential | null;
    try {
        made = await navigator.credentials.create({
            publicKey: {
                ...(options as PublicKeyCredentialCreationOptions),
                challenge: challengeOf(options),
                user: {
                    id: toBytes(getString(user, 'id') ?? ''),
                    name: getString(user, 'name') ?? '',
                    displayName: getString(user, 'displayName') ?? '',
                },
                excludeCredentials: known(options, 'excludeCredentials'),
            },
        });
    } catch (error) {
        throw inWords(error, true);
    }
    if (made === null) throw inWords(null, true);
    const { rawId, response } = made as PublicKeyCredential;
    const answer = response as AuthenticatorAttestationResponse;
    return {
        id: toText(rawId),
        rawId: toText(rawId),
        type: 'public-key',
        // Missing in older password managers.
        transports: 'getTransports' in answer ? answer.getTransports() : [],
        response: {
            clientDataJSON: toText(answer.clientDataJSON),
            attestationObject: toText(answer.attestationObject),
        },
    };
}

/**
 * Use a passkey. With `quietly` the browser opens no window: it offers the
 * passkeys it has below the fields that say `webauthn`, and waits until one is
 * chosen or the signal ends it.
 */
export async function askForPasskey(options: unknown, quietly?: AbortSignal): Promise<PasskeyAnswer> {
    let given: Credential | null;
    try {
        given = await navigator.credentials.get({
            publicKey: {
                ...(options as PublicKeyCredentialRequestOptions),
                challenge: challengeOf(options),
                allowCredentials: known(options, 'allowCredentials'),
            },
            ...(quietly === undefined ? {} : { mediation: 'conditional', signal: quietly }),
        });
    } catch (error) {
        throw inWords(error, false);
    }
    if (given === null) throw inWords(null, false);
    const { rawId, response } = given as PublicKeyCredential;
    const answer = response as AuthenticatorAssertionResponse;
    return {
        id: toText(rawId),
        rawId: toText(rawId),
        type: 'public-key',
        response: {
            clientDataJSON: toText(answer.clientDataJSON),
            authenticatorData: toText(answer.authenticatorData),
            signature: toText(answer.signature),
            userHandle: answer.userHandle === null ? null : toText(answer.userHandle),
        },
    };
}

/** Can the browser offer passkeys below a field? */
export async function canOfferQuietly(): Promise<boolean> {
    if (!canUsePasskeys()) return false;
    // Not in every browser that has passkeys.
    const { isConditionalMediationAvailable } = PublicKeyCredential as { isConditionalMediationAvailable?: () => Promise<boolean> };
    if (typeof isConditionalMediationAvailable !== 'function') return false;
    return isConditionalMediationAvailable.call(PublicKeyCredential).catch(() => false);
}

/** A name to begin with: "Mac", "iPhone". The person can type another one. */
export function nameOfThisDevice(): string {
    const names = ['iPhone', 'iPad', 'Android', 'Windows', 'Mac', 'Linux'];
    const found = names.find((name) => navigator.userAgent.includes(name));
    return found === undefined ? 'My passkey' : found === 'Windows' ? 'Windows computer' : found;
}
