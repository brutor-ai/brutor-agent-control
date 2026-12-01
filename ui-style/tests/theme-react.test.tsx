/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { act, render, screen } from '@testing-library/react';

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ThemeProvider } from '../src/react/ThemeProvider';
import { ThemeSelector } from '../src/react/ThemeSelector';
import { FontSizeSelector } from '../src/react/FontSizeSelector';
import { parseStoredSettings } from '../src/react/theme';
import { useTheme } from '../src/react/useTheme';
import { applyTenantBranding, deriveBrandVars, adjustBrightness, hexToRgb } from '../src/theme/branding';

function Probe() {
    const { theme, fontSize, availableThemes } = useTheme();
    return (
        <div>
            <span data-testid="theme">{theme}</span>
            <span data-testid="font">{fontSize}</span>
            <span data-testid="available">{availableThemes.join(',')}</span>
        </div>
    );
}

beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.style.cssText = '';
});

describe('parseStoredSettings', () => {
    const fallback = { theme: 'light', fontSize: 'medium' } as const;

    it('reads the JSON object the provider writes', () => {
        expect(parseStoredSettings('{"theme":"dark","fontSize":"large"}', fallback))
            .toEqual({ theme: 'dark', fontSize: 'large' });
    });

    /*
     * The stored value is the JSON object the provider writes, and nothing
     * else: a theme name on its own is not a stored setting.
     */
    it('does not read a bare theme name', () => {
        for (const name of ['dark', ' dark ', 'high-contrast']) {
            expect(parseStoredSettings(name, fallback)).toEqual(fallback);
        }
    });

    it('reads the theme alone from an object that states no font size', () => {
        expect(parseStoredSettings('{"theme":"dark"}', fallback))
            .toEqual({ theme: 'dark', fontSize: 'medium' });
    });

    it('falls back on junk rather than trusting localStorage', () => {
        for (const junk of ['', 'not-a-theme', '{', '{"theme":"neon","fontSize":42}', 'null']) {
            expect(parseStoredSettings(junk, fallback)).toEqual(fallback);
        }
    });
});

describe('ThemeProvider', () => {
    it('applies the theme to the document', () => {
        render(
            <ThemeProvider storageKey="t" defaultSettings={{ theme: 'dark', fontSize: 'large' }}>
                <Probe />
            </ThemeProvider>,
        );
        expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
        expect(document.documentElement.style.getPropertyValue('--font-size-base')).toBe('15px');
    });

    it('persists changes', () => {
        let setTheme: (t: 'light' | 'dark') => void = () => {};
        const Grab = () => {
            setTheme = useTheme().setTheme;
            return null;
        };
        render(
            <ThemeProvider storageKey="persist-key">
                <Grab />
            </ThemeProvider>,
        );
        act(() => setTheme('dark'));
        expect(JSON.parse(localStorage.getItem('persist-key')!).theme).toBe('dark');
    });

    /*
     * A user who picked high-contrast in the portal and then opens an app
     * that only offers light/dark must not land on a theme that app has no
     * variable block for.
     */
    it('clamps a stored theme the app does not offer', () => {
        localStorage.setItem('k', JSON.stringify({ theme: 'high-contrast', fontSize: 'small' }));
        render(
            <ThemeProvider storageKey="k" availableThemes={['light', 'dark']}>
                <Probe />
            </ThemeProvider>,
        );
        expect(screen.getByTestId('theme').textContent).toBe('light');
        expect(screen.getByTestId('font').textContent).toBe('small');
    });

    it('survives localStorage throwing', () => {
        const spy = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
            throw new Error('blocked');
        });
        expect(() =>
            render(
                <ThemeProvider storageKey="k">
                    <Probe />
                </ThemeProvider>,
            ),
        ).not.toThrow();
        spy.mockRestore();
    });

    it('notifies the app so it can persist to the user profile', async () => {
        const onSettingsChange = vi.fn();
        let setTheme: (t: 'light' | 'dark') => void = () => {};
        const Grab = () => {
            setTheme = useTheme().setTheme;
            return null;
        };
        render(
            <ThemeProvider storageKey="k" onSettingsChange={onSettingsChange}>
                <Grab />
            </ThemeProvider>,
        );
        await act(async () => {
            setTheme('dark');
            await new Promise((r) => setTimeout(r, 0));
        });
        expect(onSettingsChange).toHaveBeenCalledWith({ theme: 'dark', fontSize: 'medium' });
    });
});

describe('ThemeSelector', () => {
    it('renders one card per theme the app offers', () => {
        render(
            <ThemeProvider storageKey="k" availableThemes={['light', 'dark']}>
                <ThemeSelector />
            </ThemeProvider>,
        );
        expect(screen.getAllByRole('radio')).toHaveLength(2);
        expect(screen.getByRole('radio', { name: /Light/ }).getAttribute('aria-checked')).toBe('true');
    });

    /*
     * The preview swatch carries `data-theme` itself, so the generated token
     * sheet paints it in the offered theme while the page stays in the
     * current one. No colour literals, and a new theme previews correctly
     * with no edit here.
     */
    it('previews each theme with a nested data-theme, not hard-coded colours', () => {
        const { container } = render(
            <ThemeProvider storageKey="k">
                <ThemeSelector variant="preview" columns={3} />
            </ThemeProvider>,
        );
        const previews = container.querySelectorAll('[aria-hidden="true"][data-theme]');
        expect(previews).toHaveLength(3);
        expect([...previews].map((p) => p.getAttribute('data-theme'))).toEqual([
            'light', 'dark', 'high-contrast',
        ]);
        // No literal colours anywhere in the rendered markup.
        expect(container.innerHTML).not.toMatch(/#[0-9a-fA-F]{6}/);
    });

    it('offers high contrast when the app enables it', () => {
        render(
            <ThemeProvider storageKey="k">
                <ThemeSelector />
            </ThemeProvider>,
        );
        expect(screen.getAllByRole('radio')).toHaveLength(3);
        expect(screen.getByRole('radio', { name: /High Contrast/ })).toBeTruthy();
    });
});

describe('FontSizeSelector', () => {
    it('renders every preset', () => {
        render(
            <ThemeProvider storageKey="k">
                <FontSizeSelector />
            </ThemeProvider>,
        );
        expect(screen.getAllByRole('radio')).toHaveLength(4);
    });
});

describe('tenant branding', () => {
    it('parses and adjusts colours', () => {
        expect(hexToRgb('#1BB5E8')).toEqual({ r: 27, g: 181, b: 232 });
        expect(hexToRgb('nonsense')).toBeNull();
        expect(adjustBrightness('#000000', 100)).toBe('#ffffff');
        expect(adjustBrightness('#ffffff', -100)).toBe('#ffffff');
        expect(adjustBrightness('nonsense', 20)).toBe('nonsense');
    });

    /*
     * The channel form is the one the Tailwind preset reads. Without it a
     * tenant's colour reaches nothing: branding is applied but every
     * `*-primary-*` utility stays hard-coded Brutor cyan.
     */
    it('derives both the comma and the channel form', () => {
        const vars = deriveBrandVars({ primary_color: '#1BB5E8' });
        expect(vars['--color-primary-rgb']).toBe('27, 181, 232');
        expect(vars['--color-primary-ch']).toBe('27 181 232');
        expect(vars['--color-primary']).toBe('#1BB5E8');
        expect(vars['--color-primary-dark']).toBe(adjustBrightness('#1BB5E8', -20));
    });

    it('ignores a blank or malformed brand colour', () => {
        expect(deriveBrandVars({ primary_color: '   ' })).toEqual({});
        expect(deriveBrandVars({})).toEqual({});
        // A malformed colour still sets --color-primary (it may be a named
        // CSS colour) but derives no channels from it.
        const vars = deriveBrandVars({ primary_color: 'rebeccapurple' });
        expect(vars['--color-primary']).toBe('rebeccapurple');
        expect(vars['--color-primary-ch']).toBeUndefined();
    });

    it('applies to the document and titles the page', () => {
        applyTenantBranding(
            { primary_color: '#ff0000', company_name: 'Nordica' },
            { defaultTitle: 'Brutor', titleSuffix: ' - Admin' },
        );
        expect(document.documentElement.style.getPropertyValue('--color-primary-ch')).toBe('255 0 0');
        expect(document.title).toBe('Nordica - Admin');
    });

    it('falls back to the default title with no company name', () => {
        applyTenantBranding({}, { defaultTitle: 'Brutor AI Portal' });
        expect(document.title).toBe('Brutor AI Portal');
    });
});
