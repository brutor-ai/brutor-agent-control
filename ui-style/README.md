# Brutor Agent Control — UI Style

The shared UI design system of the Admin Console and the User Portal (npm package `@brutor/ui-style`): theme tokens, the Tailwind preset, layout primitives, the React theme and tenant-branding components, and the style lint rules.

**Edition:** both (no edition-specific code)

## What it is

One source of truth for how Brutor Agent Control's web apps look and theme. Editing a color, a theme or a layout primitive is a change in this directory, and both apps build against it as it is. It is not published to a registry: it is a private npm workspace of the repository root, and the apps depend on it as `"@brutor/ui-style": "0.1.0"`. Product documentation: <https://docs.brutor.ai>.

## Requirements

- Node.js 26.13.1 (what CI and both apps use; pinned in `../admin-console/.nvmrc`).
- Peer dependencies: `react >=18`, `lucide-react >=0.400`, `tailwindcss >=3.3`.

## Quick start

Install once at the repository root (`npm ci` there: one lock for this package and the apps), then from this directory:

```bash
npm run test:run        # the whole suite once (`npm test` watches)
npm run type-check      # tsc --noEmit
npm run generate:check  # src/css/tokens.css is what the transforms produce
npm run generate        # rebuild src/css/tokens.css from the transforms
```

### How consumers get it

npm links the workspace into the root `node_modules/`, and Vite, TypeScript, Tailwind and ESLint resolve it through the `exports` of `package.json` (`.`, `./preset`, `./tailwind/content`, `./eslint`, `./css/*`): there is nothing to build and nothing to keep in step. A change here reaches both apps at once, so run their gates too. An image build uses the repository root as its context: it copies the root `package.json` and `package-lock.json`, this directory and the app, then runs `npm ci -w <app>`.

Each app's Tailwind `content` must list `../ui-style/src/**` (the Enterprise console: `../../ui-style/src/**`): Tailwind only generates the classes it finds in `content`, and the React components here use some that no app file does. A test in each app (using `@brutor/ui-style/tailwind/content`, `src/tailwind/content.js`) compiles its CSS and fails if a class used here is missing.

```js
// tailwind.config.js: only `content` stays app-specific
import brutorPreset from '@brutor/ui-style/preset';
export default {
  presets: [brutorPreset],
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}', '../ui-style/src/**/*.{js,ts,jsx,tsx}'],
};
```

```css
/* src/styles/globals.css */
@import 'tailwindcss/base';
@import 'tailwindcss/components';
@import 'tailwindcss/utilities';
@import '@brutor/ui-style/css/index.css';   /* after Tailwind: tokens before use */
```

```tsx
import { ThemeProvider, ThemeSelector, TenantBrandingProvider } from '@brutor/ui-style';

<ThemeProvider storageKey="admin-theme" availableThemes={['light', 'dark']}>
  <TenantBrandingProvider load={fetchBrand} defaultTitle="Brutor Agent Control Admin Console">
    ...
  </TenantBrandingProvider>
</ThemeProvider>
```

## Configuration

None: the package reads no environment variables and has no runtime settings. Apps choose their themes, storage key and branding loader through the props above.

## Development

| Task | Command |
|---|---|
| Tests, one run / watch | `npm run test:run` / `npm test` |
| Type-check | `npm run type-check` |
| Lint (ESLint, type-aware, `eslint.config.js`) | `npm run lint` |
| Stylesheet check / rebuild | `npm run generate:check` / `npm run generate` |

`.github/workflows/ui-style.yml` enforces, in one job, `generate:check`, `type-check`, `lint` and `test:run`, and in a second job builds the consoles that use the package (the Community Admin Console with its license and bundle checks, and the Enterprise Admin Console and User Portal where the checkout has them). Lint errors are zero; remaining warnings are capped by `--max-warnings` in `package.json`, and the cap only goes down. The two style lint rules are tested by `tests/eslint-rules.test.mjs`, and `tests/names.test.mjs` fails on a retired product name, a component name in another spelling or a written-out password in any file of the package, this README included.

## How theming works

### The palette is theme-aware; there is no override table

An allowlist of `!important` overrides, one per class per theme, looks like:

```css
[data-theme="dark"] .bg-amber-50 { background-color: rgba(245,158,11,.1) !important; }
```

An allowlist over an open set is never finished: a shade nobody listed renders
a light chip on a dark surface.

Here the palette itself resolves through CSS variables, so one definition covers
every theme, nothing needs `!important`, and a color nobody thought about still
themes. A new theme is a new variable block, not a new table.

### The transform is property-scoped

The same shade needs opposite treatment depending on what it paints:

```
text-red-900         authored as dark text for a light background → must LIGHTEN in dark mode
dark:bg-red-900/20   a deliberate dark tint                       → must STAY DARK in dark mode
```

One variable per color cannot satisfy both, so `bg`, `tx` and `bd` get separate
variables, configured through Tailwind's separate `backgroundColor` /
`textColor` / `borderColor` scales. That is also the axis the old tables were
written along.

A theme declares a variable **only for what it changes**; everything else falls
through to Tailwind's published value:

```css
rgb(var(--bg-blue-50, var(--p-blue-50)) / var(--bg-blue-50-a, var(--tw-bg-opacity, 1)))
     └ theme override   └ published value    └ theme alpha    └ bg-opacity-*
```

That chain is why all of these coexist:

| written | resolves to |
|---|---|
| `bg-blue-50` | the theme's tint if it sets one, else the published color |
| `bg-blue-50/40` | the author's 40% — always wins |
| `dark:bg-red-900/20` | still a dark red: no theme remaps *background* shade 900 |
| `bg-opacity-50` | still works where no theme tint applies |

> Tailwind substitutes `var(--tw-bg-opacity)` into a bare utility so
> `bg-opacity-*` keeps working. Treating that as an author-specified opacity
> made `bg-blue-50` a **solid** mid-blue chip in dark mode. `tailwind-build.test.mjs`
> pins this.

### Editing the system

| to change | edit |
|---|---|
| how a theme treats a shade | `src/theme/palette.mjs` → `THEME_TRANSFORMS` |
| a surface / text / border / brand token | `src/theme/semantic.mjs` |
| a layout primitive | `src/css/layout.css` |
| a shared component class | `src/css/components.css` |
| theme / branding React components | `src/react/` |
| a style lint rule | `src/eslint/` |

Then `npm run generate`. `src/css/tokens.css` is generated
and committed; `npm run generate:check` fails if it is stale.


## Layout primitives

These replace rules of this shape, which would apply **globally to Tailwind
utilities**:

```css
.h-full.flex   { overflow: hidden; max-width: 100vw; height: 100vh; min-height: 0 }
.flex-1        { flex: 1 1 0%; min-height: 0; min-width: 0 }
.overflow-auto { overflow: auto; min-height: 0; height: 100% }
```

Every component root written `flex h-full` silently became a clipping box, and
every `flex-1` child could shrink below its content. The failure mode is content
that disappears with **no scrollbar anywhere**, invisible to `tsc`, to ESLint and
to jsdom.

| class | use for |
|---|---|
| `app-shell` | the app root: full viewport, the one place clipping is correct |
| `app-column` | a vertical region that hands its leftover height to a child |
| `scroll-region` | **the** scrolling body of a region — one per `app-column` that can overflow |
| `app-region` | a region that delegates scrolling to a child that owns it |
| `app-bar` | a header/footer that keeps its height while the body scrolls |

Nothing here redefines a Tailwind utility. If a region has no `scroll-region`,
tall content has nowhere to go — that is now visible in the markup rather than
hidden in a stylesheet.

`brutor-style/prefer-layout-primitives` is an **error** in both apps and catches
the constructions above.


### Tests

```bash
npm run test:run
```

| file | what it holds |
|---|---|
| `palette.test.mjs` | the transform: light is identity, dark tints fills and lightens text, mid shades stay literal so `dark:` variants survive, every family covered |
| `contrast.test.mjs` | exhaustive WCAG across every family × shade × theme × surface, plus the chip pattern; a ratcheted baseline for pairings Tailwind's own ramp cannot satisfy |
| `tailwind-build.test.mjs` | compiles real Tailwind and asserts on the CSS that reaches the browser |
| `tailwind-content.test.mjs` | the check each app runs on its Tailwind `content`: it names the classes of this package an app's build would leave out |
| `css-invariants.test.mjs` | no utility redefinitions, no stray `!important`, every theme defines every token, every sheet parses, generated output current |
| `preset.test.mjs` | the preset's color functions |
| `theme-react.test.tsx` | provider, stored settings, theme clamping, selectors, branding |
| `eslint-rules.test.mjs` | both lint rules |
| `detect-clipping.test.mjs` | the in-browser detector for content clipped with no scrollbar |
| `names.test.mjs` | every file of the package uses the product's names (Brutor Agent Control, Control Plane, Core Gateway, Admin Console, User Portal) and carries no internal document number or written-out password |

### Preparing for Tailwind 4

Tailwind 4 moves configuration into CSS (`@theme`) with variable-backed colors, which is what this package already does:

- colors already resolve through CSS variables, so they port to `@theme` as-is
- there are no global utility overrides to fight v4's cascade
- `darkMode: ['class', selector]` becomes `@custom-variant`; the `dark-any` and `high-contrast` variants are already declared through `addVariant`

## Project layout

```
src/
├── theme/        palette.mjs, semantic.mjs, branding.ts, types.ts
├── css/          base.css, components.css, layout.css, index.css, tokens.css (generated)
├── tailwind/     preset.js, content.js
├── react/        ThemeProvider, ThemeSelector, TenantBrandingProvider, FontSizeSelector, hooks
├── eslint/       the style lint rules (prefer-layout-primitives, no-hardcoded-color)
└── browser/      detectClipping.js
scripts/generate.mjs   writes and checks src/css/tokens.css
tests/                 the suite described above
```

## Editions

The Admin Console is part of both editions and the User Portal is Enterprise only, so this package ships in both. It has no `enterprise/` directory and no edition-specific code.

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0 (see LICENSE at the repository root). Source files carry the Apache-2.0 header.
