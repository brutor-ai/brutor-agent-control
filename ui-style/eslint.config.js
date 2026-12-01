/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Flat config (ESLint 10), in the style of the two apps that depend on this
// package (their eslint.config.js).
//
// Linting is TYPE-AWARE for the TypeScript sources: the parser is handed the
// TypeScript program of tsconfig.eslint.json (tsconfig.json and the
// configuration files beside it), so `no-floating-promises`,
// `no-misused-promises` and the `no-unsafe-*` family can ask the type checker.
//
// NOTE ON `--max-warnings` in package.json: that number is a ratchet, not a
// target. Errors are at zero and must stay there. The remaining warnings are
// known debt; the cap is pinned at their count so the build is green but one
// more warning fails it. When you clear warnings, lower the number to
// match — never raise it.
//
// The apps lint their own sources only: this package is where these files
// are linted.
import js from '@eslint/js';
import globals from 'globals';
import tseslint from 'typescript-eslint';
import reactHooks from 'eslint-plugin-react-hooks';
import vitest from '@vitest/eslint-plugin';
import prettier from 'eslint-config-prettier';

export default tseslint.config(
  {
    ignores: [
      'node_modules/**',
      'coverage/**',
      'src/css/**', // stylesheets; tokens.css is generated (npm run generate:check)
    ],
  },

  js.configs.recommended,
  tseslint.configs.recommendedTypeChecked,

  {
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: { ...globals.browser, ...globals.es2024 },
      parserOptions: {
        project: ['./tsconfig.eslint.json'],
        tsconfigRootDir: import.meta.dirname,
      },
    },
    linterOptions: { reportUnusedDisableDirectives: 'error' },
  },

  // The 16-rule flat preset: the classic two plus the React Compiler checks.
  reactHooks.configs.flat.recommended,

  {
    rules: {
      // The `_name` prefix is the "deliberately unused" marker.
      '@typescript-eslint/no-unused-vars': [
        'error',
        {
          argsIgnorePattern: '^_',
          varsIgnorePattern: '^_',
          caughtErrorsIgnorePattern: '^_',
          ignoreRestSiblings: true,
        },
      ],
      '@typescript-eslint/no-explicit-any': 'error',
      'no-constant-condition': ['error', { checkLoops: false }],
      'prefer-const': 'error',
      'no-var': 'error',
      // What ships to the apps writes nothing to the browser's console but
      // failures; the scripts and the tests below may.
      'no-console': ['error', { allow: ['warn', 'error'] }],
    },
  },

  // Tests.
  {
    files: ['tests/**/*.{ts,tsx,mjs}'],
    ...vitest.configs.recommended,
  },
  {
    files: ['tests/**/*.{ts,tsx,mjs}'],
    rules: { 'no-console': 'off' },
  },

  // Plain JavaScript (the Tailwind preset, the lint rules, the transforms,
  // the scripts and most tests): no types to check against.
  {
    files: ['**/*.{js,mjs,cjs}'],
    ...tseslint.configs.disableTypeChecked,
  },
  // Node: the scripts, the tests, the configuration files, and the parts of
  // `src/` that run in the apps' build (the preset, the lint rules, the
  // transforms).
  {
    files: ['scripts/**', 'tests/**', '*.config.{js,ts}', 'src/tailwind/**', 'src/eslint/**', 'src/theme/**/*.mjs'],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    files: ['scripts/**'],
    rules: { 'no-console': 'off' },
  },

  // ==========================================================================
  // Debt, ratcheted.
  //
  // Every rule below is an ERROR in the presets above and has violations in
  // this repository, so it is downgraded to WARN and counted by the
  // `--max-warnings` cap of `npm run lint`: the debt is visible and frozen,
  // and one more violation fails the build. Every rule NOT listed here is
  // clean and stays a hard error.
  //
  // Burn one down, delete its line, lower the cap.
  // ==========================================================================
  {
    files: ['**/*.{ts,tsx}'],
    rules: {
      // React Compiler rules (eslint-plugin-react-hooks v7).
      'react-hooks/refs': 'warn',                        //  9 TenantBrandingProvider reads refs while rendering
      'react-hooks/globals': 'warn',                     //  2 tests capture a setter in an outer variable
      'react-hooks/set-state-in-effect': 'warn',         //  1
      'react-hooks/preserve-manual-memoization': 'warn', //  1
      // CAUTION: this rule's autofix is not safe to apply blind (an `as T`
      // inside an object literal may be what widens a literal into a union).
      '@typescript-eslint/no-unnecessary-type-assertion': 'warn', // 1
      '@typescript-eslint/no-unsafe-member-access': 'warn',       // 1 (a test)
    },
  },
  {
    files: ['tests/**/*.{ts,tsx,mjs}'],
    rules: {
      'vitest/expect-expect': 'warn', // 1: the assertion is the generator's own exit status
    },
  },

  // Must stay last: turns off every rule Prettier already decides.
  prettier,
);
