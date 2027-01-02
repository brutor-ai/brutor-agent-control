# Brutor Agent Control — Admin Console

The web console administrators use to configure and observe Brutor Agent Control.

**Edition:** both (this package is the Community console; the Enterprise Edition composes it with an extension)

## What it is

A React and TypeScript single-page application that talks to the Control Plane's admin API. Administrators use it to manage models and providers, MCP servers, agents and skills, groups and limits, guardrails and policies, approvals, evidence and compliance, logs and metrics. A few screens also call the Core Gateway directly. The Community console needs no license key. User and operator documentation is at <https://docs.brutor.ai>.

## Requirements

- Node.js 26.13.1 (`engines` in `package.json` is `^26.13.1`; `.nvmrc` pins 26.13.1; CI and the Dockerfile use exactly that release).
- A running Control Plane (default `http://localhost:5050`) and Core Gateway (default `http://localhost:8100`), both as the browser reaches them.

## Quick start

From source, against a local Control Plane (the full walk-through, including the first sign-in, is [docs/getting-started-guide.md](docs/getting-started-guide.md)):

```bash
(cd .. && npm ci)       # at the repository root: one lock for ui-style and the console
cp .env.example .env    # optional: without it the defaults apply
npm run dev             # http://localhost:3002
```

As a container (build context is the repository root, the npm workspace root):

```bash
cd ..
docker build -t admin-console-community -f admin-console/Dockerfile .
docker run -p 3002:3002 \
  -e BRUTOR_CONTROL_PLANE_PUBLIC_URL=http://localhost:5050 \
  -e BRUTOR_GATEWAY_PUBLIC_URL=http://localhost:8100 admin-console-community
```

nginx serves the build on port 3002. The image carries its third-party license notices at `/usr/share/licenses/brutor/THIRD_PARTY_LICENSES`.

## Configuration

Every environment variable is defined once, in `src/envRegistry.json`. `.env.example` and the tables below are generated from it by `npm run gen:env-docs`, and `src/__tests__/envRegistry.test.ts` fails when they differ or when another file reads the environment. The full reference is at <https://docs.brutor.ai>.

<!-- env-registry:begin (generated from src/envRegistry.json by scripts/gen-env-docs.mjs) -->

Read by the console:

| In a container (environment) | From source (`.env`, read by Vite) | Type | Default | Edition | Description | Accepted | Example |
|---|---|---|---|---|---|---|---|
| `BRUTOR_CONTROL_PLANE_PUBLIC_URL` | `VITE_CONTROL_PLANE_PUBLIC_URL` | url | `http://localhost:5050` | both | Base URL of the Control Plane (the admin API), as the browser reaches it. Every /v1/admin/* call goes there. The Control Plane is given the same value under the same name. `/`: the address the console itself is served at, for a console and a Control Plane behind one address. | an http:// or https:// URL the browser can reach, or / | `https://control.example.com` |
| `BRUTOR_GATEWAY_PUBLIC_URL` | `VITE_GATEWAY_PUBLIC_URL` | url | `http://localhost:8100` | both | Base URL of the Core Gateway, as the browser reaches it. Used for the gateway addresses the console shows (MCP, model and agent endpoints) and for the health probes it calls directly. The Core Gateway is given the same value under the same name. `{name}` in it stands for the first label of the host the console is served at. | an http:// or https:// URL the browser can reach | `https://gateway.example.com` |
| `BRUTOR_DEBUG_ENABLED` | none | boolean | `false` | both | Write the console's diagnostics, and the configuration it started with, to the browser's console. Off, the console writes nothing there but failures. Run time only. | one of true, false, 1, 0, yes, no, on, off | `true` |

Read by the container (`docker-entrypoint.sh`, for the security headers and the logging it writes; `vite preview` too):

| Variable | Type | Default | Edition | Description | Accepted | Example |
|---|---|---|---|---|---|---|
| `BRUTOR_CSP_REPORT_ONLY_ENABLED` | boolean | `false` | both | Send the console's Content-Security-Policy report-only (Content-Security-Policy-Report-Only) instead of enforcing it, for a rollout: violations are reported to the Control Plane (POST /v1/csp-reports, written to its log) and nothing is blocked. Framing, plugins and the base address stay refused either way. Read by the image's entrypoint; the development server always reports only. | one of true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_HSTS_PRELOAD_ENABLED` | boolean | `false` | both | Add `preload` to the console's Strict-Transport-Security header (max-age two years, includeSubDomains), asking to be listed in the browsers' HSTS preload list. Only for a domain whose every host serves HTTPS: the listing covers the whole registrable domain and is slow to undo. Read by the image's entrypoint. | one of true, false, 1, 0, yes, no, on, off | `true` |
| `BRUTOR_LOG_JSON_ENABLED` | boolean | `false` | both | Write the container's log (nginx's access and error log, and the start script's lines) as JSON lines, one object per line with timestamp, level, logger and message, for a log collector. Off: nginx's text format. The other Brutor services read the same switch. A value that is not a switch stops the container at start. | one of true, false, 1, 0, yes, no, on, off | `true` |

Read by the build tools and tests:

| Variable | Type | Default | Edition | Description | Accepted | Example |
|---|---|---|---|---|---|---|
| `BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR` | path | none | both | For the contract scripts and the tests that check their output: a directory holding the Control Plane's two OpenAPI documents under their own file names, read instead of the sibling Control Plane working tree; and, for the permission list and its test, the two permission modules at their Control Plane paths. Unset: the sibling working tree. | a directory | `/tmp/control-plane-documents` |
| `BRUTOR_TEST_SIBLINGS` | string | none | both | For the tests that read a sibling component (the Control Plane, the gateway core) beside the console: `required` makes a sibling that is not there a failure instead of a skip (the private repository's CI sets it); unset or `optional`, such a test is skipped and says so. | optional or required | `required` |
| `PRIVATE_REFERENCES_REPORT` | boolean | `false` | both | For one test (src/__tests__/noPrivateReferences.test.ts): print what the generated contract files carry. | one of true, false, 1, 0, yes, no, on, off | `1` |
| `BRUTOR_UPDATE_COMPOSITION_RECORDS` | boolean | `false` | both | For the composition tests (the files listed in scripts/composition-records.mjs): write the console's composition records (navigation, screens, tab ids, slot items, API client modules and methods) instead of comparing with them. Set by npm run record:composition and npm run enterprise:record:composition, which run those tests alone; review the diff and commit it. Unset, a difference fails the test. | one of true, false, 1, 0, yes, no, on, off | `1` |

<!-- env-registry:end -->

- **From source**, the `VITE_*` values in `.env` are embedded in the bundle at build time: put no secret in them. A name the registry does not define is not read.
- **In a container**, `docker-entrypoint.sh` writes `env-config.js` from the container's environment under the variables' own `BRUTOR_*` names. The page loads it before the application, it sets `window._env_`, and `src/env.ts` prefers it to the build-time values. One image therefore serves any deployment: the addresses are set when the container starts.

## Development

Run from this directory after `npm ci` at the repository root.

| Task | Command |
|---|---|
| Dev server (port 3002) | `npm run dev` |
| Type-check (build program, then `tsconfig.test.json`) | `npm run type-check` |
| Lint / apply automatic fixes / findings by rule | `npm run lint` / `npm run lint:fix` / `npm run lint:report` |
| Tests, watch / one run / with coverage floors | `npm test` / `npm run test:run` / `npm run test:coverage` |
| Production build (to `dist/`) | `npm run build` |
| Scan the build for Enterprise routes | `npm run scan:bundle` (after the build) |
| Check the committed third-party license file | `npm run licenses:check` (after the build); `npm run licenses:update` rewrites it |
| Regenerate `.env.example` and the tables above | `npm run gen:env-docs` |
| Record the composition after an intended change | `npm run record:composition` (Enterprise: `npm run enterprise:record:composition`; both: `npm run all:record:composition`) |

`npm run format` and `npm run format:check` run Prettier over `src/`; they are not gates.

What the repository enforces, in the `community-alone` job of `.github/workflows/admin-console.yml` (it deletes `enterprise/` first, then installs, audits production dependencies, type-checks, builds, checks licenses, scans, tests with coverage and lints), and in a second job that builds the image and loads the page:

- Type-check and lint errors are zero. Lint warnings are capped by `--max-warnings` in `package.json`; the cap only goes down.
- Coverage floors in `vitest.config.ts` only go up, as does the API typing ratchet (`src/lib/__tests__/apiTypingRatchet.test.ts`).
- Values from `JSON.parse`, a caught error or a `postMessage` payload are `unknown` and read through `src/lib/narrow.ts`.
- Nothing under `src/` may load from `enterprise/`. The ESLint block `community/no-enterprise-imports` in `eslint.config.js` holds it at error level.
- `src/__tests__/noPrivateReferences.test.ts` keeps comments, test names and strings free of references to records a reader cannot open.
- `npm run scan:bundle` (`scripts/scan-community-bundle.mjs`) fails if the Community build contains an Enterprise Control Plane route or navigation id (`scripts/community-bundle-denylist.json`). The Community Dockerfile runs it too.
- The generated third-party license file must equal what the build wrote; an unknown or disallowed license fails the build (`scripts/third-party-licenses.json`).
- The console's composition is held to its records (below): a test run compares them byte for byte and never writes them.

### Composition records

The console's composition is written down as JSON: the navigation tree (ids, labels, icons, gates), the screens and what each claims, the screen that answers every tab id, the slot items in order, and the API client's modules and methods. The Community records are `src/app/__tests__/recorded/composition.community.json` and `apiClient.community.json`, the Enterprise ones `enterprise/src/host/app/__tests__/recorded/composition.shipped.json` and `apiClient.shipped.json`; `scripts/composition-records.mjs` lists them with the tests that hold the console to them. A test run compares, byte for byte, and fails on any difference or on a record that is not there; it never writes a record, and `vitest -u` does not touch these files.

When a change to the composition is intended (a new screen, slot item, API module or method), record it and commit the diff with the change:

```bash
npm run record:composition              # the Community records
npm run enterprise:record:composition   # the Enterprise records
npm run all:record:composition          # Community, then Enterprise
```

Each command runs only its package's composition tests, with `BRUTOR_UPDATE_COMPOSITION_RECORDS` on: they write that package's records and nothing else (a write to any other path is refused), and still compare the records they only read, so the Enterprise command fails while the Community record disagrees with the shipped console's Community half. It ends by saying which records it rewrote. Review that diff: everything in it must be a change you meant.

### API types and the route contract

The console is held to the Control Plane's OpenAPI document. With the Control Plane beside the console (`../control-plane`):

```bash
npm run gen:api-types:control               # src/lib/generated/control-plane-api.d.ts
npm run gen:api-types:core                  # src/lib/generated/core-proxy-api.d.ts (reads ../core-gateway)
npm run gen:api-types                       # both
node scripts/sync-control-plane-routes.mjs  # the vendored route list
node scripts/gen-control-plane-permissions.mjs  # scripts/control-plane-permissions.json
```

Run them after a Control Plane route, schema or permission change. The route-contract tests check every client call against the vendored list, and `src/__tests__/permissionStrings.test.ts` fails when the console checks a permission the Control Plane does not register. `scripts/control-plane-sources.json` records the SHA-256 of each source document. `BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR` points the scripts at a directory holding the documents instead of the sibling tree.

## Project layout

```
.
├── src/                    the console
│   ├── index.tsx, App.tsx  entry point and application shell
│   ├── env.ts, envRegistry.json   the one reader of the configuration, and every variable
│   ├── app/                composition: screens, navigation, slots, extension interface
│   ├── components/         screens and UI, one directory per area
│   ├── hooks/, lib/, context/   hooks, API client and generated types, tenant features and theme
│   └── test/               test set-up and shared fixtures
├── scripts/                type generation, route sync, permission list, bundle scan, env docs
├── docs/                   getting-started-guide.md
├── public/                 static files, the development env-config.js
└── Dockerfile, docker-entrypoint.sh, nginx.conf
```

The shared style system is in `../ui-style`.

## Editions

This package is the Community console and builds, tests and runs without `enterprise/`. In the Enterprise Edition the same console is composed with one extension (kept in `enterprise/`, outside the Community tree) that adds model and MCP server deployment, traffic import, caches, the MCP Registry, the Knowledge Base, Policy-as-Code, batch jobs, multi-tenant and system administration, administration of the end-user portal and shadow-AI discovery. It needs an Enterprise Control Plane. Code here reaches it only through the extension interface in `src/app/extensions.ts`.

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0 (see LICENSE at the repository root). Source files carry the Apache-2.0 header; the extensions under `enterprise/` are proprietary.
