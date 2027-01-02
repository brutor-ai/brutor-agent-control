# Brutor Agent Control

Open-source governance for the traffic between AI agents and the models, tools, agents and skills they use.

**Edition:** Community (this repository). The Enterprise Edition is a separate, proprietary product built on the same code.

## What it is

Brutor Agent Control governs the traffic between AI agents and the things they use: LLM
models, MCP servers, other agents (A2A) and skills. Agents and clients call one gateway. The
gateway checks each call against the configuration you set (who may use what, limits,
guardrails, approvals) and records what happened, so that you can show afterwards what an
AI system did.

This repository is the **Community Edition**. It is open source under the Apache License,
Version 2.0. Documentation for users and operators: <https://docs.brutor.ai>.

### What is in it

| Component | Directory | What it does |
|---|---|---|
| Core Gateway | [`core-gateway/`](core-gateway/) | The gateway your agents and clients call (Rust). It carries all LLM, MCP, A2A and skill traffic and enforces the configuration on every request. Port 8100. |
| Control Plane | [`control-plane/`](control-plane/) | The administration API (Python, FastAPI). It owns the database schema and all configuration writes. Port 5050. |
| Admin Console | [`admin-console/`](admin-console/) | The web console (React, TypeScript). It talks to the Control Plane. Port 3002. |
| Skill Runner | [`skill-runner/`](skill-runner/) | A sandbox that runs skill scripts for the Core Gateway (Rust). |
| Witness | [`witness/`](witness/) | The local transparency service that countersigns the heads of the evidence trees, so that signed evidence can be checked against a second party. |
| UI style | [`ui-style/`](ui-style/) | The shared design tokens and components of the web consoles (a workspace package, not a service). |
| SDKs | [`sdk/`](sdk/) | The Agent Auth libraries for agent workload identity, in Python, TypeScript and .NET. |
| Image build | [`package/`](package/) | [`docker-bake.hcl`](package/docker-bake.hcl) builds the five images with the names they are published under. |
| Compose package | [`deploy/compose/`](deploy/compose/) | The Docker Compose package that starts all of the above with PostgreSQL and Valkey: from the published images, or built from this clone. |

The Control Plane writes configuration to PostgreSQL. The Core Gateway reads it and never
changes it. A change made in the Control Plane reaches a running gateway through Redis (the
package ships Valkey, which speaks the Redis protocol).

## Requirements

- To run it: Docker with Compose v2 (check with `docker compose version`).
- To build or test a component from source: the toolchain that component pins.
  Core Gateway: the Rust toolchain in `core-gateway/rust-toolchain.toml` (1.100.0).
  Control Plane: Python 3.14 or later (`control-plane/pyproject.toml`).
  Admin Console and `ui-style`: Node.js `^26.13.1` (`admin-console/.nvmrc`).
  Skill Runner: Rust, edition 2024 (`skill-runner/Cargo.toml`).

## Quick start

The simplest way is the Community package, which pulls ready-made images:

```bash
cd deploy/compose
./docker-start.sh            # macOS, Linux.  Windows: .\docker-start.bat
```

`docker-start.sh` writes the secrets this installation needs into `deploy/compose/.env`, starts seven
containers, waits until they are healthy and prints the addresses. It never replaces a value
that is already in `.env`. The first start pulls the images and sets up the database.

| What | Address |
|---|---|
| Admin Console | http://localhost:3002 |
| Control Plane API | http://localhost:5050 |
| Core Gateway | http://localhost:8100 |

Sign in to the Admin Console with the user name and password in `deploy/compose/.env`
(`BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME`, `BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD`). The password is generated
for your installation. There is no stock password. The first sign-in sets up a second factor: a passkey, or an
authenticator app.

Stop with `docker compose down` in `deploy/compose/`. `docker compose down -v` also deletes all data.

After a start with SPIRE, use the longer command [below](#start-with-spire-optional).

To run what is in this clone instead of the published images, add the build override, which
builds every image from its component directory:

```bash
cd deploy/compose
docker compose -f docker-compose.yml -f docker-compose.build.yml up --build
```

`./docker-start.sh` fills the secrets in `.env` first; run it once, or fill them yourself. To build
the images alone, with the names they are published under, run from the repository root
`docker buildx bake -f package/docker-bake.hcl --load`.

Next steps:

- [`deploy/compose/README.md`](deploy/compose/README.md): prerequisites, ports, memory, known limits.
- [`docs/getting-started-guide.md`](docs/getting-started-guide.md): a first
  API key, a first call through the gateway, a first governed model call (the package carries
  the same guide in `deploy/compose/docs/`).
- [Start with SPIRE](https://docs.brutor.ai/installation/start-with-spire/): agents that prove who
  they are with a SPIFFE identity instead of an API key, step by step.
- Documentation for users and operators: <https://docs.brutor.ai>.

To work on a component from source, read its guide:
[`core-gateway/docs/getting-started-guide.md`](core-gateway/docs/getting-started-guide.md),
[`control-plane/docs/getting-started-guide.md`](control-plane/docs/getting-started-guide.md),
[`admin-console/docs/getting-started-guide.md`](admin-console/docs/getting-started-guide.md).

## Start with SPIRE (optional)

With SPIRE, an agent proves who it is with a SPIFFE identity instead of an API key. It is the same
installation with two more options, and your data stays:

```bash
cd deploy/compose
./docker-start.sh --with-spire --with-mtls     # Windows: .\docker-start.bat -WithSpire -WithMtls
```

- `--with-spire` adds SPIRE and runs a sample agent that calls a model without an API key. The call
  needs one model with a provider key; without one the start says what to do next.
- `--with-mtls` also opens `https://localhost:8443`, where agents connect with their certificate
  (mutual TLS). It works only together with `--with-spire`.

Use the script, not `docker compose up`: it also registers SPIRE and the sample agent. To stop
everything it started:

```bash
docker compose -f docker-compose.yml -f docker-compose.mtls.yml --profile spire down
```

A plain `docker compose down` leaves SPIRE running. Never add `-v`, unless the data should be deleted.

More: [Start with SPIRE](https://docs.brutor.ai/installation/start-with-spire/) on docs.brutor.ai,
and in the package's README
[Workload identity with SPIRE](deploy/compose/README.md#workload-identity-with-spire) and
[Mutual TLS with the X.509-SVID](deploy/compose/README.md#mutual-tls-with-the-x509-svid).

## Configuration

Each package reads its settings from `deploy/compose/.env`, which `docker-start.sh` fills in. The
settings of every component, their defaults and what they do are in the documentation at
<https://docs.brutor.ai>; each component's README names its key variables.

## Development

Each component has its own build, test and lint commands, and its own CI workflow under
`.github/workflows/`. [`CONTRIBUTING.md`](CONTRIBUTING.md) lists them for every component and
describes the gates a change has to pass. In short:

| Component | Commands (run in the component's directory) |
|---|---|
| Core Gateway, Skill Runner | `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets` |
| Control Plane | `pip install -e ".[dev]"`, then `BRUTOR_TEST_EDITION=community pytest tests/` |
| Admin Console | `npm install`, then `npm run type-check`, `npm run lint`, `npm run test:run`, `npm run build`, `npm run scan:bundle` |

## Project layout

```
core-gateway/        the Core Gateway (Rust)
control-plane/       the Control Plane (Python); owns the database schema and migrations
admin-console/       the Admin Console (React, TypeScript)
ui-style/            shared UI style of the web consoles
sdk/                 the Agent Auth SDKs (Python, TypeScript, .NET)
skill-runner/        the Skill Runner (Rust)
witness/             the witness: the transparency service for signed evidence
package/             docker-bake.hcl: builds every image, with its published name, tags and labels
deploy/compose/      the Community package (Docker Compose): from the published images, or with
                     docker-compose.build.yml built from this clone
docs/                the getting-started guide; all other documentation is on docs.brutor.ai
editions.yaml        the boundary between the two editions
check_editions.py    checks editions.yaml against the code
scripts/             the licence-header check and the private-reference declarations
.github/workflows/   CI: one workflow per component, the repository checks, the image publishing
.github/scripts/     the check of a contribution's commits and paths (CONTRIBUTING.md)
.gitleaks.toml       the secret scanner's configuration and its allow-list
LICENSE              Apache License, Version 2.0
NOTICE               attributions and the trademark statement
SECURITY.md          how to report a vulnerability
CONTRIBUTING.md      how to contribute
CODE_OF_CONDUCT.md   the code of conduct
```

## Editions

Brutor Agent Control comes in two editions built from one codebase.

**Community Edition** (this repository): one tenant, named `default`, and no licence key. It
contains everything that is not on the Enterprise list below. That includes:

- governing LLM, MCP, A2A and skill traffic through the Core Gateway;
- administrators and roles, resource groups, API keys, LLM models and routing, MCP servers,
  A2A agent cards, skills, guardrails;
- argument, semantic and agent policies;
- human approvals, decided in the Admin Console;
- the MCP catalog and the LLM catalog;
- Ollama and LM Studio as LLM providers;
- OIDC identity providers for MCP OAuth, and agent workload identity;
- the agent registry and the Asset Register;
- OpenTelemetry ingest;
- files, images, audio and video generation;
- the Compliance console and signed compliance evidence.

**Enterprise Edition**: the Community code plus extensions. It is a separate, proprietary
product and needs a licence key. It adds:

| Feature | What it is |
|---|---|
| Deployment | Model and MCP server deployment (Docker, Kubernetes, ECS, KServe, llm-d, model runner) |
| Traffic import | Provider traffic data import |
| Response cache | Exact and semantic response cache |
| Prompt cache | Prompt cache policies and marker injection |
| MCP Registry | A self-hosted MCP Registry instance and external registry search |
| Knowledge base | Collections, documents, connectors, retrieval |
| Policy-as-Code | Policy bundles and templates |
| Batch jobs | Asynchronous batch jobs |
| Multi-tenant | Tenant management and system administration |
| Portal | The end-user Portal |
| Discovery | Shadow-AI discovery |
| Clustering | Scaling, clustering and resilience: more than one Core Gateway or Control Plane instance, high availability, and Kubernetes with the Helm chart. The Community Edition runs on Docker Compose, as one installation |

The Enterprise Edition never copies Community code. It adds to it through an extension
interface that is part of this repository. A Community build contains no Enterprise code.


### How the boundary is checked

The boundary between the editions is written down in one file,
[`editions.yaml`](editions.yaml). Everything it does not list as Enterprise is Community.

The rules:

- Community code never imports Enterprise code.
- Community code never reads an Enterprise-only table, except in the modules that
  `editions.yaml` lists with a reason.
- The database schema is not split. Every table and every migration is in this repository.
  The Community Edition leaves the Enterprise tables empty.
- A Community start refuses a database that the Enterprise Edition has used.

[`check_editions.py`](check_editions.py) checks that every path, route prefix, table and
navigation id named in `editions.yaml` exists in the code:

```bash
pip install pyyaml
python3 check_editions.py --layout public
```

The paths in `editions.yaml` are relative to each component's directory. The Enterprise trees
are not in this repository: the checks that need them are skipped and counted, and every check
of the Community side runs. The workflow `.github/workflows/repository.yml` runs it on every
change, with the licence-header check, the private-reference scan and the secret scan.

Each component also has tests that hold the boundary on every change. They are listed in
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Contributing

To contribute, read [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Security

To report a vulnerability, read [`SECURITY.md`](SECURITY.md). Do not open a public issue for a
vulnerability.

## License

Apache License, Version 2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

"Brutor" and the Brutor logos are trademarks of Brutor AI Ltd. The Apache License does not
grant permission to use them (Section 6).
