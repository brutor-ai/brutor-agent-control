# Brutor Agent Control — Deployment

The Docker Compose package of the Community Edition and the end-to-end checks
that start it.

**Edition:** Community

## What it is

| Directory | What |
|---|---|
| [`compose/`](compose/) | The Docker Compose package: the control plane, the core gateway, the Admin Console, the skill runner and the witness, with PostgreSQL and Valkey ([README](compose/README.md)) |
| [`e2e/`](e2e/) | End-to-end scripts that start the package with its own start script and check it: `spire-https.sh` (the SPIRE profile with its https issuer) and `spire-pop.sh` (proof of possession with the mTLS override), with their helpers and a stub model, so a run needs no provider key |

Docs: https://docs.brutor.ai

## Quick start

From `deploy/compose/` (see [its README](compose/README.md) for the
prerequisites, ports and memory):

```bash
./docker-start.sh          # .\docker-start.ps1 on Windows
```

It checks Docker, the resources, the ports and the skill sandbox first, then
starts the stack and waits for it; `docker compose up -d` is the manual way,
without the checks, and `./docker-cleanup.sh` removes the installation. Build
from a clone with
`COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml ./docker-start.sh`.

## Development

The end-to-end scripts need Docker with Compose v2 and bash; run them from
`deploy/compose/`:

```bash
../e2e/spire-https.sh
../e2e/spire-pop.sh
```

CI: `.github/workflows/compose.yml` (Compose from source) builds the stack with
`deploy/compose/docker-start.sh`, waits until it is healthy, then runs
`e2e/spire-https.sh` and `e2e/spire-pop.sh`.

## Project layout

See the table above.

## Editions

Everything here is part of the Community Edition.

## Security

See [SECURITY.md](../SECURITY.md) at the repository root.

## License

Apache-2.0 ([`compose/LICENSE`](compose/LICENSE)).
