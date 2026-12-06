# Brutor Agent Control — Witness

The local transparency service that receipts the Core Gateway's signed evidence tree heads: an unmodified build of an upstream project plus one Brutor entrypoint.

**Edition:** both (one Community image; the Enterprise package runs it too)

## What it is

The Core Gateway registers each signed evidence tree head with a witness
(`POST /transparency/register-statement`) and gets a receipt back; the receipt is what the
evidence chain's "witnessed" grade rests on. This witness runs on your own host under your
control, so the heads it receipts grade `self_witnessed`, never `witnessed`; register an
independent service in the Admin Console for that. The image packages
[capsule-anchor](https://github.com/action-state-group/capsule-anchor) (Action State Group, Inc.,
Apache-2.0) unmodified, at the commit pinned in the `Dockerfile`; the build fails if the checkout
is not exactly that commit. Brutor's only addition is `entrypoint.py`. Documentation:
<https://docs.brutor.ai>.

The witness keeps its log in its own PostgreSQL database (`brutor_witness` in the packages), never
in the gateway's database. The authority's raw Ed25519 public key (the value the Control Plane
pins) is served at `GET /anchor/authority-pubkey`; `GET /health` reports liveness and the storage
backend.

## Requirements

- Docker (the image is the only supported way to run it; there is no host install).
- PostgreSQL reachable from the container. The packages use the platform's own PostgreSQL.
- The image runs Python 3.12 (`python:3.12.16-slim-bookworm`) as the non-root user `witness`
  (uid 1000) and listens on port 8000.

## Quick start

In the packages the witness is the `witness` service of `deploy/compose/docker-compose.yml`, started
with the rest of the platform (`./docker-start.sh` fills the signing key and database password in `.env`);
its read-only log endpoints are published on loopback only, at `127.0.0.1:${WITNESS_PORT:-8300}`.

To build and try the image alone, from the repository root:

```bash
docker buildx bake -f package/docker-bake.hcl witness --load --set witness.tags=brutor-agent-control-witness:dev

docker run -d --name witness \
  -e CAPSULE_ANCHOR_SIGNING_KEY="$(openssl rand -hex 32)" \
  -e CAPSULE_ANCHOR_PUBLIC_HOST=brutor-witness.local \
  -e CAPSULE_ANCHOR_DATABASE_URL=postgresql://<user>:<password>@<host>:5432/brutor_witness \
  -p 8300:8000 brutor-agent-control-witness:dev

curl -fsS localhost:8300/health
curl -fsS localhost:8300/anchor/authority-pubkey
```

## Configuration

Everything except `BRUTOR_WITNESS_CREATE_DATABASE` is upstream configuration (`CAPSULE_ANCHOR_*`).
The ones the packages set:

| Variable | What |
|---|---|
| `CAPSULE_ANCHOR_SIGNING_KEY` | The authority's Ed25519 seed, exactly 64 hex characters (`openssl rand -hex 32`). Changing it invalidates the key the Control Plane pinned. In the packages: `BRUTOR_WITNESS_SIGNING_KEY` in `.env`. |
| `CAPSULE_ANCHOR_DATABASE_URL` | PostgreSQL URL of the witness's own database. The entrypoint creates it on first start, with the URL's own credentials. |
| `CAPSULE_ANCHOR_PUBLIC_HOST` | Display only (the `did:web` identity); the Control Plane pins the key, not the host. |
| `CAPSULE_ANCHOR_OPERATOR` | Operator label shown by the service. |
| `CAPSULE_ANCHOR_PUBLIC_LOG`, `CAPSULE_ANCHOR_TSA_ENABLED` | The packages set `none` and `0`: no external calls. |
| `CAPSULE_ANCHOR_HOST`, `CAPSULE_ANCHOR_PORT` | Bind address and port; the image sets `0.0.0.0` and `8000`. |
| `BRUTOR_WITNESS_CREATE_DATABASE` | `0` skips creating the database (a managed PostgreSQL whose role may not create databases). Default: create it. |

The packages' variables (`WITNESS_PORT`, `WITNESS_DB_NAME`, `WITNESS_PUBLIC_HOST`,
`WITNESS_OPERATOR_LABEL`) are in the `.env` of `deploy/compose/`. The Control Plane registers the bundled witness
through `BRUTOR_LOCAL_WITNESS_URL` (Control Plane `.env.example`); the gateway's
`BRUTOR_EVIDENCE_WITNESS_ENABLED` is in the Core Gateway's `.env.example`. There is no `.env.example` for the witness itself.

## Development

CI is `.github/workflows/witness.yml`. Its two jobs:

```bash
python -m pip install pytest==8.4.2
pytest -q witness/tests                                            # from the repository root
python witness/third_party_licenses.py regenerate community --check  # needs libpq-dev; fails when THIRD_PARTY_LICENSES is stale
```

and the image job: build with `docker buildx bake -f package/docker-bake.hcl witness`, boot it
against a throwaway PostgreSQL, check `GET /health` reports `"storage":"postgres"` and
`/anchor/authority-pubkey` returns a 64-hex key, and check that the image's
`/usr/share/licenses/brutor/THIRD_PARTY_LICENSES` equals the repository's file. Two tests take the
writer lock on a real PostgreSQL and are skipped unless `WITNESS_TEST_DATABASE_URL` names a
database they may lock. Publishing the image is `publish-images.yml`, by hand.

To move the upstream pin, follow the steps at the top of the `Dockerfile`.

**One writer.** The log is appended to by one process. Every replica takes a PostgreSQL session
advisory lock of the witness's database before it serves; the holder runs the app, and another
replica waits as a hot standby that answers 503 to every request, taking over within seconds of the
holder's session ending. The holder stops if it loses the connection that holds the lock.
Successful `GET /health` requests are not logged.

## Project layout

| Path | What |
|---|---|
| `Dockerfile` | Builds capsule-anchor at the pinned commit into `/opt/witness`; hash-locked dependencies; psycopg compiled against Debian's libpq |
| `entrypoint.py` | Creates the database, takes the writer lock, quiets health-check logs, runs upstream |
| `constraints.txt`, `constraints.hashes.txt`, `build-constraints*.txt` | The pinned, hash-checked dependency set |
| `third_party_licenses.py`, `.toml`, `third_party_licenses_tool.txt`, `licence-texts/` | The generator of `THIRD_PARTY_LICENSES` and its configuration |
| [`THIRD_PARTY_LICENSES`](THIRD_PARTY_LICENSES), [`NOTICE`](NOTICE) | Shipped in the image at `/usr/share/licenses/` |
| `tests/` | Single-writer and third-party-licence guard tests |

## Editions

One image serves both editions; there is no `enterprise/` directory. The Community build needs
nothing Enterprise.

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0 (see LICENSE at the repository root). `entrypoint.py` and the
`Dockerfile` carry the Apache-2.0 header. The packaged capsule-anchor is Apache-2.0 (Action State
Group, Inc.); its LICENSE and NOTICE ship in the image at `/usr/share/licenses/capsule-anchor/`,
and `THIRD_PARTY_LICENSES` lists every dependency with its licence text.
