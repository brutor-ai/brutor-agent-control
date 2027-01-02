# Integration tests

The tests under `tests/integration/` run the gateway's routes and services against a real
Postgres and a real Redis. They are one test binary (`integration`, entry `main.rs`), compiled
only with the `db-tests` feature, so a plain `cargo test` needs no database.

The Enterprise workspace runs the same files a second time, on the Enterprise composition
(`enterprise/tests/integration/main.rs` includes this directory's `main.rs` by path), next to
the Enterprise features' own tests.

## Run

Only ever against a throwaway Postgres. **Never the development database `ai_gateway`**:
`#[sqlx::test]` creates and drops databases on the server it is given.
Two containers on non-default ports are enough:

```bash
docker run -d --name brutor-test-pg -p 127.0.0.1:25432:5432 \
  -e POSTGRES_USER=brutor -e POSTGRES_PASSWORD=throwaway -e POSTGRES_DB=brutor_test \
  postgres:16 -c max_locks_per_transaction=512 -c fsync=off
docker run -d --name brutor-test-redis -p 127.0.0.1:26379:6379 redis:7.4-alpine
```

```bash
export DATABASE_URL=postgresql://<user>:<password>@localhost:<port>/<database>   # the throwaway server
export TEST_REDIS_URL=redis://localhost:<port>/15
export BRUTOR_TEST_DB_IS_DISPOSABLE=1

BRUTOR_TEST_DB_IS_DISPOSABLE=1 tests/schema/prepare-test-template.sh   # once per server, and after the schema fixture changes
cargo nextest run --locked --workspace --lib --tests --features db-tests
```

The test states are built without Redis (`AppConfig::for_test`, `UsageState::new(None)`, the
in-memory twin) unless a test connects to `TEST_REDIS_URL` itself; no variable switches Redis
off. The settings the services read where they use them (the evidence key, the skill runner,
the outbound policy) come from the process environment through the registry, under the
gateway's own rules: a retired variable name left in the shell (the list is in the root
`README.md`) fails the tests that reach such a setting, with the refusal as the message. A test that changes the environment calls `env_vars::reload_for_tests()`. A served gateway refuses to start without Redis. Tests that
prove a limit across replicas use the real Redis (`admission_redis.rs`, `quota_counter_redis.rs`,
`limits_http.rs`, `media_budget_settle.rs`): they take key names of their own and never flush.

One test: `cargo nextest run --locked --features db-tests --test integration -E 'test(<name>)'`.

## Trees a test reads

A test that opens a file outside its own crate's `src/` asks one function where the tree is,
`tests/support/roots.rs` (`roots::tree("enterprise")`, `"control-plane"`, `"repository"`, `"edition-records"`,
`"community"`), and never spells the layout itself (`tests/roots_guard.rs` holds that).

| Variable | Tree | Default | When it is not there |
|---|---|---|---|
| `BRUTOR_ENTERPRISE_ROOT` | the Enterprise workspace | `enterprise/` under the Community root, when it is there | not given: the guards read Community code only. **Given and without source: the run fails** |
| (none) | the repository root, which holds `editions.yaml` (`edition_guard_contract.rs`, `tenant_paths_guard.rs`) | the directory above this one, when `editions.yaml` is there | the test is skipped and the skip is recorded |
| `BRUTOR_CONTROL_REPO` | the control plane (`crypto_interop_v1.rs`, `skill_limits_contract.rs`, the evidence parity fixture) | `../control-plane` | the test fails; with `BRUTOR_TEST_SIBLINGS=optional` it is skipped and the skip is recorded |
| `BRUTOR_SKILL_RUNNER_REPO` | the skill runner (`skill_limits_contract.rs`, the shared scanner and registry checks) | `../skill-runner` | the test is skipped and the skip is recorded |
| `BRUTOR_KB_UPLOADER_REPO`, `BRUTOR_KB_CONNECTOR_SYNC_REPO` | the Enterprise workers (the shared scanner and registry checks) | `../kb-uploader`, `../kb-connectors` (not in the public repository) | the test is skipped and the skip is recorded |
| `BRUTOR_EDITION_RECORDS_DIR` | the directory that holds the edition-install contract (`edition_guard_contract.rs`) | `../release/edition-records` (the Enterprise repository keeps it there; the public one has no `release/`) | the tests that read it are skipped, each with a `SKIPPED:` line that names the place and the variable, and recorded. **Set and not a directory: the run fails** |
| `BRUTOR_COMMUNITY_ROOT` | this crate | found from the crate being compiled | (always there) |

A recorded skip is a `SKIPPED:` line on stderr and, when `BRUTOR_TEST_SKIP_LOG` names a file, a
line in it. `BRUTOR_TEST_SIBLINGS=required` (the private repository's CI) makes every tree that is
not there a failure instead. `scripts/ci-community-alone.sh` sets both variables and prints the skips in its
summary.

## The TLS fixture

The live tests of the extra trust root (`BRUTOR_EXTRA_CA_FILE`) check every case against the
product's own clients: the installation's CA is trusted, the system's roots alone do not trust it,
an unknown CA is refused, and the extra CA is added to the system's roots rather than replacing
them (`SSL_CERT_FILE` stands for the system's roots; each case runs in a child process). The gateway's Redis client
connects to a Valkey that speaks TLS only, its outbound client to an HTTPS server the test serves, both with a
certificate signed by a CA made for the run with the Control Plane's `install_ca`.
`scripts/tls-test-fixture.sh` at the repository root makes it, starts the Valkey (docker) and
writes the `BRUTOR_TEST_TLS_*` variables the tests read (`tests/common/tls_fixture.rs` is the one reader;
`tests/tls_fixture_guard.rs` holds every test to it). Without the fixture the tests are skipped, each saying
so; `BRUTOR_TEST_TLS=required` (CI) makes that a failure:

```bash
scripts/tls-test-fixture.sh up --dir /tmp/brutor-tls --port 26380 --env-file /tmp/brutor-tls.env   # from the repository root
set -a; . /tmp/brutor-tls.env; set +a
BRUTOR_TEST_TLS=required cargo nextest run --locked --workspace --lib --tests
scripts/tls-test-fixture.sh down
```

## How a test gets its database

`#[sqlx::test(migrations = "./tests/migrations")]` creates a database per test and applies the
one migration, `tests/migrations/00000000000000_schema.sql`. That file is generated
(`tests/schema/gen-migration.py`) from `tests/schema/schema.sql`, a `pg_dump --schema-only` of a
database the control plane built, and wraps it in a guard:

- the database was cloned from a `template1` stamped with this schema's SHA-256
  (`prepare-test-template.sh`): the replay is skipped;
- the template holds another schema: the migration fails and says to re-stamp, so no test runs
  against a stale schema;
- no stamped template: the dump is replayed (slow, still correct).

`tests/schema_fixture_guard.rs` fails when the migration does not wrap the current fixture.

## When the control plane's schema changes

The gateway never alters the schema; the control plane's Alembic chain does. After a new
revision:

1. Build a scratch database the way a deployment does: the control plane's `init_database()`
   (`create_all` and stamp), not `alembic upgrade head` (the header of
   `tests/migrations/regen-schema.sh` says why).
2. `POSTGRES_CONTAINER=<container> POSTGRES_DB=<scratch database> tests/migrations/regen-schema.sh`
   rewrites `schema.sql` and the migration (`--check` compares without writing).
3. `tests/schema/gen-test-superset.py` rewrites `tests/schema/test_schema_superset.sql`
   (`--check` in CI).
4. Re-stamp the template (`prepare-test-template.sh`) and drop the scratch database.

## Helpers

`common.rs` seeds tenants, groups, keys and models and builds the application: `full_app` and
`edition_app` are what the binary of the edition running the suite serves; `build_llm_app`,
`build_multimodal_app` and the others mount one route family behind the tenant layer. Upstreams
are `wiremock` servers. Time comes from `common::db_now()`, never `Utc::now()`
(`integration_tests_take_time_from_db_now` guards it).

## Recorded matrices

`credential_surface_matrix.rs` and `tenant_resolution_matrix.rs` ask every route with every kind
of credential and compare with `tests/fixtures/`. Re-record only on purpose, on the Enterprise
composition, and say why in the change; the header of each file gives the command. A re-record
writes every cell as it answers now: when only some kinds are meant to change, merge those kinds
into the previous recording.

## The second-tenant sweep

`second_tenant_sweep.rs` asks every mounted route, as tenant A, about the objects of tenant B: each
path parameter, each text of the body, the query parameters and headers that name an object. The
answer is the one an id nobody has gets, shows nothing of B and changes nothing of B. The objects are
`tests/fixtures/two_tenant_world.sql`, written by the control plane's own sweep
(`control-plane/tests/two_tenant_world.py`; after a change of the schema run
`BRUTOR_WRITE_GATEWAY_WORLD=1 pytest tests/test_two_tenant_world.py` there). A new route needs a row in
`ROUTES` (`credential_surface_matrix.rs`), as for the matrices; when its body or its query names an
object, an entry in `BODIES` or `QUERIES`. The Enterprise workspace runs it on the full composition
(`enterprise/tests/integration/full_second_tenant_sweep.rs`).
