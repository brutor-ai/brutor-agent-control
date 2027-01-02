# Getting started with Brutor Agent Control Community Edition

From the downloaded package to a signed-in Admin Console, a first API key and
a first call through the Core Gateway. The figures were measured on an Apple
silicon Mac with Docker Desktop.

The package's `README.md` has the prerequisites, the list of services and the
known limits.

## Start

```bash
./docker-start.sh          # macOS, Linux; .\docker-start.bat on Windows
```

The package's `.env` already holds the secrets and the administrator's
password, generated for your download. There is nothing to edit.

The script checks this machine first and prints one list: Docker installed and
running, Docker Engine 23.0.0 or later, Compose 2.24.0 or later, the CPUs,
memory and disk Docker has, the ports, and the skill sandbox (the skill
runner's own self-test, run once in a throwaway container). A MISSING line
stops it before anything starts, with what to do; a WARNING does not. Where the
skill sandbox cannot work (a kernel without Landlock), everything starts and
Agent Skill scripts are refused until it is fixed: the package's README.md,
"Agent Skill scripts are refused", says what to do.

The first start pulls the images and sets up the database. With the images
already on the machine, `docker compose up -d` returned after 16.7 seconds and
all seven services were healthy after 22.5 seconds. `docker compose up -d` is
the manual way to start, without the checks.

```bash
docker compose ps
```

```text
SERVICE         STATE     HEALTH
admin-console   running   healthy
control-plane   running   healthy
core            running   healthy
postgres        running   healthy
redis           running   healthy
skill-runner    running   healthy
witness         running   healthy
```

The Core Gateway's log says which edition is running:

```bash
docker compose logs core | grep Edition
```

```text
{"level":"INFO","fields":{"message":"Edition check passed: community edition"}, ...}
```

`./docker-start.sh` (macOS, Linux) and `.\docker-start.bat` (Windows) run
`docker compose up`, then wait until the stack is healthy and print the
addresses (the skill runner is not waited for: the end says whether Agent
Skill scripts run). They ask no questions. From a clone of the source
repository they also generate the values a downloaded package already has in
`.env`. Before the stack starts they also download the
IP ranges AWS and Google publish into `cloud-ip-ranges/`, after naming them, so
that the gateway can label a call from a cloud network in its identity
findings; `--no-cloud-ranges` (`-NoCloudRanges`) starts without them. The
package's README.md, "Cloud IP ranges", says more.

Do not export `COMPOSE_PROJECT_NAME` in your shell. The package sets its own
Compose project name, `brutor-agent-control`; an exported one overrides it, and
`docker compose down` then does nothing, without saying so.

## Check it

```bash
curl -s localhost:5050/health                                     # Control Plane
curl -s -o /dev/null -w '%{http_code}\n' localhost:8100/health    # Core Gateway
curl -s localhost:3002/env-config.js | grep URL                   # Admin Console
```

The first answers a JSON document that begins `{"status":"healthy"`. The second
prints `200`. The third prints the two addresses the Admin Console calls from
your browser:

```text
  BRUTOR_CONTROL_PLANE_PUBLIC_URL: "http://localhost:5050",
  BRUTOR_GATEWAY_PUBLIC_URL: "http://localhost:8100",
```

The health endpoints need no credential: Docker's health checks call them.
`docker compose ps` shows the state of every service.

## Sign in

Open the Admin Console at http://localhost:3002 and sign in with:

- User name: the value of `BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME` in `.env` (`admin`)
- Password: the value of `BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD` in `.env`

The password was generated for your copy of the package; there is no stock
password. Both values are read once, when the database is created. To change
the password afterwards, change it in the Admin Console. This administrator is
the only account the installation starts with.

At the first sign-in the console asks you for a second factor, once: a passkey
(your fingerprint, your face or the PIN of your computer), or an authenticator
app if you prefer one. Then it shows ten recovery codes: keep them. Browsers have
passkeys at https:// addresses and at `localhost`, so open the console at
http://localhost:3002, not at a numeric address. Administrators can switch the
second factor off under Settings, Tenant, Security; we advise against it.

Wrong passwords never lock the account: after a few in a row the sign-in
waits, and then asks the console for a second or two of proof of work. An
administrator can clear an account's failed sign-ins in the Admin Console. If
the only administrator loses the second factor and the recovery codes, the
operator's break glass `python main.py admin-2fa-reset USERNAME --reason TEXT --witness NAME`,
run where the Control Plane runs, removes it: see
[Administrator sign-in protection](https://docs.brutor.ai/installation/administrator-sign-in-lock/).

Keep `.env`: it holds the keys this installation encrypts and signs with. A
stack started with a different `.env` cannot read the data of this one.

## First API key and first call through the gateway

Agents, scripts and command-line tools call the Core Gateway with a Brutor API
key. A key belongs to a resource group, and the group's model access,
guardrails and limits come with it.

Run these from the package folder. The first command has the Control Plane issue
a token for fifteen minutes, as the service account `first-steps`, which you see
in the Admin Console under Service Accounts.

```bash
# a token for these commands: administrators sign in with a second factor, and a script has none
TOKEN=$(docker compose exec -T control-plane python main.py automation-token first-steps \
  --reason "the getting-started guide" | grep '^bsa_')

# a resource group, and an API key for it
GID=$(curl -s -X POST localhost:5050/v1/admin/resource-groups -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"first-steps","display_name":"First steps","description":"getting started"}' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("group") or d)["id"])')
KEY=$(curl -s -X POST localhost:5050/v1/admin/resource-groups/$GID/api-keys -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"first-key","description":"getting started","access_mode":"shared"}' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("key_value") or d.get("full_key") or d.get("key"))')
```

The group and the key each answer `201`. The key starts with
`sk_brutor_api_` and its full value is returned this once only.

Now call the Core Gateway, first without the key and then with it:

```bash
curl -s -o /dev/null -w '%{http_code}\n' localhost:8100/v1/proxy/llm/models      # 401: no credential
curl -s localhost:8100/v1/proxy/llm/models -H "Authorization: Bearer $KEY"       # 200
```

The second call answers `200` with `object` and `data`, and `data` is empty: a
resource group reaches only the models that are bound to it, and nothing is
bound to `first-steps` yet. The key names the tenant and the group, so no
tenant header is needed.

## First governed model call

A model call needs a model with a provider key, bound to the key's resource
group. In the Admin Console: paste your provider API key into a model (AI
Models, pick a provider) and create an API key on the Default resource group.
Then send a chat completion to
`http://localhost:8100/v1/proxy/llm/chat/completions` with that key as the
bearer token. The call is checked against the group's access rules, guardrails
and limits, metered and logged.

A catalog entry marked as needing an API URL is saved only with the address
of your own endpoint: Azure, Ollama, LM Studio, vLLM, Databricks and the other
providers that have no address of their own. Without one the Control Plane
refuses the model (`422`, naming `api_url`). The Core Gateway calls that
address from inside the `core` container, where `localhost` is the container
itself, not your machine. This package has no Ollama service. For a model
server on your own machine, Docker Desktop (macOS, Windows) gives containers
the name `host.docker.internal`: an Ollama on its default port is
`http://host.docker.internal:11434`, once `host.docker.internal` is allowed (the
gateway refuses a private address that is not): in the Admin Console, under
Settings > Private addresses, with no restart, or in `BRUTOR_OUTBOUND_ALLOW_HOSTS`
in `.env`. On Linux this compose file does not map
that name; use an address of your machine that containers can reach.

## Run a governed agent end to end

The Brutor Demo System (open source, Apache-2.0,
https://github.com/brutor-ai/brutor-demo-system) is a loan pre-screening agent
that works through models, MCP servers, a skill and a second agent over A2A,
all through the Core Gateway. Its four containers join the package's Docker
network `brutor-network` and reach the gateway as `http://core:8100`. It needs
Python 3.10 or later, an OpenAI API key, and ports 3014, 3015, 9200 and 9201.

```bash
cd brutor-demo-system/brutor-demo-setup
cp .env.example .env
#   OPENAI_API_KEY=...        your key
#   BRUTOR_ENV_FILE=/path/to/this/package/.env
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
./demo.sh up
```

`BRUTOR_ENV_FILE` points the demo at this package's `.env`, from which it reads
the administrator's password. One screening run made three model calls, took 9
to 15 seconds and cost about 0.02 USD. Decisions the agent must not take alone
are held for a person, who decides them in the Admin Console under Mission
Control, Approvals, or with `./demo.sh approve`.

## Workload identity with SPIRE (optional)

An agent can call the core gateway with the identity of the workload it runs
as instead of an API key:

```bash
./docker-start.sh --with-spire                # SPIRE, and a sample agent's call with its JWT-SVID
./docker-start.sh --with-spire --with-mtls    # and the gateway's mTLS listener on https://localhost:8443
```

The script starts SPIRE, registers the issuer `https://spire-oidc:8443`, the
AI System "Sample workload agent" and its identity
`spiffe://brutor.local/sample-agent`, runs the sample agent and prints the
credential level of its run: `workload`, and with the mTLS listener
`workload_pop` for its second call. The sample agent needs a model with its
API key (step "First governed model call"): the script assigns the AI System
only the chat models that have their credential, never a seeded model
without its key. Without one (the first
start, as the seeded models have no key) the gateway accepts the sample
agent's JWT-SVID and lists no model for it: the start says so, prints the
next step (give a model its key, then run `./docker-start.sh --with-spire` again) and
exits 0; any other failure of the sample agent is an `ERROR` and exit 1.
The package's
[README](../README.md#workload-identity-with-spire) says what each step does;
on Windows, `.\docker-start.bat -WithSpire [-WithMtls]`. The Enterprise package has
the same profile and switches.

## Stop and remove

```bash
docker compose down        # stop; data is kept
docker compose -f docker-compose.yml -f docker-compose.mtls.yml --profile spire down  # after --with-spire --with-mtls
./docker-cleanup.sh        # remove the installation: lists, then asks
```

`./docker-cleanup.sh` removes this installation's containers, its volumes (all
its data), its networks and the images its Compose files name, each by its
exact name:tag; nothing else (no prune). `--force` does not ask.

If the demo system is running, stop it first with `./demo.sh down`:
`docker compose down` removes `brutor-network`, which the demo's containers are
attached to.

After `docker compose down`, `docker compose up -d` brought the stack back
healthy in 24 seconds with its data intact: groups, keys, approvals and logs.

## More

- Documentation: https://docs.brutor.ai
- The Enterprise Edition adds more, on a license: it is a separate download
  with its own getting-started guide.
