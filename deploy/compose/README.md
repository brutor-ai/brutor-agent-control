# Brutor Agent Control — Community Edition (Compose package)

The open source Brutor Agent Control Community Edition (Apache-2.0): a control plane,
a core gateway and an Admin Console for governing AI agents, models and MCP
servers, with a skill runner and a local witness for compliance evidence. One
tenant, no license key.

**Edition:** Community

## Prerequisites

`./docker-start.sh` checks each of these before it starts anything and prints
one list of what is missing or must be upgraded (see [Start](#start)).

- Docker Engine 23.0.0 or later (Docker Desktop, or Docker Engine on Linux):
  the first that honours the `errnoRet` of the skill runner's seccomp profile
  (Docker Engine 23.0 release notes: "Add support for `DefaultErrnoRet` in
  `seccomp` profiles").
- Docker Compose v2, 2.24.0 or later (`docker compose version`): the package's
  health checks probe every second until their first success (`start_interval`,
  2.24.0, docker/compose#10939), so each service starts a second after the
  ones it waits for are ready; the Compose files also use secrets from the
  environment and process limits (2.6.1) and build secrets from the
  environment (2.7.0, docker/compose#9615).
- For Agent Skill scripts: one file-system layer for the skill runner's
  sandbox, its private root or Landlock (it uses both where it can). The
  private root needs the mounts the package's seccomp profile
  (skill-runner-seccomp.json) allows the runner; on Docker Desktop it holds
  whatever its kernel. Landlock needs Linux 6.2 or later with `landlock` in
  the `lsm=` boot parameter; on a Linux host whose Docker applies AppArmor
  (Ubuntu, Debian) it is the layer that holds. The start script's check is
  the authority for yours. With neither, everything else runs and skill
  scripts are refused
  (see [Agent Skill scripts are refused](#agent-skill-scripts-are-refused-sandbox_unavailable));
  the gVisor overlay (`docker-compose.gvisor.yml`, with the `runsc` runtime)
  is the other way to run them.
- These ports free on your machine: 3002, 5050, 8100, 8300. Each can be
  changed in `.env`. Postgres is not published (5432 only with the opt-in
  overlay, see [Connecting a database tool](#connecting-a-database-tool)).
- CPUs: at least 2 for Docker (the control plane and the gateway are limited
  to 2 each; Docker refuses a limit above what it has).
- Memory: the seven containers use about 0.5 GB at idle on a fresh install
  (control plane about 260 MB, PostgreSQL about 135 MB, the witness about
  50 MB, the rest under 20 MB each) and about 0.65 GB once a few AI Systems
  have run. Their limits add up to 6.25 GB (the control plane 3 GB, the
  gateway 2 GB, the skill runner 1 GB, the witness 256 MB): give Docker at
  least 3 GB, and 6.25 GB or more for heavy use.
- Disk: about 3.8 GB for the seven images (0.11.33), plus your data; 20 GB
  free leaves room for the database, the logs and uploaded media (10 GB by
  default).

Measured on an Apple silicon Mac with Docker Desktop.

## Start

```bash
./docker-start.sh           # macOS, Linux
.\docker-start.bat          # Windows
```

It fills in any secret still empty in `.env` (a downloaded package has them
all; a clone of the source repository has none), checks this machine, downloads
the cloud IP ranges (see [Cloud IP ranges](#cloud-ip-ranges)), starts the stack,
waits until it is healthy and prints the addresses. It asks nothing, so it
also runs without a terminal. It never replaces a value that is already in
`.env`; if one has been edited into something a component would refuse (a
secret under 32 characters, for example), it names the line, says what it
must be and starts nothing. An `.env` of a package from before this release
does not carry over: start from the `.env` this package comes with.

The check prints one list, `ok`, `info`, `WARNING` or `MISSING` per line,
with what to do:

- MISSING stops the start before anything is started: Docker not installed or
  not running, Docker Engine older than 23.0.0, Compose older than 2.24.0,
  fewer CPUs than a service is limited to, less memory than one service's
  limit, less free disk than the images take, a port another program uses.
- WARNING is printed and the start goes on: memory below the sum of the
  limits, little free disk, and a skill sandbox that does not work on this
  Docker. For the last it runs the skill runner's own sandbox self-test once,
  in a throwaway container with the options Compose gives the service, and
  removes it: where the self-test fails (its /health answers 503), the
  warning is the runner's own cause, which names what to do, the stack
  starts and Agent Skill scripts are refused until the cause is fixed.
- info: a file-system layer the runner does without, and why (for example
  `landlock: absent: covered by the private root; ...`).

The start ends with a summary: the containers (`docker compose ps`), the
addresses (with the API docs at the Control Plane's /docs), the first
sign-in, the useful commands (logs, stop, restart, a pg_dump backup,
./docker-cleanup.sh) and last the skill runner's state.

The first start pulls the images, which takes a few minutes on a typical
connection, and sets up the database. Once the images are on your machine a
start from nothing takes about 25 seconds. `docker compose ps` shows every
service as `healthy` when it is ready (the skill runner stays `unhealthy`
where its sandbox cannot work; nothing waits for it).

By hand, without the checks: `docker compose up -d` starts a downloaded package
(its `.env` is filled in).

`docker-start.ps1` and `docker-cleanup.ps1` have not been run on Windows for
this release: PowerShell's own parser read them, their functions were run
under PowerShell 7 on Linux, and their text was compared with the bash
scripts, which are run.

### Build from a clone

In a clone of the source repository this package is `deploy/compose/`, and
`docker-compose.build.yml` beside the Compose file builds every Brutor image
from its component directory instead of pulling it (PostgreSQL and Valkey are
still pulled; every other setting stays the one in `docker-compose.yml`):

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml ./docker-start.sh
```

That fills the empty secrets in `.env`, builds, starts and waits until every
service is healthy. Once `.env` is filled, the same without the script is
`docker compose -f docker-compose.yml -f docker-compose.build.yml up --build -d --wait`:
`--build` builds every Brutor image, `-d` starts in the background and
`--wait` returns once every service is healthy (and fails if one is not).
Without `-d --wait`, Compose stays in the foreground and prints the logs.
The images get local names (`brutor-agent-control-local/...`). A downloaded
package does not carry the build file: it has no source to build from.

### Workload identity with SPIRE

Optional. An agent can authenticate to the gateway with the identity of the
workload it runs as, instead of holding an API key. The `spire` profile of
`docker-compose.yml` shows that on this machine:

```bash
./docker-start.sh --with-spire          # .\docker-start.bat -WithSpire on Windows
```

It starts the seven services as usual, then four more:

| Service | Purpose |
|---|---|
| `spire-server` | SPIRE Server of the trust domain `brutor.local`: issues X.509-SVIDs of one hour and JWT-SVIDs of five minutes, and serves the trust domain's bundle on its bundle endpoint `https://spire-server:8444` inside the Docker network (not published) |
| `spire-oidc` | Its OIDC Discovery Provider, the issuer `https://spire-oidc:8443`: publishes the JWT signing keys for other relying parties, inside the Docker network (not published) |
| `spire-agent` | SPIRE Agent: hands each workload its identity after attesting it by its user id |
| `spire-sample-agent` | A sample agent (Python, the `brutor-agent-auth` SDK) that makes one LLM call through the gateway with its JWT-SVID, then exits |

The script also does what Compose cannot do on its own, and every step is
safe to run again:

1. It generates a single-use join token on the SPIRE Server for the SPIRE
   Agent's first start (again only when no agent holds a valid identity, for
   example after the stack was stopped for more than 12 hours, when it also
   lets the SPIRE Agent start afresh). It hands the token over in the file
   `spire/runtime/join-token`, never on a command line, and clears the file
   once the agent runs. It also writes the server's CA bundle to
   `spire/runtime/bundle.pem` for that first connection.
2. It creates the registration entry `spiffe://brutor.local/sample-agent`
   for user id 10201, the user the sample agent runs as. The SPIRE Agent
   attests by the user id of the calling process, which it reads in the
   process namespace the sample agent shares with it: no Docker socket is
   mounted anywhere.
3. It registers, through the control plane's API as the administrator of
   the first sign-in (from inside the `control-plane` container, so no
   password leaves it): an identity provider "SPIRE (brutor.local)" with the
   workload kind `spiffe`, trust domain `brutor.local`, audience `brutor`
   and one trust bundle source, the SPIRE Server's bundle endpoint
   `https://spire-server:8444` (kind `https_web`); an AI System "Sample
   workload agent" in the stage proposed, with the tenant's enabled chat
   models that have their credential assigned to it (an API key, a cloud
   credential, or none needed: `credential_configured` of the model in the
   control plane's API); and
   the agent identity
   `spiffe://brutor.local/sample-agent`, a member of that AI System and
   allowed to call its models.
4. It runs the sample agent, which prints its SPIFFE ID, the model it called
   and the run it started, and then prints the credential level the control
   plane recorded for that run (`workload`).

The sample agent needs a model with its credential. The models the first
start seeds have no API key, and the script assigns none of them: it lists
them as "not assigned, no credential". On such a start (the first one, unless
a model has its key already) the sample agent's call stops at the model list:
the gateway accepted its JWT-SVID and lists no model for it (its exit status
3). The identity works, so the start ends with exit 0 and prints the next
step: give a model its key (Resources > AI Models > Configuration, Edit, in
the Admin Console; how: https://docs.brutor.ai/getting-started/first-llm-call/#1-add-your-provider-api-key)
and run `./docker-start.sh --with-spire` again (with `--with-mtls` if you started
with it), which assigns it. Any other failure of the sample agent (no
JWT-SVID, the gateway refusing it, the gateway unreachable, no mutual TLS)
ends the start with `ERROR: the sample agent's call did not succeed` and
exit 1, the rest of the stack running. Give a model its key first and the
start assigns it; or, after the start, give the key, assign the model to the
AI System "Sample workload agent" and run the sample agent again:

```bash
docker compose --profile spire run --rm spire-sample-agent
```

`SPIRE_SAMPLE_MODEL` in `.env` names the model it calls; empty, it takes the
first model the gateway lists for it.

The gateway verifies the trust domain's credentials against its trust
bundle, which it fetches from the bundle endpoint and fetches again at the
refresh interval the endpoint names (five minutes): when SPIRE rotates its CA
(every three days; SPIRE publishes the next CA in the bundle before it signs
with it), the gateway already trusts the new one, and nothing is copied
anywhere. If the endpoint cannot be reached, the gateway keeps the bundle it
has for the issuer's grace period (four hours by default) and raises a
critical item in the Assurance Inbox. The issuer `https://spire-oidc:8443` and
the bundle endpoint are TLS only: the control plane refuses a SPIFFE issuer
over plain http. The `install-ca` job signs both endpoints' certificates with
the installation's CA at every start (the same CA as Valkey's), and the
gateway and the control plane trust that CA through `BRUTOR_EXTRA_CA_FILE`,
which `docker-compose.yml` sets for both. There is nothing to configure. To
read the bundle and the discovery document the way the gateway does:

```bash
docker compose exec core curl -s --cacert /run/brutor/ca/ca.crt https://spire-server:8444
docker compose exec core curl -s --cacert /run/brutor/ca/ca.crt \
  https://spire-oidc:8443/.well-known/openid-configuration
```

The gateway and the control plane always allow `spire-oidc` and
`spire-server` as outbound destinations (they do not resolve without the
profile, so they allow nothing then).

The sample agent's image is built here from `spire/sample-agent/`. Every
package goes in by its sha256: the dependencies from PyPI at the versions and
hashes `requirements.txt` pins, and the SDK by the one hash `sdk.txt` pins,
from PyPI or from a wheel of it in `spire/sample-agent/wheels/` (its README
says how to build one in a clone; it is the same file). The SPIRE images are
pulled, pinned by version and digest.

Without the switch none of this exists and the package is the seven services.
`docker compose --profile spire down` stops the profile with the rest (a plain
`docker compose down` leaves SPIRE running); after a start with the mTLS
listener as well, the command names its file too:
`docker compose -f docker-compose.yml -f docker-compose.mtls.yml --profile spire down`.
The start script prints the right one at its end. A stack
stopped for longer than the SPIRE CA's life (three days) needs nothing either:
at its next start SPIRE makes a new CA, the start script lets the SPIRE Agent
attest again, the gateway fetches the new bundle at its next refresh, and the
workloads receive new SVIDs. The control plane's data is kept throughout.

### Mutual TLS with the X.509-SVID

Optional, with SPIRE. The gateway gains its mTLS listener, where an agent
presents its X.509-SVID as its credential, at the level `workload_pop`: the
certificate's key is proven in the TLS handshake, so a copied credential is
of no use. The override `docker-compose.mtls.yml` adds it:

```bash
./docker-start.sh --with-spire --with-mtls      # .\docker-start.bat -WithSpire -WithMtls on Windows
```

The start script refuses the override without `--with-spire` (it needs the
SPIRE Agent). With it:

| What | |
|---|---|
| The listener | `https://localhost:8443` on this host (`BRUTOR_GATEWAY_MTLS_PORT`; `BIND_ADDRESS` as for the other ports), `https://core:8443` in the Docker network; TLS 1.3, a client certificate required |
| Its server certificate | The gateway's own X.509-SVID, `spiffe://brutor.local/brutor-core`, with the DNS names `core` and `localhost` (no IP address: use `localhost`, not `127.0.0.1`), issued by the package's SPIRE for one hour and renewed at half of it. The gateway reads each renewal by itself within a minute: no restart, no long-lived certificate, no CA file to hand to agents |
| `spire-tls-helper` | spiffe-helper (spire/README.md names its version and digest): fetches that SVID from the SPIRE Agent's Workload API, attested by its user id 10202 as the sample agent is, and writes it to the volume `brutor-mtls-server`, which the gateway mounts without write access. The gateway waits for it to be healthy (the certificate written, valid and renewed in time) |
| The sample agent | Makes a second call over mTLS with its X.509-SVID and no token, verifying the gateway's certificate against the trust bundle its own Workload API gives it and the SPIFFE ID `spiffe://brutor.local/brutor-core`; the script prints that run's level too (`workload_pop`) |

`spire-tls-helper` runs in the process namespace of `spire-agent` and stops with
that container. `docker compose restart spire-agent` brings it back too; after a
crash, a plain `docker restart` or an `up` of `spire-agent` alone it may stay
stopped, and then nobody renews the gateway's certificate. At the latest a
quarter of an hour before the certificate ends, `core` becomes `unhealthy` in `docker compose ps` and
writes the reason into its log (`WARNING: the mutual-TLS listener: ...`). Run the
start command above again: it starts the helper and waits until the gateway has
the new certificate. Port 8100 is not affected.

For `curl`, the bundle that verifies the gateway's certificate (valid until
SPIRE's next CA rotation; print it again then), with an X.509-SVID of the
trust domain and its key as the client certificate (`svid.pem` and
`svid_key.pem`, as spiffe-helper writes them for a workload of yours):

```bash
./docker-start.sh --with-spire --print-bundle > bundle.pem
curl --cacert bundle.pem --cert svid.pem --key svid_key.pem -H 'X-Tenant-ID: default' \
  https://localhost:8443/v1/proxy/llm/models
```

The commands of this README then need both files and the profile, for
example `docker compose -f docker-compose.yml -f docker-compose.mtls.yml
--profile spire ps`. The gateway's proxy listener (client certificates
forwarded by a terminating proxy) is not enabled in this package: no proxy
stands in front of it.

### Cloud IP ranges

The core gateway labels the network a call comes from: `cloud` when the
client address is inside an IP range a cloud provider publishes, with the
provider and region (`aws:eu-west-1`, `gcp:europe-west1`, `azure:westeurope`).
The label feeds the identity findings (a key used from a network it was never
used from, or from two networks at once); it is never used to allow or refuse
a call.

No range file is in this package or in any Brutor image, and no IP database
(ASN or country) either. `./docker-start.sh` (`.\docker-start.bat`) downloads the ranges
before each start, after naming the sources, with the gateway's own fetch (the
one-shot service `cloud-ip-ranges`), into the folder `cloud-ip-ranges/` beside
`docker-compose.yml`:

| Provider | Downloaded from | Written as |
|---|---|---|
| AWS | https://ip-ranges.amazonaws.com/ip-ranges.json | `aws-ip-ranges.json` |
| Google Cloud | https://www.gstatic.com/ipranges/cloud.json | `google-cloud.json` |
| Azure | only the Service Tags file you give: Microsoft publishes it as a dated file on its Download Center ("Azure IP Ranges and Service Tags - Public Cloud"), not at a fixed address | `azure-service-tags.json` |

Each file is published by its provider under the provider's own terms, which
apply to your download. The fetch checks each file, records where it came
from, when and its sha256 in `PROVENANCE.json`, and replaces the files of the
folder only with ones that check; a provider it cannot reach keeps its
earlier file. The gateway has the folder mounted without write access at
`/etc/brutor/cloud-ip-ranges` (`BRUTOR_CLOUD_IP_RANGES_DIR`), loads a file only
when its sha256 matches `PROVENANCE.json`, and reads the folder again within
ten minutes of a change, without a restart.

```bash
./docker-start.sh --no-cloud-ranges          # start without the download: no address is labelled cloud
./docker-start.sh --azure-file ~/Downloads/ServiceTags_Public_20261117.json   # and the Azure file
./docker-start.sh --refresh-cloud-ranges     # download again and start nothing
```

On Windows: `.\docker-start.bat -NoCloudRanges`, `.\docker-start.bat -AzureFile <path>`,
`.\docker-start.bat -RefreshCloudRanges`. A download that fails does not stop the
start: the gateway starts with the files already in the folder, or without
the cloud label when there are none. `docker compose up -d` on its own
downloads nothing; the same download by hand, as the folder's owner:

```bash
docker compose --profile cloud-ip-ranges run --rm --user "$(id -u):$(id -g)" cloud-ip-ranges
```

The download goes out the way the gateway does: through the egress proxy and
with the trust file, when `.env` sets them. Its container's file system
cannot be written, so it is given no Compose secret: when the proxy has credentials
(`BRUTOR_OUTBOUND_PROXY_CREDENTIALS`), the start script writes them to a file
in this folder that only you can read
(`.cloud-ip-ranges-proxy-credentials.*`), mounts it without write access for
the one run and deletes it when the run ends. By hand, mount a file holding them yourself:
add `-v <file>:/run/secrets/brutor-proxy-credentials:ro` before
`cloud-ip-ranges`. A download that fails removes what its run created (the
one-shot `install-ca` container, and the volumes and network of a package
that was not running yet), so it leaves nothing behind.

The providers change their ranges every few days. Once a file is more than
30 days old the gateway reports the ranges as stale (a warning in its log once
a day, and "stale" on the network classification line of an AI System's
Identity tab), and the start scripts say so too. Refresh them on a schedule,
from the package folder. On macOS or Linux, a crontab line (`crontab -e`):

```
17 3 * * * cd /path/to/this/folder && ./docker-start.sh --refresh-cloud-ranges >> refresh-cloud-ranges.log 2>&1
```

On Windows, a daily Task Scheduler task that runs
`powershell -NoProfile -ExecutionPolicy Bypass -File C:\path\to\this\folder\docker-start.ps1 -RefreshCloudRanges`.
A refresh that fails exits with 1, so the scheduler reports it; the files
already there stay as they were.

An ASN or country database (MaxMind GeoLite2, IPinfo) adds labels to the
addresses that are not in a cloud range. It is yours to obtain, under its own
licence, if you choose to: the package sets none, and the configuration
reference on https://docs.brutor.ai (Network classification) says how the
gateway is given one.

## Addresses

| What | Address |
|---|---|
| Admin Console | http://localhost:3002 |
| Control plane API | http://localhost:5050 |
| Core gateway (LLM, MCP, A2A, skills) | http://localhost:8100 |

Everything listens on this machine only. `BIND_ADDRESS=0.0.0.0` in `.env`
opens these three ports to your network and nothing else: the database and the
witness stay on this machine, and Valkey is not published at all. Put TLS or
a reverse proxy in front when you do, and set the public URLs in `.env` to the
addresses your browser uses.

Containers you start yourself (the demo system, your own MCP servers and
agents) can join the Docker network `brutor-network` and reach the gateway as
`http://core:8100`.

## First sign-in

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

Then add a model: AI Models, pick a provider, paste your API key.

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

The
[getting-started guide](docs/getting-started-guide.md) continues from here:
a first API key, a first call through the gateway and the demo system.

## The Brutor CLI

The downloaded package carries the Community build of the Brutor CLI (`brutor`)
in `cli/`: the archives for Linux, macOS and Windows, both installers,
`SHA256SUMS`, the SBOM and the Sigstore bundle of every file. The installer
verifies the signature and the checksum before it installs anything, and
needs no network when cosign is installed:

```bash
./cli/install.sh              # Linux, macOS
.\cli\install.ps1           # Windows (PowerShell)
```

Other ways to install it, and how to verify a release by hand:
https://docs.brutor.ai/cli/install/

## Keep `.env`

`.env` holds the keys this installation encrypts and signs with. A stack
started with a different `.env` cannot read the data of this one. If you
download the package again, keep using your first `.env`, or remove the old
data first (see below).

### Replace the platform service key

`BRUTOR_GATEWAY_SERVICE_API_KEY` is the key the installation's own services call the
gateway with. To replace it, after a leak for example:

1. In `.env`, delete the value and leave the line `BRUTOR_GATEWAY_SERVICE_API_KEY=`.
2. Run `./docker-start.sh` (`.\docker-start.bat`) with the options you always start with.
   It generates a new key and restarts the services that use it. Both keys work now.
3. In the Admin Console, open System, Sessions, API keys
   and revoke `system-health-check (registered <date>)`. The old key stops working at once.

The order does not matter for safety: a revoked key never works again, also when it is
still in `.env` at a later start. If you revoke first, the installation's own calls to the
gateway (model health checks, the assurance judge) fail until steps 1 and 2 are done; your
agents' keys are not affected. No data has to be deleted.

## Media

Files users upload and models generate are kept by the core gateway on the
Docker volume `brutor-media` (`media` in `docker-compose.yml`), up to `BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES` in `.env`
(10 GiB). A write that would pass the limit is refused; deleting media makes
room again. The gateway serves the download links itself, signed and built
from `BRUTOR_GATEWAY_PUBLIC_URL`: when the gateway is reached at another
address, set that in `.env` too. Back the volume up with the database, the
stack stopped:

```bash
docker run --rm -v brutor-media:/data -v "$(pwd)/backups:/backup" \
  postgres:16.14-alpine tar czf /backup/media.tar.gz -C /data .
```

To keep media in an S3-compatible store instead, see the configuration
reference on https://docs.brutor.ai.

## Audit spill

Every governed call leaves an audit record, written to the database. When
neither the database nor Redis takes records, the core gateway appends them
to its audit spill on the Docker volume `brutor-audit-wal` (`audit_wal` in
`docker-compose.yml`), flushed to disk, and writes them to the database once
it takes writes again, also after a restart. While no store takes records,
the gateway refuses governed calls (HTTP 503 with `Retry-After`) rather than
serve a call it cannot record. Keep the volume with the installation:
`./docker-cleanup.sh` deletes it with the database.

## Your own certificate authorities

The control plane and the gateway reach identity providers, MCP servers and
model endpoints over TLS, and trust the system's root certificates and this
installation's CA. A server whose certificate a private CA of yours signs (a
Kubernetes API server as a workload issuer, your own SPIRE OIDC Discovery
Provider, an internal MCP server) needs that CA trusted too. Copy its
certificate (PEM, a `.crt` or `.pem` file) onto the volume `extra_trust` and
run the `install-ca` job and the two services again:

```bash
docker compose cp corp-root.crt install-ca:/tls/extra/corp-root.crt
docker compose up -d --force-recreate install-ca core control-plane
```

The job appends every `*.crt` and `*.pem` file there, by name, to the file
both read (`BRUTOR_EXTRA_CA_FILE`), after the installation's CA, and prints
the subject of each. Only CA certificates belong there: a file with a
private key, a server's own certificate or an expired CA stops the job,
which names the file and leaves the trust file as it was; `docker compose
up` stops with it, so the gateway and the control plane do not run until
the file is removed and the command is run again. To list or remove them:

```bash
docker compose run --rm --no-deps --entrypoint ls install-ca /tls/extra
docker compose run --rm --no-deps --entrypoint rm install-ca /tls/extra/corp-root.crt
docker compose up -d --force-recreate install-ca core control-plane
```

## Upgrade

Every Brutor image of the package carries one tag, `BRUTOR_VERSION`; the
package's `docker-compose.yml` has the release it was made for as the default.
To move an installation to a newer release, download the newer package,
unpack it in a folder of its own beside this one, and from that new folder:

```bash
./docker-start.sh --upgrade-from /path/to/this/folder        # .\docker-start.bat -UpgradeFrom C:\path\to\this\folder
```

It changes nothing until its checks pass, and then:

- checks that the data on this machine is the installation of the folder you
  name: its volumes carry that installation's id and the fingerprint of its
  secrets, or, from a release before 0.11.36 (volumes without labels), its
  database opens with that folder's `DB_USER` and `DB_PASSWORD`;
- refuses a downgrade (the folder runs a newer release than the new package:
  a release does not run data a newer one has written) and an edition switch
  (an Enterprise Edition installation does not move to the Community Edition;
  a Community installation moves to the Enterprise Edition with the
  Enterprise package's own `--upgrade-from`, below);
- stops the old installation (its data stays) and backs it up into the old
  folder, `upgrade-backups/<time>/`: a `pg_dump` of each database, an archive
  of every volume with its labels, both `.env` files, with `SHA256SUMS`. The
  folder holds the installation's keys: keep it as you keep `.env`. It prints
  where;
- carries into the new `.env` every value the old download generated (the
  database and Valkey passwords, `ENCRYPTION_KEY`, the signing keys, the
  deployment id, the first password, ...) and the settings the data depends
  on (`DB_USER`, `DB_NAME`, `WITNESS_DB_NAME`, the retired and trusted signing
  keys, the edition and release the installation was first started with).
  Everything else is the new package's: the images, the new settings. It
  names each setting of the old `.env` it did not carry, so that a change you
  made there can be made again here;
- gives the volumes of a release before 0.11.36 the installation's labels
  (each is made again and filled from its archive, then compared file by
  file with what it held);
- starts: the Control Plane brings the database to the new release at its
  start. It prints the release before and after, and the backup's folder;
- renames the old folder's `docker-compose.yml` to
  `docker-compose.yml.upgraded` and leaves `UPGRADED.txt` there: a Compose
  command in that folder would act on the upgraded installation's data.

The way back, from the new folder: it stops the stack, makes every volume
again as it was before the upgrade (with its labels), puts back the new
folder's `.env` and the old folder's `docker-compose.yml`, and starts
nothing. What was written after the upgrade is lost.

```bash
./docker-start.sh --restore-from /path/to/this/folder/upgrade-backups/<time>
(cd /path/to/this/folder && docker compose up -d)
```

The dumps restore one database by hand too
(`pg_restore -d <database> postgres-<database>.dump`, into an empty
database of the same release).

## Community Edition to Enterprise Edition

The Enterprise Edition starts on this installation's data: the AI Systems,
the runs, the contracts and approvals, the audit chain, the evidence and its
witness, the sealed provider keys, the media files. Both packages name the
Compose project and the volumes alike (`brutor-agent-control`,
`brutor-postgres-data`, ...), so nothing is copied but the media files, which
the Enterprise package keeps in its object store.

The move is made from the Enterprise package's folder, with a licence key in
its `.env`, by its start script:

```bash
./docker-start.sh --upgrade-from /path/to/this/folder        # .\docker-start.bat -UpgradeFrom C:\path\to\this\folder
```

It checks that both packages are the same release (the move keeps the
release: upgrade this installation first if the Enterprise package is
newer), takes an inventory of this installation and refuses to go on if it
does not verify, backs up the databases and every volume, carries the
secrets of this `.env` across, has the Enterprise Edition check its licence
and the database, copies the media, starts, and verifies everything of the
inventory again: every row of before, every audit chain, every evidence head
and witness receipt, every sealed value. Then it renames this folder's
`docker-compose.yml`, so that no command here acts on the installation
again. Its guide is on https://docs.brutor.ai (Upgrades, Community Edition
to Enterprise Edition).

The way back is the backup: `./docker-start.sh --restore-from
upgrade-backups/<time>` in the Enterprise folder. This package does not start
on a database the Enterprise Edition has used: it says so and stops, and
`python main.py edition-reset` of the control plane deletes the Enterprise
data when you do want to go back on that database.

## Stop and remove

```bash
docker compose down                  # stop; data is kept
docker compose --profile spire down  # the same, after a start with --with-spire
docker compose -f docker-compose.yml -f docker-compose.mtls.yml --profile spire down  # and with --with-mtls
./docker-cleanup.sh                  # remove the installation (.\docker-cleanup.bat on Windows)
```

Compose stops only what the command names: SPIRE is in a profile and its TLS
helper in a second file, so the plain command leaves them running, and the
Docker network with them.

`docker compose down` waits for the calls in progress: up to 90 seconds, then the core
gateway writes the audit records it holds in memory and stops. With nothing in progress
it stops at once. `BRUTOR_GATEWAY_STOP_GRACE_SECS` in `.env` (120) is the whole time a stop
may take; raise it when calls run longer. A call still open at the end is cut, and is
recorded as interrupted at the next start.

`./docker-cleanup.sh` lists what it removes, then asks "Are you sure?": every
container of this installation, its volumes (ALL ITS DATA: the database, the
keys, the uploaded media), its networks, and the images its Compose files name
(the base file, each overlay and every profile, resolved with this folder's
`.env`), each by its exact `name:tag`. It removes nothing else: no `prune`,
no image another project named. An image another container still uses is not
removed, and the report says so. `--force` (`-Force`) does not ask; without a
terminal and without `--force` it removes nothing.

After it, delete the package folder; nothing else was installed.

## Data from another installation

A Docker volume keeps its data when the stack is removed without `-v`, and
the package's volumes have fixed names (`brutor-postgres-data`, ...). A new
download on a machine where another installation ran would start on that
installation's data, which its own secrets cannot open: the database refuses
the password (`password authentication failed for user "brutor"` in
`docker compose logs postgres`) and the Control Plane never becomes healthy.

So every volume carries four labels from `.env`, made with it and never
changed: the installation's id (`BRUTOR_DEPLOYMENT_ID`), the edition and
release it was first started with (`INSTALLATION_EDITION`,
`INSTALLATION_VERSION`) and a fingerprint of `DB_PASSWORD` and
`ENCRYPTION_KEY` (`INSTALLATION_SECRETS_FINGERPRINT`, their SHA-256, from
which neither can be recovered). Before it starts anything, `./docker-start.sh` (and
`.\docker-start.bat`) reads the labels of every volume of the package on this machine.
The same installation starts without a word. Otherwise it starts nothing,
changes nothing, says what it found (edition, release, installation id,
the date the volumes were made, their names) and the choices:

| Found | The choices |
|---|---|
| Another installation's data | Keep it and upgrade it to this release: `./docker-start.sh --upgrade-from <its folder>` (it names the folder when it finds it on this machine). Or start fresh: `./docker-cleanup.sh`, which DELETES that data for good, then `./docker-start.sh`. Or start that installation from its own folder. |
| Data without labels (made by a release before 0.11.36, or by hand) | The same: it is taken for another installation's. `--upgrade-from` checks that its database opens with that folder's `.env`. |
| This installation's data, but `DB_PASSWORD` or `ENCRYPTION_KEY` in `.env` changed since | Put back the `.env` the installation was started with (an upgrade's backup has a copy, `old.env`). Or start fresh with `./docker-cleanup.sh`. |
| The Enterprise Edition's data, in the Community package | Start it with the Enterprise package. |

`docker compose up -d` without the script does not check: Compose itself
offers to recreate a volume whose labels differ ("Recreate (data will be
lost)?"). Answer no, and start with `./docker-start.sh`.

## One installation per machine

One installation of Brutor Agent Control runs on a machine at a time, in
either edition: this package and the Enterprise package are the same
installation's. They name the Compose project (`brutor-agent-control`), the
volumes (`brutor-postgres-data`, ...), the Docker network `brutor-network`
and the default ports (3002, 5050, 8100, 8300) alike: the Enterprise
Edition starts on this installation's data (see
[Community Edition to Enterprise Edition](#community-edition-to-enterprise-edition)). A
second copy of this package in another folder is the same installation: it
replaces the first copy's containers and uses its data.

To start the other package on a machine without this installation, stop it
first, from its own folder:

```bash
docker compose down        # data is kept
```

`./docker-cleanup.sh` there instead removes it, with its data and images.

## What is running

| Service | Purpose |
|---|---|
| `postgres` | Database (not published on this machine; see [Connecting a database tool](#connecting-a-database-tool)) |
| `install-ca` | Runs once at each start: makes this installation's certificate authority (once, kept on a volume) and the certificates it signs for Valkey and the spire profile's OIDC Discovery Provider and SPIRE Server bundle endpoint; the control plane and the core gateway trust that CA, and those on `extra_trust`, besides the system's roots (`BRUTOR_EXTRA_CA_FILE`) |
| `redis` | Valkey, an open source key-value store that speaks the Redis protocol: usage limits, sessions and cache invalidation. TLS only, with the certificate of `install-ca`, and a password per component |
| `control-plane` | Admin API; owns the database schema |
| `core` | The gateway your agents and clients call |
| `admin-console` | The web console |
| `skill-runner` | Runs skill scripts, on a private network with no way out |
| `witness` | Receipts for signed evidence tree heads |
| `cloud-ip-ranges` | Runs only when the start scripts download the cloud IP ranges (profile `cloud-ip-ranges`): the gateway's fetch, into `cloud-ip-ranges/`; it is given no secret but the egress proxy's credentials, as a file of the run |

With `--with-spire`, also the four services of the `spire` profile (see
Start, Workload identity with SPIRE); with `--with-mtls` as well,
`spire-tls-helper` (see Start, Mutual TLS with the X.509-SVID).

A script's memory limit in this package is held by the runner's readings every 20 ms
and a per-process kernel cap, not by a cgroup (the runner cannot write its cgroup here): a script
can briefly pass its own limit, a one-process burst of 400 MiB lived about 30 ms between two
readings, but never the runner container's own memory limit (1 GB), and this grants it no
privilege. The gVisor overlay is the strict-isolation option (it does not make the memory
limit stricter: gVisor applies neither a cgroup's memory limit nor a per-process
memory cap to a script's mappings).
Guide: https://docs.brutor.ai/agent-skills/sandbox/#memory-limit

To run skill scripts under gVisor, an application kernel between a script and
your host's kernel, install gVisor (`sudo runsc install && sudo systemctl
restart docker`) and start with the overlay:
`docker compose -f docker-compose.yml -f docker-compose.gvisor.yml up -d`.
Guide: https://docs.brutor.ai/agent-skills/sandbox/#gvisor-backend

## Connecting a database tool

Postgres is not published on this machine: the services reach it inside the
Compose network. For a quick query, use psql in its container:

    docker compose exec postgres psql -U brutor -d brutor

To connect psql, pgAdmin or DBeaver from this machine, add the overlay
`docker-compose.postgres-port.yml`, which publishes Postgres on 127.0.0.1 only,
at `DB_PORT` (5432 unless set in `.env`). To keep it for every start, stop and
cleanup, name it in `.env` (on Windows separate the files with `;`):

    COMPOSE_FILE=docker-compose.yml:docker-compose.postgres-port.yml

then run `./docker-start.sh` again. Connect to `127.0.0.1:<DB_PORT>`, database
`DB_NAME`, user `DB_USER`, password `DB_PASSWORD` (all in `.env`).

## Agent Skill scripts are refused (sandbox_unavailable)

The skill runner runs every script in a sandbox of its own and checks it when
it starts and every ten minutes. Where a check fails, the runner stays up and
`unhealthy`, refuses every script (`sandbox_unavailable`), and the rest of the
installation (LLM, MCP and A2A governance) runs as usual. The Admin Console says
why (System Operations, Overview: the skill runner's card; and Agent Skills),
and so do `./docker-start.sh` and `docker compose logs skill-runner`:

```text
every check failed for one reason: ... no file-system layer holds, so no script runs. The
private root could not be built (private root: mount /: Operation not permitted ...: run the
runner with the profile shipped beside the package's compose file (skill-runner-seccomp.json)
...). Landlock cannot stand in: this kernel has no Landlock ...; it needs Linux 6.2 or later
with landlock in the lsm= boot parameter. Or run the gvisor backend
```

The cause names what to do; one of these is enough:

- The private root: the package's seccomp profile, skill-runner-seccomp.json,
  on the skill-runner service (as the compose file has it); where AppArmor
  refuses the mounts, `security_opt` `apparmor=unconfined` for that service.
- Landlock: a kernel 6.2 or later with `landlock` in the `lsm=` boot
  parameter (Docker Desktop's kernel comes with its release).
- Or gVisor: install the `runsc` runtime and start with the overlay,
  `COMPOSE_FILE=docker-compose.yml:docker-compose.gvisor.yml ./docker-start.sh`.

More: https://docs.brutor.ai/agent-skills/sandbox/ and
https://docs.brutor.ai/installation/docker-compose/#agent-skill-scripts-are-refused.

## Known limits

- The Community Edition runs on Docker Compose only, as one installation.
  Kubernetes and the Helm chart, like scaling, clustering and high
  availability, are Enterprise Edition features.
- One instance of each service. Running several gateways or control planes
  side by side is an Enterprise Edition feature.
- Uploaded and generated files are kept on the Docker volume `brutor-media`,
  up to 10 GiB (`BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES` in `.env`); a write past
  the limit is refused. Back the volume up with the database;
  `./docker-cleanup.sh` deletes both.
- Audit records waiting for the database are kept on the Docker volume
  `brutor-audit-wal`, up to 1 GiB; past that, and with the database and
  Redis both refusing records, governed calls are refused with HTTP 503 until
  the database takes writes again.

## Links

- [Getting started](docs/getting-started-guide.md), and
  [what else is documented and where](docs/README.md): the package carries
  what you need to install and run it, and every other subject is a page of
  https://docs.brutor.ai
- Documentation: https://docs.brutor.ai

## Security

See SECURITY.md at the repository root. Do not open a public issue for a
vulnerability.

## License

Apache-2.0: see `LICENSE` and `NOTICE` in this folder.
