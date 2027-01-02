# spire

The `spire` profile of `../docker-compose.yml` (workload identity with
SPIRE) and the mTLS override `../docker-compose.mtls.yml`. `../README.md`
(Start, Workload identity with SPIRE; Mutual TLS with the X.509-SVID) says how
to use them.

| File | What |
|---|---|
| `server.conf` | The SPIRE Server: trust domain `brutor.local`, a CA of 72 hours, agent identities of 12 hours, X.509-SVIDs of one hour, JWT-SVIDs of five minutes, the bundle endpoint `https://spire-server:8444` (profile `https_web`, its certificate from the `install-ca` job) |
| `agent.conf` | The SPIRE Agent: join-token node attestation, the `unix` workload attestor |
| `oidc-discovery-provider.conf` | The OIDC Discovery Provider, the issuer `https://spire-oidc:8443` |
| `register.sh` | Registers the issuer, its trust bundle source, the AI System and the agent identity with the Control Plane (run by the start scripts) |
| `helper.conf` | spiffe-helper of `spire-tls-helper` (the mTLS override): the gateway's X.509-SVID into the volume `brutor-mtls-server` |
| `tls-helper/` | The image of `spire-tls-helper`, built here: spiffe-helper with a health check |
| `sample-agent/` | The sample agent's image, built here |
| `ci/`, `docker-compose.*-ci.yml` | Used only by the end-to-end job `spire-pop` (`../../e2e/spire-pop.sh`) in a clone: short SPIRE lifetimes, the `https_spiffe` bundle profile, Envoy in front of the gateway's proxy listener. Not part of a download |

## Pinned images

| Image | Version | Digest (the multi-platform index) |
|---|---|---|
| `ghcr.io/spiffe/spire-server` | 1.15.5 | `sha256:584a9c5cc95b9457f5033e7e4488d603fffe5ec48a80c4dba14b05c5e1c2c384` |
| `ghcr.io/spiffe/spire-agent` | 1.15.5 | `sha256:3652c732b0f0d36f4dd78394230a1b1cd0ddcc29548a46c67a996b1a78c14481` |
| `ghcr.io/spiffe/oidc-discovery-provider` | 1.15.5 | `sha256:8889641f0eaec84bb42ea1445dff71c0a6a2cfd2a3cfbbee63d17578aaaec7fc` |
| `ghcr.io/spiffe/spiffe-helper` | 0.12.3 | `sha256:58f28329f6be32ab5a80248931845157d858f0aebdf7e462217a43f019e3452f` |
| `envoyproxy/envoy` (CI only) | v1.40.2 | `sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb` |

spiffe-helper's own image carries one static binary and no shell, so no
container health check could run in it. `tls-helper/Dockerfile` copies that
binary, from the image pinned above, onto the Python image the sample agent
is built on (pinned by digest too), with `tls-helper/healthcheck.py`: healthy
once the three files are written, the certificate is valid with more than a
third of its life left, and spiffe-helper reports itself ready. The gateway
starts only then, and its own health check runs the same script (`--gateway`):
the helper stops with the SPIRE Agent's container, and a stopped container
reports nothing.
