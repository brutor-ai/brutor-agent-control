# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The environment variables of the control plane, Community Edition: each
defined once, here, and read through its definition.

`app/env_registry.py` says what a definition is and what follows from it
(the refusal of malformed values and missing required ones at start,
`.env.example`, the configuration tables, `--print-env`). The Enterprise
Edition's variables are defined in its own package and join the registry
through its extension.

A name is the product's own when it starts with `BRUTOR_`. The others are
names that belong to something else and are kept as that something spells
them: a library's or a service's (`DATABASE_URL`, `REDIS_URL`), the secret
every component of an installation shares (`ENCRYPTION_KEY`), and Gunicorn's number
of workers (`GUNICORN_WORKERS`, read by `gunicorn.conf.py`; every other
Gunicorn setting is fixed there).
"""

from __future__ import annotations

import json
import re
from typing import Optional

from app.env_registry import (
    BOOLEAN,
    INTEGER,
    LIST,
    PATH,
    REGISTRY,
    STRING,
    URL,
    EnvVar,
)

_BOOLEAN = "true, false, 1, 0, yes, no, on, off"
_SECRET = "<output of: openssl rand -hex 32>"


def _json_array_of_objects(raw: str) -> Optional[str]:
    try:
        parsed = json.loads(raw)
    except ValueError:
        return "a JSON array of objects"
    if not isinstance(parsed, list) or not all(isinstance(entry, dict) for entry in parsed):
        return "a JSON array of objects"
    return None


def _http_url(raw: str) -> Optional[str]:
    return None if raw.strip().lower().startswith(("http://", "https://")) else "an http:// or https:// URL"


_HOST_PORT = "host:port (an IPv6 address in brackets, [::]:5050), port 1 to 65535"


def split_listen_addr(raw: str) -> Optional[tuple]:
    """`(host, port)` of a `host:port` listen address (an IPv6 host in
    brackets, returned without them); None when `raw` is not one."""
    host, separator, port = raw.strip().rpartition(":")
    if not separator or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        return None
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")) or len(host) < 3:
            return None
        host = host[1:-1]
    elif ":" in host:
        return None
    if not host or any(c.isspace() or c in "/[]" for c in host):
        return None
    return host, int(port)


def _listen_addr(raw: str) -> Optional[str]:
    return None if split_listen_addr(raw) else _HOST_PORT


# --- the database, Redis and the two shared secrets --------------------------------

DATABASE_URL = EnvVar(
    name="DATABASE_URL",
    own_service=True,
    kind=URL,
    required=True,
    secret=True,
    description=(
        "PostgreSQL connection string of the installation's database. The Control Plane creates "
        "and migrates the schema there at start; the Core Gateway and the worker services read "
        "the same database. TLS towards PostgreSQL is set in the URL with libpq's own "
        "parameters (`?sslmode=verify-full&sslrootcert=/path/root.crt`, and `sslcert`, "
        "`sslkey` for a client certificate), as for the Core Gateway; the Control Plane "
        "never replaces them."
    ),
    example="postgresql://<user>:<password>@localhost:5432/<database>",
    accepted="a postgresql:// URL",
)

REDIS_URL = EnvVar(
    name="REDIS_URL",
    own_service=True,
    kind=URL,
    secret=True,
    description=(
        "Redis (or Valkey) the Control Plane publishes cache invalidations on, so that the Core "
        "Gateway applies a configuration change at once, and holds its rate limits and failed "
        "sign-in counts in, so that every Control Plane process counts the same (each worker, and in "
        "the Enterprise Edition every instance of a deployment of several). Must be the gateway's Redis. "
        "Unset: nothing is published, the gateway picks changes up when its caches expire, "
        "the limits hold per process, and no day of the cost roll-up closes (the gateways' "
        "audit watermarks are read here). rediss:// connects with TLS, verifying the server's certificate."
    ),
    example="redis://<host>:6379/0",
    accepted="a redis:// or rediss:// URL",
)


BRUTOR_EXTRA_CA_FILE = EnvVar(
    name="BRUTOR_EXTRA_CA_FILE",
    kind=PATH,
    description=(
        "PEM file of one or more certificate authorities trusted in addition to the system's root "
        "certificates by every TLS connection the Control Plane makes: Redis (a rediss:// "
        "REDIS_URL), every client of an administrator-entered destination (identity providers, "
        "MCP servers, registries, webhooks, witnesses, traffic imports, the public services the "
        "product calls), every client of the installation's own services (the Core Gateway, the "
        "local witness, Qdrant, the MCP Registry) and the AWS SDK (the S3 audit export, the Bedrock "
        "probe, the ECS deployment). The packages (and the Enterprise Edition's Helm chart) set it to the CA they make "
        "per installation, which signs their Valkey's certificate (and the SPIRE OIDC Discovery "
        "Provider's), followed by the operator's own. Unset: the system's roots only. The start "
        "is refused when the file cannot be read or holds no certificate."
    ),
    example="/run/brutor/ca/ca.crt",
    accepted="a path to a PEM file with one or more certificates",
)

ENCRYPTION_KEY = EnvVar(
    name="ENCRYPTION_KEY",
    kind=STRING,
    required=True,
    secret=True,
    description=(
        "Encrypts the credentials the Control Plane stores (provider keys, MCP server tokens, "
        "OAuth client secrets). Must equal the Core Gateway's ENCRYPTION_KEY, which decrypts "
        "them. A value from an example file is refused."
    ),
    example=_SECRET,
    accepted="at least 32 characters, not a placeholder",
)

# --- the server -------------------------------------------------------------------------

BRUTOR_CONTROL_PLANE_LISTEN_ADDR = EnvVar(
    name="BRUTOR_CONTROL_PLANE_LISTEN_ADDR",
    kind=STRING,
    default="0.0.0.0:5050",
    description=(
        "Address the Control Plane's HTTP server binds, under Gunicorn (every image) and under "
        "`python main.py` (where --listen-addr takes precedence)."
    ),
    example="127.0.0.1:5050",
    accepted=_HOST_PORT,
    check=_listen_addr,
)

BRUTOR_CONTROL_PLANE_PUBLIC_URL = EnvVar(
    name="BRUTOR_CONTROL_PLANE_PUBLIC_URL",
    kind=URL,
    description=(
        "Base URL of the Control Plane as a browser reaches it. Reported by GET / and in the "
        "start banner. The Admin Console is given the same value under the same name. Unset: "
        "http:// and BRUTOR_CONTROL_PLANE_LISTEN_ADDR."
    ),
    example="https://control.example.com",
    accepted="an http:// or https:// URL",
    check=_http_url,
)

BRUTOR_ADMIN_CONSOLE_PUBLIC_URL = EnvVar(
    name="BRUTOR_ADMIN_CONSOLE_PUBLIC_URL",
    kind=URL,
    description=(
        "Base URL of the Admin Console as a browser reaches it: where the CLI's device sign-in "
        "sends the person to approve (<url>/device). Unset: the one origin BRUTOR_CORS_ORIGINS "
        "lists; with several listed, the device sign-in is unavailable (503) until it is set."
    ),
    example="https://admin.example.com",
    accepted="an http:// or https:// URL",
    check=_http_url,
)

BRUTOR_VERSION = EnvVar(
    name="BRUTOR_VERSION",
    kind=STRING,
    default="dev",
    description=(
        "Version the Control Plane reports (GET /, the OpenAPI document) and records with what "
        "it measures. The images set it at build time; the packages set it to the version of "
        "the package."
    ),
    example="1.4.0",
    accepted="a version string",
)

def log_level_name(raw: str) -> str:
    """The stored spelling of a log level: upper case, and `WARN` (the
    Rust services' spelling, which the packages set for every service)
    as `WARNING`."""
    level = raw.strip().upper()
    return "WARNING" if level == "WARN" else level


BRUTOR_LOG_LEVEL = EnvVar(
    name="BRUTOR_LOG_LEVEL",
    kind=STRING,
    default="INFO",
    choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
    normalize=log_level_name,
    description=(
        "Lowest level the Control Plane logs, under Gunicorn and under `python main.py` (where "
        "--log-level takes precedence). Gunicorn's own messages follow the same level. `warn` "
        "and `warning` are the same level, so that one value serves the Python and the Rust "
        "services of a package."
    ),
    example="DEBUG",
    accepted="DEBUG, INFO, WARN or WARNING, ERROR or CRITICAL (any case)",
)

BRUTOR_LOG_JSON_ENABLED = EnvVar(
    name="BRUTOR_LOG_JSON_ENABLED",
    kind=BOOLEAN,
    default="false",
    description=(
        "Writes the Control Plane's log as one JSON object per line instead of text, under "
        "Gunicorn and under `python main.py` (where --json-logs also switches it on)."
    ),
    example="true",
    accepted=_BOOLEAN,
)

# --- CORS -------------------------------------------------------------------------------

def _origins(raw: str) -> Optional[str]:
    from app.middleware.cors import origin_mismatch

    for item in (part.strip() for part in raw.split(",")):
        if item and origin_mismatch(item):
            return f"origins (scheme://host[:port], no path, no wildcard): {origin_mismatch(item)}"
    return None


BRUTOR_CORS_ORIGINS = EnvVar(
    name="BRUTOR_CORS_ORIGINS",
    kind=LIST,
    required=True,
    check=_origins,
    description=(
        "Origins that may call the admin API from a browser: the Admin Console's, exactly as the "
        "browser shows it (scheme, host and any port). Required: there is no default list, and "
        "never a wildcard. A browser sign-in from another origin is refused, and a session "
        "cookie is only accepted on a write that comes from one of them. The Core Gateway "
        "reads the same variable."
    ),
    example="https://admin.example.com,https://portal.example.com",
    accepted="comma-separated origins (scheme://host[:port], http or https, no path, no wildcard)",
)

# --- reverse proxies --------------------------------------------------------------------

def _check_trusted_proxies(raw: str):
    from app.middleware.trusted_proxies import check

    return check(raw)


BRUTOR_TRUSTED_PROXIES = EnvVar(
    name="BRUTOR_TRUSTED_PROXIES",
    kind=LIST,
    check=_check_trusted_proxies,
    empty_unsets=True,
    description=(
        "Reverse proxies whose forwarded headers are believed. A request's client IP (audit "
        "rows, sessions, dynamic client registration) is the connecting address unless that "
        "address is listed; then it is the right-most X-Forwarded-For address that is not "
        "itself listed. X-Forwarded-Proto and X-Forwarded-Host are used only from a listed "
        "proxy. Unset: no forwarded header is believed, and behind a proxy the proxy's address "
        "is recorded. The Core Gateway reads the same variable."
    ),
    example="10.0.0.0/8,192.168.1.10",
    accepted="comma-separated IP addresses and CIDR ranges (no host names, no *)",
)

BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED = EnvVar(
    name="BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED",
    kind=BOOLEAN,
    default="false",
    description=(
        "Refuse, with 400 forwarded_header_from_untrusted_peer, a request that carries a "
        "forwarded header (X-Forwarded-For, Forwarded, X-Real-IP, True-Client-IP, "
        "CF-Connecting-IP, X-Forwarded-Client-Cert) from a connecting address that is not in "
        "BRUTOR_TRUSTED_PROXIES, instead of recording that address as the caller. Off: such a "
        "request is served and a warning is logged at most once a minute. The Core Gateway "
        "reads the same variable."
    ),
    example="true",
    accepted=_BOOLEAN,
)

# --- the database engine ------------------------------------------------------------------

BRUTOR_CONTROL_PLANE_DB_POOL_SIZE = EnvVar(
    name="BRUTOR_CONTROL_PLANE_DB_POOL_SIZE",
    kind=INTEGER,
    default="20",
    minimum=1,
    description=(
        "Advanced. Connections each Control Plane worker keeps open to PostgreSQL; under load "
        "a worker opens as many again, closed when idle. With GUNICORN_WORKERS it bounds the "
        "connections the Control Plane can hold: workers x 2 x pool size, which must stay "
        "below PostgreSQL's max_connections together with the Core Gateway's pool."
    ),
    example="10",
    accepted="a whole number, 1 or more",
)

BRUTOR_TOOL_PRICE_CEILING_USD = EnvVar(
    name="BRUTOR_TOOL_PRICE_CEILING_USD",
    kind=INTEGER,
    default="100000",
    minimum=1,
    maximum=1_000_000_000,
    description=(
        "The highest maximum price per call any tenant may set, in US dollars: a declared price "
        "(an MCP tool, resource or prompt, a skill, an agent task) above it is refused when it "
        "is saved and when it is called, whatever the tenant's own maximum (Settings, default "
        "1000). Must be the Core Gateway's value."
    ),
    example="100000",
    accepted="a whole number of US dollars, 1 to 1000000000",
)

BRUTOR_DB_COMMAND_TIMEOUT_SECS = EnvVar(
    name="BRUTOR_DB_COMMAND_TIMEOUT_SECS",
    kind=INTEGER,
    default="60",
    minimum=1,
    description=(
        "Advanced. Seconds a statement may run before PostgreSQL cancels it (statement_timeout). "
        "Migrations at start are not bound by it."
    ),
    example="120",
    accepted="a whole number of seconds, 1 or more",
)

# --- the keyring ---------------------------------------------------------------------------

BRUTOR_KEYRING_RELOAD_SECS = EnvVar(
    name="BRUTOR_KEYRING_RELOAD_SECS",
    kind=INTEGER,
    default="30",
    minimum=1,
    maximum=120,
    description=(
        "Advanced. How often the Control Plane reads the key table again to pick up a key rotation. "
        "A process never seals with a keyring older than two intervals; a staged key version "
        "activates at least 300 seconds after it is staged, which covers two intervals of every "
        "component."
    ),
    example="30",
    accepted="a whole number of seconds, 1 to 120",
)

BRUTOR_KEYRING_REENCRYPT_SECS = EnvVar(
    name="BRUTOR_KEYRING_REENCRYPT_SECS",
    kind=INTEGER,
    default="300",
    minimum=1,
    description=(
        "Advanced. How often the re-encryption job moves the stored secrets that are not under "
        "the encrypting key version to it (one process of the installation at a time)."
    ),
    example="300",
    accepted="a whole number of seconds, 1 or more",
)

# The keyring's key backends: the same variables, read the same way, as the core
# gateway's (`crates/brutor-keyring/src/providers/`; `app/services/keyring/providers/`).

BRUTOR_KEYRING_BACKEND = EnvVar(
    name="BRUTOR_KEYRING_BACKEND",
    kind=STRING,
    default="local",
    choices=("local", "aws-kms", "gcp-kms", "azure-key-vault", "vault-transit", "pkcs11",),
    normalize=str.lower,
    description=(
        "The key backend that wraps the keyring's root keys: new key versions and re-wraps go under it. "
        "local derives the key-encryption key from ENCRYPTION_KEY in the process; aws-kms, gcp-kms, "
        "azure-key-vault, vault-transit and pkcs11 keep it in AWS KMS, Google Cloud KMS, Azure Key Vault "
        "or Managed HSM, HashiCorp Vault Transit or a PKCS#11 token (an HSM), where it never leaves. The "
        "backend named must be configured (its key variable set). Every component of an installation sets "
        "the same backends."
    ),
    example="aws-kms",
    accepted="local, aws-kms, gcp-kms, azure-key-vault, vault-transit or pkcs11",
)

BRUTOR_KEYRING_REQUIRE_HSM_ENABLED = EnvVar(
    name="BRUTOR_KEYRING_REQUIRE_HSM_ENABLED",
    kind=BOOLEAN,
    default="false",
    description=(
        "Refuse the start when a configured provider backend's key is not in a hardware security module "
        "(a Cloud KMS SOFTWARE key, a Key Vault RSA key, a Vault Transit key, a software PKCS#11 slot). "
        "Needs a provider backend."
    ),
    example="true",
    accepted="true, false, 1, 0, yes, no, on, off",
)

BRUTOR_KEYRING_BACKEND_HEALTH_SECS = EnvVar(
    name="BRUTOR_KEYRING_BACKEND_HEALTH_SECS",
    kind=INTEGER,
    default="60",
    minimum=10,
    maximum=3600,
    description=(
        "Advanced. How often each configured key backend is checked (its key answers, is enabled and fit, "
        "and a probe value wraps and unwraps). The result is shown under Settings, Keys and in the health "
        "report; a backend that is down stops a key rotation, never a request."
    ),
    example="60",
    accepted="a whole number of seconds, 10 to 3600",
)

BRUTOR_KEYRING_AWS_KMS_KEY_ID = EnvVar(
    name="BRUTOR_KEYRING_AWS_KMS_KEY_ID",
    kind=STRING,
    description=(
        "The AWS KMS key that wraps the keyring's roots: a key ARN, an alias ARN, a key id or "
        "alias/<name> (a symmetric ENCRYPT_DECRYPT key). Set: the aws-kms backend is configured. "
        "Credentials: the AWS SDK's chain (environment, profile, web identity, the ECS task role, the "
        "instance role)."
    ),
    example="arn:aws:kms:eu-west-1:123456789012:alias/brutor-keyring",
    accepted="a key ARN, alias ARN, key id or alias/<name>",
)

BRUTOR_KEYRING_AWS_KMS_REGION = EnvVar(
    name="BRUTOR_KEYRING_AWS_KMS_REGION",
    kind=STRING,
    description=(
        "The region of the AWS KMS key. Unset: the region of the key's ARN, else the AWS SDK's region."
    ),
    example="eu-west-1",
    accepted="a region name",
)

BRUTOR_KEYRING_AWS_KMS_ENDPOINT = EnvVar(
    name="BRUTOR_KEYRING_AWS_KMS_ENDPOINT",
    own_service=True,
    kind=URL,
    description=(
        "Advanced. The AWS KMS endpoint (a VPC endpoint, a FIPS endpoint). Unset: the region's public "
        "endpoint."
    ),
    example="https://kms-fips.eu-west-1.amazonaws.com",
    accepted="an http:// or https:// URL",
)

BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS = EnvVar(
    name="BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS",
    kind=LIST,
    description=(
        "Key ARNs the aws-kms backend still unwraps under, besides its key: the keys roots were wrapped "
        "under before a move to another key, until the re-wrap is done. A key not listed (and not the "
        "configured one) is refused."
    ),
    example="arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
    accepted="comma-separated key ARNs",
)

BRUTOR_KEYRING_GCP_KMS_KEY = EnvVar(
    name="BRUTOR_KEYRING_GCP_KMS_KEY",
    kind=STRING,
    description=(
        "The Google Cloud KMS key that wraps the keyring's roots: "
        "projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key> (purpose "
        "ENCRYPT_DECRYPT; protection level HSM keeps it in Cloud HSM). Set: the gcp-kms backend is "
        "configured."
    ),
    example="projects/acme/locations/europe-west1/keyRings/brutor/cryptoKeys/keyring",
    accepted="a CryptoKey resource name",
)

BRUTOR_KEYRING_GCP_KMS_ENDPOINT = EnvVar(
    name="BRUTOR_KEYRING_GCP_KMS_ENDPOINT",
    own_service=True,
    kind=URL,
    default="https://cloudkms.googleapis.com",
    description=(
        "Advanced. The Cloud KMS endpoint (a Private Service Connect endpoint, a regional endpoint)."
    ),
    example="https://cloudkms.googleapis.com",
    accepted="an http:// or https:// URL",
)

BRUTOR_KEYRING_GCP_CREDENTIALS_FILE = EnvVar(
    name="BRUTOR_KEYRING_GCP_CREDENTIALS_FILE",
    kind=PATH,
    description=(
        "The Google credentials file of the gcp-kms backend: a service account key, an authorized user, "
        "or an external account (workload identity federation, with a file- or URL-sourced subject "
        "token). Unset: the metadata server (GCE, GKE workload identity, Cloud Run)."
    ),
    example="/run/secrets/gcp-kms-credentials.json",
    accepted="a readable file",
)

BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS = EnvVar(
    name="BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS",
    kind=LIST,
    description=(
        "CryptoKey resource names the gcp-kms backend still unwraps under, besides its key, until a re- "
        "wrap to the new key is done."
    ),
    example="projects/acme/locations/europe-west1/keyRings/brutor/cryptoKeys/keyring-2025",
    accepted="comma-separated CryptoKey resource names",
)

BRUTOR_KEYRING_AZURE_KEY_ID = EnvVar(
    name="BRUTOR_KEYRING_AZURE_KEY_ID",
    own_service=True,
    kind=URL,
    description=(
        "The Azure Key Vault or Managed HSM key that wraps the keyring's roots: "
        "https://<vault>/keys/<name>, optionally with /<version> (an RSA or RSA-HSM key permitting "
        "wrapKey and unwrapKey). Without a version, new wraps use the key's current version. Set: the "
        "azure-key-vault backend is configured."
    ),
    example="https://acme-brutor.vault.azure.net/keys/keyring",
    accepted="https://<vault>/keys/<name>[/<version>]",
)

BRUTOR_KEYRING_AZURE_TENANT_ID = EnvVar(
    name="BRUTOR_KEYRING_AZURE_TENANT_ID",
    kind=STRING,
    description=(
        "The Entra ID tenant of the azure-key-vault backend's client secret, certificate or federated "
        "token. A managed identity needs none."
    ),
    example="00000000-0000-0000-0000-000000000000",
    accepted="a tenant id",
)

BRUTOR_KEYRING_AZURE_CLIENT_ID = EnvVar(
    name="BRUTOR_KEYRING_AZURE_CLIENT_ID",
    kind=STRING,
    description=(
        "The Entra ID application (client) id of the azure-key-vault backend; with a managed identity, "
        "the client id of a user-assigned identity (unset: the system-assigned one)."
    ),
    example="00000000-0000-0000-0000-000000000000",
    accepted="a client id",
)

BRUTOR_KEYRING_AZURE_CLIENT_SECRET = EnvVar(
    name="BRUTOR_KEYRING_AZURE_CLIENT_SECRET",
    kind=STRING,
    secret=True,
    description=(
        "The client secret of the azure-key-vault backend's application. One of this, "
        "BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE or BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE; none "
        "of them: the managed identity."
    ),
    example="<client secret>",
    accepted="the application's client secret",
)

BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE = EnvVar(
    name="BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE",
    kind=PATH,
    description=(
        "A PEM file with the application's certificate and its RSA private key: the azure-key-vault "
        "backend signs in with a client assertion."
    ),
    example="/run/secrets/azure-kv-client.pem",
    accepted="a readable PEM file",
)

BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE = EnvVar(
    name="BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE",
    kind=PATH,
    description=(
        "A token file the platform keeps current (AKS workload identity): the azure-key-vault backend "
        "signs in with it as a federated credential. Read at every sign-in."
    ),
    example="/var/run/secrets/azure/tokens/azure-identity-token",
    accepted="a file path",
)

BRUTOR_KEYRING_AZURE_AUTHORITY_HOST = EnvVar(
    name="BRUTOR_KEYRING_AZURE_AUTHORITY_HOST",
    own_service=True,
    kind=URL,
    default="https://login.microsoftonline.com",
    description=(
        "Advanced. The Entra ID authority (a sovereign cloud's: https://login.microsoftonline.us, "
        "https://login.chinacloudapi.cn)."
    ),
    example="https://login.microsoftonline.com",
    accepted="an https:// URL",
)

BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS = EnvVar(
    name="BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS",
    kind=LIST,
    description=(
        "Key URLs the azure-key-vault backend still unwraps under, besides its key, until a re-wrap to "
        "the new key is done. Every version of a listed key without a version is trusted."
    ),
    example="https://acme-brutor.vault.azure.net/keys/keyring-2025",
    accepted="comma-separated key URLs",
)

IDENTITY_ENDPOINT = EnvVar(
    name="IDENTITY_ENDPOINT",
    own_service=True,
    kind=URL,
    description=(
        "Set by Azure App Service and Container Apps: their managed identity's token endpoint, which the "
        "azure-key-vault backend's managed identity uses (with IDENTITY_HEADER). Unset: the instance "
        "metadata service."
    ),
    example="http://localhost:42356/msi/token",
    accepted="an http:// or https:// URL",
)

IDENTITY_HEADER = EnvVar(
    name="IDENTITY_HEADER",
    kind=STRING,
    secret=True,
    description=(
        "Set by Azure App Service and Container Apps with IDENTITY_ENDPOINT: the header value their token "
        "endpoint requires."
    ),
    example="<set by the platform>",
    accepted="the platform's value",
)

BRUTOR_KEYRING_VAULT_ADDR = EnvVar(
    name="BRUTOR_KEYRING_VAULT_ADDR",
    own_service=True,
    kind=URL,
    description=(
        "The HashiCorp Vault (or OpenBao) server of the vault-transit backend."
    ),
    example="https://vault.internal:8200",
    accepted="an http:// or https:// URL",
)

BRUTOR_KEYRING_VAULT_NAMESPACE = EnvVar(
    name="BRUTOR_KEYRING_VAULT_NAMESPACE",
    kind=STRING,
    description=(
        "The Vault Enterprise namespace of the vault-transit backend. Unset: none."
    ),
    example="brutor",
    accepted="a namespace path",
)

BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT = EnvVar(
    name="BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT",
    kind=STRING,
    default="transit",
    description=(
        "The mount path of the Transit secrets engine."
    ),
    example="transit",
    accepted="a mount path",
)

BRUTOR_KEYRING_VAULT_TRANSIT_KEY = EnvVar(
    name="BRUTOR_KEYRING_VAULT_TRANSIT_KEY",
    kind=STRING,
    description=(
        "The Transit key that wraps the keyring's roots: an aes256-gcm96, aes128-gcm96 or "
        "chacha20-poly1305 key that is not exportable (or a Vault Enterprise managed key, in an HSM). "
        "Set: the vault-transit backend is configured."
    ),
    example="brutor-keyring",
    accepted="a key name",
)

BRUTOR_KEYRING_VAULT_TOKEN = EnvVar(
    name="BRUTOR_KEYRING_VAULT_TOKEN",
    kind=STRING,
    secret=True,
    description=(
        "A Vault token for the vault-transit backend. Exactly one way to log in: this, "
        "BRUTOR_KEYRING_VAULT_TOKEN_FILE, AppRole (BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID) or Kubernetes "
        "(BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE)."
    ),
    example="<vault token>",
    accepted="a Vault token",
)

BRUTOR_KEYRING_VAULT_TOKEN_FILE = EnvVar(
    name="BRUTOR_KEYRING_VAULT_TOKEN_FILE",
    kind=PATH,
    description=(
        "A file holding a Vault token another process keeps current (Vault Agent's sink); read again at "
        "every log-in."
    ),
    example="/vault/secrets/token",
    accepted="a file path",
)

BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID = EnvVar(
    name="BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID",
    kind=STRING,
    description=(
        "The AppRole role id the vault-transit backend logs in with (with "
        "BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE)."
    ),
    example="00000000-0000-0000-0000-000000000000",
    accepted="a role id",
)

BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE = EnvVar(
    name="BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE",
    kind=PATH,
    description=(
        "A file holding the AppRole secret id; read at every log-in."
    ),
    example="/run/secrets/vault-secret-id",
    accepted="a readable file",
)

BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE = EnvVar(
    name="BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE",
    kind=STRING,
    description=(
        "The Vault Kubernetes auth role the vault-transit backend logs in with, presenting the pod's "
        "service account token."
    ),
    example="brutor",
    accepted="a role name",
)

BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE = EnvVar(
    name="BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE",
    kind=PATH,
    default="/var/run/secrets/kubernetes.io/serviceaccount/token",
    description=(
        "Advanced. The service account token the Kubernetes log-in presents."
    ),
    example="/var/run/secrets/kubernetes.io/serviceaccount/token",
    accepted="a file path",
)

BRUTOR_KEYRING_VAULT_AUTH_MOUNT = EnvVar(
    name="BRUTOR_KEYRING_VAULT_AUTH_MOUNT",
    kind=STRING,
    description=(
        "Advanced. The mount path of the AppRole or Kubernetes auth method. Unset: approle or kubernetes."
    ),
    example="kubernetes-prod",
    accepted="a mount path",
)

BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS = EnvVar(
    name="BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS",
    kind=LIST,
    description=(
        "Transit keys (<mount>/keys/<name>) the vault-transit backend still unwraps under, besides its "
        "key, until a re-wrap to the new key is done. A rotation of the same Transit key needs no entry."
    ),
    example="transit/keys/brutor-keyring-2025",
    accepted="comma-separated <mount>/keys/<name>",
)

BRUTOR_KEYRING_PKCS11_MODULE = EnvVar(
    name="BRUTOR_KEYRING_PKCS11_MODULE",
    kind=PATH,
    description=(
        "The PKCS#11 module (a shared library) of the pkcs11 backend's token: the HSM vendor's, or "
        "SoftHSM's."
    ),
    example="/usr/lib/softhsm/libsofthsm2.so",
    accepted="a readable file",
)

BRUTOR_KEYRING_PKCS11_KEY = EnvVar(
    name="BRUTOR_KEYRING_PKCS11_KEY",
    kind=STRING,
    description=(
        "The AES key on the token that wraps the keyring's roots, as a PKCS#11 URI with the token's "
        "label and the object's label or id. The key must be sensitive and not extractable. Set: the "
        "pkcs11 backend is configured."
    ),
    example="pkcs11:token=brutor;object=keyring",
    accepted="pkcs11:token=<label>;object=<label>[;id=<hex>]",
)

BRUTOR_KEYRING_PKCS11_PIN = EnvVar(
    name="BRUTOR_KEYRING_PKCS11_PIN",
    kind=STRING,
    secret=True,
    description=(
        "The token's user PIN. One of this or BRUTOR_KEYRING_PKCS11_PIN_FILE."
    ),
    example="<user PIN>",
    accepted="the user PIN",
)

BRUTOR_KEYRING_PKCS11_PIN_FILE = EnvVar(
    name="BRUTOR_KEYRING_PKCS11_PIN_FILE",
    kind=PATH,
    description=(
        "A file holding the token's user PIN."
    ),
    example="/run/secrets/pkcs11-pin",
    accepted="a readable file",
)

BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS = EnvVar(
    name="BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS",
    kind=LIST,
    description=(
        "PKCS#11 URIs of keys on the same token the pkcs11 backend still unwraps under, besides its key, "
        "until a re-wrap to the new key is done."
    ),
    example="pkcs11:token=brutor;object=keyring-2025",
    accepted="comma-separated PKCS#11 URIs",
)

# --- the Core Gateway ------------------------------------------------------------------------

BRUTOR_GATEWAY_INTERNAL_URL = EnvVar(
    name="BRUTOR_GATEWAY_INTERNAL_URL",
    own_service=True,
    kind=URL,
    default="http://127.0.0.1:8100",
    description=(
        "Base URL of the Core Gateway as the Control Plane reaches it: every call it makes to "
        "the gateway (evidence, model probes, health checks, approvals) goes there. The default "
        "serves a gateway run on the same machine; a container sets the gateway's service "
        "address."
    ),
    example="http://core:8100",
    accepted="an http:// or https:// URL",
    check=_http_url,
)

#: A Brutor API key, as the Core Gateway reads one (its `BEARER_API_KEY_PREFIX`)
#: and as the packages mint and check it.
_SERVICE_KEY = re.compile(r"sk_brutor_api_[A-Za-z0-9_-]{32,}")
_SERVICE_KEY_ACCEPTED = "sk_brutor_api_ followed by at least 32 letters, digits, - or _"


def _check_service_key(raw: str) -> Optional[str]:
    return None if _SERVICE_KEY.fullmatch(raw) else _SERVICE_KEY_ACCEPTED


BRUTOR_GATEWAY_SERVICE_API_KEY = EnvVar(
    name="BRUTOR_GATEWAY_SERVICE_API_KEY",
    kind=STRING,
    secret=True,
    check=_check_service_key,
    description=(
        "The platform service key: the API key the Control Plane presents to the Core Gateway "
        "on every call it makes to it, and the only key its internal routes take from the "
        "gateway (the partner findings the gateway's mTLS listener forwards, "
        "/v1/internal/integrations/findings, and its refusal notices): a Brutor API key, which "
        "the gateway reads only with its sk_brutor_api_ prefix (any other value is answered "
        "401). The Control Plane registers it in the database at the start that first finds it, "
        "where the gateway finds it. To replace it, set another key for every service that is "
        "given it, restart, and revoke the old one in the Admin Console (System, Sessions, API "
        "keys); a revoked key is never registered again. The Core Gateway (with "
        "BRUTOR_CONTROL_PLANE_INTERNAL_URL) and the KB Uploader are given the same variable. The packages generate one per download. Unset: "
        "nothing is registered, the Control Plane's own calls to the gateway (model health "
        "checks, the assurance judge) are refused and its internal routes refuse every caller, "
        "until it is set and the Control Plane restarted."
    ),
    example="sk_brutor_api_<output of: openssl rand -hex 24>",
    accepted=_SERVICE_KEY_ACCEPTED,
)

BRUTOR_GATEWAY_DB_POOL_SIZE = EnvVar(
    name="BRUTOR_GATEWAY_DB_POOL_SIZE",
    kind=INTEGER,
    default="20",
    minimum=1,
    description=(
        "Size of the Core Gateway's PostgreSQL pool: the gateway's own setting, given to the "
        "Control Plane under the same name so that its bulk operations against the gateway "
        "(health checks of many models) stay inside it."
    ),
    example="50",
    accepted="a whole number, 1 or more",
)

# --- the first administrator ------------------------------------------------------------------

BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME = EnvVar(
    name="BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME",
    kind=STRING,
    default="admin",
    description=(
        "User name of the administrator the first start creates in the default tenant, and, in the "
        "Enterprise Edition, of the first administrator of a tenant created without one named."
    ),
    example="admin",
    accepted="a user name",
)

BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD = EnvVar(
    name="BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD",
    kind=STRING,
    secret=True,
    description=(
        "Password of the administrator the first start creates. There is no default: the first "
        "start is refused without it. Read only when the account has to be created; changing it "
        "later does not change the account's password."
    ),
    example="<a password of your own>",
    accepted="a password",
)

BRUTOR_DEFAULT_TENANT_ADMIN_EMAIL = EnvVar(
    name="BRUTOR_DEFAULT_TENANT_ADMIN_EMAIL",
    kind=STRING,
    default="admin@example.com",
    description="Email address of the administrator the first start creates.",
    example="admin@example.com",
    accepted="an email address",
)

# --- what a new tenant is seeded with ------------------------------------------------------------

BRUTOR_EMBEDDING_MODEL = EnvVar(
    name="BRUTOR_EMBEDDING_MODEL",
    kind=STRING,
    description=(
        "The installation's fallback embedding model, by name: used only for a tenant that has no "
        "default embedding model. A new tenant that has a model of this name is given it as its "
        "default. The Core Gateway and the KB Uploader are given the same variable and resolve in "
        "the same order (the tenant's default first), so that a query is embedded with the model "
        "its documents were. There is no default: with neither, an embedding is refused."
    ),
    example="text-embedding-3-small",
    accepted="a model name",
)

BRUTOR_DEFAULT_JUDGE_MODEL = EnvVar(
    name="BRUTOR_DEFAULT_JUDGE_MODEL",
    kind=STRING,
    description=(
        "Model name a new tenant gets as its default judge model (LLM-judged assurance checks), "
        "when the tenant has a model of that name. Unset: the seed's own choice."
    ),
    example="claude-haiku-5-5",
    accepted="a model name",
)

BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY = EnvVar(
    name="BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY",
    kind=STRING,
    default="best_effort",
    choices=("best_effort", "fail_closed"),
    normalize=str.lower,
    description=(
        "What a judged verdict, a frozen rubric or a human grade is worth while the Core Gateway "
        "has not sealed its evidence record. Every failed seal is retried (at once for a transient "
        "failure, then by the compliance scheduler with exponential backoff) and raised in the "
        "Assurance Inbox. `best_effort`: the unsealed verdict counts as it is (review sample, "
        "breach, agreement), and the Inbox item is a warning. `fail_closed`: it does not count until "
        "it is sealed, a verdict is not sealed before its rubric, a grade whose record cannot be "
        "sealed is refused with 503 and Retry-After, and the Inbox item is critical."
    ),
    example="fail_closed",
    accepted="best_effort or fail_closed (any case)",
)

BRUTOR_OLLAMA_BASE_URL = EnvVar(
    name="BRUTOR_OLLAMA_BASE_URL",
    kind=URL,
    default="http://localhost:11434",
    description="Address the seeded Ollama models are registered with: where the Core Gateway reaches Ollama.",
    example="http://ollama:11434",
    accepted="an http:// or https:// URL",
    check=_http_url,
)

BRUTOR_A2A_SAMPLE_PUBLIC_URL = EnvVar(
    name="BRUTOR_A2A_SAMPLE_PUBLIC_URL",
    kind=URL,
    description=(
        "Address of the sample A2A agent (the Enterprise trial's samples/a2a): where the Core "
        "Gateway reaches it. Set, a new tenant is seeded with the sample's agent card "
        "(hello-world-a2a) carrying this address; the gateway calls it only when the outbound "
        "policy allows the host (BRUTOR_OUTBOUND_ALLOW_HOSTS). Unset: no sample card is seeded."
    ),
    example="http://a2a-sample:9100",
    accepted="an http:// or https:// URL",
    check=_http_url,
)

BRUTOR_SHARED_MCP_SERVERS = EnvVar(
    name="BRUTOR_SHARED_MCP_SERVERS",
    kind=STRING,
    description=(
        "MCP servers every new tenant is registered with: a JSON array of objects with `slug` "
        "and `base_url`, and optionally `name`, `description`, `auth_type`, `auth_token`, "
        "`timeout`, `icon`, `default_group`. An `auth_token` may name another variable as "
        "${NAME}; the token is stored encrypted. Each server is granted to the resource group "
        "`default_group` names (Default when absent) and to no other; an entry naming a group "
        "the tenant does not have is refused and not registered."
    ),
    example='[{"slug":"map","base_url":"http://mcp-app-map:8000/mcp"}]',
    accepted="a JSON array of objects",
    check=_json_array_of_objects,
)

BRUTOR_LOCAL_WITNESS_URL = EnvVar(
    name="BRUTOR_LOCAL_WITNESS_URL",
    own_service=True,
    kind=URL,
    empty_unsets=True,
    description=(
        "Address of the witness service that runs beside this installation. Set, the witness is "
        "registered at start so that the Core Gateway has evidence tree heads countersigned "
        "there. Unset or empty: no witness is registered."
    ),
    example="http://witness:8000",
    accepted="an http:// or https:// URL, or empty for none",
    check=_http_url,
)

BRUTOR_LOCAL_WITNESS_PINNED_KEY = EnvVar(
    name="BRUTOR_LOCAL_WITNESS_PINNED_KEY",
    kind=STRING,
    description=(
        "Public key of the local witness, pinned. Unset: the key is fetched from the witness "
        "when it is first registered."
    ),
    example="3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
    accepted="64 hexadecimal characters (an Ed25519 public key)",
    check=lambda raw: None if _is_hex64(raw) else "64 hexadecimal characters (an Ed25519 public key)",
)

BRUTOR_LOCAL_WITNESS_OPERATOR = EnvVar(
    name="BRUTOR_LOCAL_WITNESS_OPERATOR",
    kind=STRING,
    default="brutor-witness (this deployment, same operator)",
    description="Who operates the local witness, as the witness list shows it.",
    example="Example Corp platform team",
    accepted="text",
)

# --- outbound calls -------------------------------------------------------------------------------

def _check_outbound_allow_list(raw: str):
    from app.services.outbound_policy import check_allow_list

    return check_allow_list(raw)


BRUTOR_OUTBOUND_ALLOW_HOSTS = EnvVar(
    name="BRUTOR_OUTBOUND_ALLOW_HOSTS",
    kind=LIST,
    check=_check_outbound_allow_list,
    description=(
        "Outbound policy. Destinations of MCP servers, model endpoints, agents, IdPs, webhooks, "
        "registries and witnesses at a private address (loopback, RFC 1918, carrier-grade NAT, "
        "IPv6 unique-local, and a name that resolves to one) are refused unless listed here; "
        "link-local and cloud metadata addresses are refused whatever this says. A host name "
        "allows every address it resolves to, *.domain the domain and its subdomains, an address "
        "or CIDR range those addresses. The Core Gateway and KB Connector Sync read the same "
        "variable."
    ),
    example="mcp.internal,*.corp.example,10.20.0.0/16,ollama",
    accepted=(
        "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme or "
        "path)"
    ),
)

def _check_outbound_own_services(raw: str):
    from app.services.outbound_policy import check_allow_list

    return check_allow_list(raw)


BRUTOR_OUTBOUND_LIST_LOCK_ENABLED = EnvVar(
    name="BRUTOR_OUTBOUND_LIST_LOCK_ENABLED",
    kind=BOOLEAN,
    default="false",
    description=(
        "Outbound policy. true: nobody adds or changes an entry of Allowed addresses in the Admin Console "
        "or through the admin API; the list can only be read. Entries that are in it go on holding. false: "
        "the administrator of the installation (Enterprise Edition: the system administrator) allows a "
        "private address there while the installation runs, with no restart."
    ),
    example="true",
    accepted="true or false",
)

BRUTOR_OUTBOUND_LIST_LIMITS = EnvVar(
    name="BRUTOR_OUTBOUND_LIST_LIMITS",
    kind=LIST,
    check=_check_outbound_own_services,
    description=(
        "Outbound policy. The outer limits of Allowed addresses in the Admin Console: an entry there holds "
        "only inside one of these. An address or network inside a network named here, a host name or "
        "*.domain inside a name named here. Unset: no outer limit. It does not limit "
        "BRUTOR_OUTBOUND_ALLOW_HOSTS. Set the same value on the Control Plane, the Core Gateway, KB "
        "Connector Sync and the MCP Registry: each applies it itself."
    ),
    example="10.20.0.0/16,*.corp.example",
    accepted=(
        "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme or "
        "path)"
    ),
)

BRUTOR_OUTBOUND_OWN_SERVICES = EnvVar(
    name="BRUTOR_OUTBOUND_OWN_SERVICES",
    kind=LIST,
    check=_check_outbound_own_services,
    description=(
        "Outbound policy. The installation's own services (database, Redis, object store, Qdrant, internal "
        "services) and networks, which no entry of Allowed addresses in the Admin Console ever opens. Each "
        "service knows the ones its own settings name; list here the others: those that only another service "
        "connects to, replicas, and the node and pod networks of a cluster. The download packages and the "
        "chart fill it in. Set the same value on the Control Plane, the Core Gateway, KB Connector Sync and "
        "the MCP Registry."
    ),
    example="postgres,redis,minio,10.244.0.0/16",
    accepted=(
        "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme or "
        "path)"
    ),
)


# --- skills ------------------------------------------------------------------------------------------

def _check_skill_egress_private(raw: str):
    from app.services.agent_skill_egress import setting_problem

    return setting_problem(raw)


BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS = EnvVar(
    name="BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS",
    kind=LIST,
    check=_check_skill_egress_private,
    description=(
        "The private destinations skills may reach: networks that are not public (RFC 1918, shared "
        "100.64/10, link-local, unique-local fc00::/7, ...) as CIDRs, and the names that may resolve into "
        "them (db.corp.example, or *.svc.cluster.local for every name below). The same setting as the "
        "Skill Runner's, set to the same value on both. Unset: none. A tenant administrator saves a "
        "skill's egress rule for a private destination only inside it: a network rule whose non-public "
        "addresses all lie inside the declared networks, a private name only when it is declared. A cloud "
        "metadata address only when declared exactly (/32 or /128); loopback, unspecified, multicast and "
        "broadcast never."
    ),
    example="10.20.0.0/16,fd12:3456::/48,*.svc.cluster.local,git.corp.example",
    accepted=(
        "comma-separated networks (<address>/<prefix>, host bits clear) and names (host.domain or "
        "*.domain, at least two labels)"
    ),
)


def _check_outbound_proxy(raw: str):
    from app.services.egress_proxy import check_proxy_url

    return check_proxy_url(raw)


def _check_outbound_no_proxy(raw: str):
    from app.services.egress_proxy import check_no_proxy

    return check_no_proxy(raw)


BRUTOR_OUTBOUND_PROXY = EnvVar(
    name="BRUTOR_OUTBOUND_PROXY",
    kind=URL,
    check=_check_outbound_proxy,
    # Empty is unset: what both Compose packages pass when .env names no proxy.
    empty_unsets=True,
    description=(
        "Egress proxy for administrator destinations (MCP servers, model providers, agents, IdPs, "
        "webhooks, registries, GitHub, Docker Hub, Hugging Face, the email provider, the S3 audit "
        "export, the Bedrock probe, the ECS deployment). Every https:// destination not in "
        "BRUTOR_OUTBOUND_NO_PROXY is reached through it with CONNECT, by name, after the outbound "
        "policy has judged every address the name resolves to; TLS runs end to end to the "
        "destination, so the proxy never sees plaintext. An http:// destination is always "
        "connected directly. The installation's own services (the Core Gateway, the local witness, "
        "Qdrant, the MCP Registry, Redis, the database) never use it. https:// means TLS to the "
        "proxy too, verified against the system's roots and BRUTOR_EXTRA_CA_FILE. Unset: every "
        "destination is connected directly. The environment's HTTP_PROXY, HTTPS_PROXY, ALL_PROXY "
        "and NO_PROXY are never used; the start is refused when one of them disagrees with this "
        "setting. The Core Gateway and the worker services read the same variable."
    ),
    example="http://proxy.corp.example:3128",
    accepted=(
        "an http:// or https:// URL of the proxy: scheme, host and optional port only (no "
        "credentials, path, query or fragment)"
    ),
)

BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE = EnvVar(
    name="BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
    kind=PATH,
    description=(
        "File whose first line is username:password for the egress proxy (BRUTOR_OUTBOUND_PROXY), "
        "split at the first colon; the password may be empty. Sent only as Proxy-Authorization "
        "(Basic) on the CONNECT to the proxy, and never logged. The start is refused when it is "
        "set without BRUTOR_OUTBOUND_PROXY, cannot be read, or is not of that form. Unset: the "
        "proxy is asked without credentials."
    ),
    example="/run/secrets/brutor-proxy-credentials",
    accepted="a path to a file whose first line is username:password",
)

BRUTOR_OUTBOUND_NO_PROXY = EnvVar(
    name="BRUTOR_OUTBOUND_NO_PROXY",
    kind=LIST,
    check=_check_outbound_no_proxy,
    description=(
        "Administrator destinations connected directly although BRUTOR_OUTBOUND_PROXY is set (a "
        "model server or an AWS endpoint reached privately, for example), still under the "
        "outbound policy. Matched against the URL's host as written: a host name exactly (ignoring "
        "case and a trailing dot), *.domain the domain and its subdomains, an IP address or CIDR "
        "range an IP-literal host; names are not resolved for the match. The start is refused "
        "when it is set without BRUTOR_OUTBOUND_PROXY."
    ),
    example="models.internal,*.corp.example,10.20.0.0/16",
    accepted=(
        "comma-separated host names, *.domain, IP addresses and CIDR ranges (no port, scheme, "
        "path or bare *)"
    ),
)


def _ambient_proxy_variable(name: str, what: str) -> EnvVar:
    """A proxy variable of the environment (another program's name, kept as
    it is spelled): never used to route anything, read only to refuse a
    start whose environment disagrees with the Brutor settings."""
    brutor = "BRUTOR_OUTBOUND_NO_PROXY" if "no_proxy" in name.lower() else "BRUTOR_OUTBOUND_PROXY"
    return EnvVar(
        name=name,
        kind=STRING,
        secret=True,
        description=(
            f"Not used by the Control Plane: {what} of other programs. No client of the Control "
            f"Plane routes by it; set {brutor} instead. The start is refused when it is set and "
            f"disagrees with {brutor} (a container runtime's proxy setting injects it into every "
            "container), so that it is never silently ignored."
        ),
        example=f"<the same value as {brutor}, or unset>",
        accepted=f"unset, or what {brutor} says",
    )


HTTP_PROXY = _ambient_proxy_variable("HTTP_PROXY", "the proxy of http:// requests")
http_proxy = _ambient_proxy_variable("http_proxy", "the proxy of http:// requests")
HTTPS_PROXY = _ambient_proxy_variable("HTTPS_PROXY", "the proxy of https:// requests")
https_proxy = _ambient_proxy_variable("https_proxy", "the proxy of https:// requests")
ALL_PROXY = _ambient_proxy_variable("ALL_PROXY", "the proxy of every request")
all_proxy = _ambient_proxy_variable("all_proxy", "the proxy of every request")
NO_PROXY = _ambient_proxy_variable("NO_PROXY", "the hosts reached without a proxy")
no_proxy = _ambient_proxy_variable("no_proxy", "the hosts reached without a proxy")
BRUTOR_AUDIT_EXPORT_PLAINTEXT_HTTP_ENABLED = EnvVar(
    name="BRUTOR_AUDIT_EXPORT_PLAINTEXT_HTTP_ENABLED",
    kind=BOOLEAN,
    default="false",
    description=(
        "Non-production only: let an audit export destination (a webhook, Splunk HEC, an "
        "S3-compatible endpoint) use http://, sending audit data unencrypted. Off, such a "
        "destination is refused when saved (422) and not sent to when it runs. For a local "
        "test receiver; never in production."
    ),
    example="true",
    accepted=_BOOLEAN,
)

BRUTOR_GITHUB_TOKEN = EnvVar(
    name="BRUTOR_GITHUB_TOKEN",
    kind=STRING,
    secret=True,
    description=(
        "The platform's GitHub token. It reads only the public repositories listed in "
        "BRUTOR_SKILL_SOURCE_PLATFORM_REPOS, to raise GitHub's anonymous rate limit for "
        "them; it is never sent for any other skill source, and a private repository is never "
        "read with it. A tenant's private repository is read with the credential saved on its "
        "skill source. Unset: the listed repositories are read anonymously."
    ),
    example="<a GitHub token with no repository access beyond public repositories>",
    accepted="a GitHub personal access token",
)


def _check_repository_names(raw: str) -> Optional[str]:
    for item in (entry.strip() for entry in raw.split(",")):
        if item and not _REPOSITORY_NAME.match(item):
            return "comma-separated GitHub repository names, owner/repo"
    return None


_REPOSITORY_NAME = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")

BRUTOR_SKILL_SOURCE_PLATFORM_REPOS = EnvVar(
    name="BRUTOR_SKILL_SOURCE_PLATFORM_REPOS",
    kind=LIST,
    check=_check_repository_names,
    description=(
        "Public GitHub repositories a skill source may read with the platform token "
        "(BRUTOR_GITHUB_TOKEN), as owner/repo, matched whole and ignoring case. A listed "
        "repository is still read only while GitHub reports it public. Unset: the platform "
        "token serves no skill source."
    ),
    example="anthropics/skills",
    accepted="comma-separated GitHub repository names, owner/repo",
)

# --- separation of duty ----------------------------------------------------------------------------

BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED = EnvVar(
    name="BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED",
    kind=BOOLEAN,
    default="false",
    description=(
        "For an installation with a single administrator: let the person who minted an AI "
        "System's contract approve and promote it. Off: another person holding "
        "ai_system_contract:approve must (403 self_approval_refused). On: the approval is "
        "allowed and recorded as self-approved on the contract (self_approved), in its "
        "document, in the sealed promotion record and in the audit row, and the Admin Console "
        "shows it. An installation setting only: no tenant setting or API call changes it. A "
        "service account still never approves; step-up still applies."
    ),
    example="true",
    accepted=_BOOLEAN,
)

# --- email ---------------------------------------------------------------------------------------------

MAIL_SENDERS = ("resend", "ses")
_MAIL_ADDRESS = re.compile(r"[^\s@<>\",;:]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
_AWS_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]{1,2}")
_CONFIGURATION_SET = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _bare_mail_address(raw: str) -> Optional[str]:
    return None if _MAIL_ADDRESS.fullmatch(raw.strip()) else "one email address, without a name (noreply@example.com)"


def _aws_region(raw: str) -> Optional[str]:
    return None if _AWS_REGION.fullmatch(raw.strip()) else "an AWS region name, for example eu-west-1"


def _configuration_set(raw: str) -> Optional[str]:
    return None if _CONFIGURATION_SET.fullmatch(raw.strip()) else "letters, digits, - and _, at most 64"


BRUTOR_MAIL_SENDER = EnvVar(
    name="BRUTOR_MAIL_SENDER",
    kind=STRING,
    choices=MAIL_SENDERS,
    normalize=str.lower,
    description=(
        "The mail service the Control Plane sends its email with (the welcome message of a new "
        "user, notices about a second factor and, in the Enterprise Edition, Portal sign-ups and "
        "the invitations of a customer's administrators): resend, with BRUTOR_RESEND_API_KEY, or "
        "ses (Amazon SES), with BRUTOR_SES_REGION and BRUTOR_SES_FROM_EMAIL. One service sends: "
        "the start is refused when a setting of the other is there too, and when one it needs is "
        "missing. Unset: resend when BRUTOR_RESEND_API_KEY is set, otherwise no email is sent."
    ),
    example="ses",
    accepted="resend or ses",
)

BRUTOR_RESEND_API_KEY = EnvVar(
    name="BRUTOR_RESEND_API_KEY",
    kind=STRING,
    secret=True,
    description=(
        "API key of the Resend account the Control Plane sends email with. Unset: no email is "
        "sent, unless BRUTOR_MAIL_SENDER is ses."
    ),
    example="<a Resend API key>",
    accepted="a Resend API key",
)

BRUTOR_RESEND_FROM_EMAIL = EnvVar(
    name="BRUTOR_RESEND_FROM_EMAIL",
    kind=STRING,
    default="noreply@brutor.ai",
    description="Sender address of the email the Control Plane sends. A domain verified with Resend.",
    example="noreply@example.com",
    accepted="an email address",
)

BRUTOR_SES_REGION = EnvVar(
    name="BRUTOR_SES_REGION",
    kind=STRING,
    check=_aws_region,
    description=(
        "The AWS region the Control Plane sends with, when BRUTOR_MAIL_SENDER is ses: the one the "
        "sending domain is verified in. The addresses of Amazon SES and of AWS STS follow from it "
        "(email.<region>.amazonaws.com, sts.<region>.amazonaws.com, port 443). The calls are signed "
        "with the role the hosting gives the process (IRSA, EKS Pod Identity or an ECS task role); "
        "a long-lived access key is never used, and without a role the start is refused."
    ),
    example="eu-west-1",
    accepted="an AWS region name",
)

BRUTOR_SES_FROM_EMAIL = EnvVar(
    name="BRUTOR_SES_FROM_EMAIL",
    kind=STRING,
    check=_bare_mail_address,
    description=(
        "Sender address of the email the Control Plane sends with Amazon SES, at a domain that is "
        "verified in BRUTOR_SES_REGION. The name shown with it is Brutor AI."
    ),
    example="noreply@example.com",
    accepted="an email address without a name",
)

BRUTOR_SES_CONFIGURATION_SET = EnvVar(
    name="BRUTOR_SES_CONFIGURATION_SET",
    kind=STRING,
    check=_configuration_set,
    description=(
        "The Amazon SES configuration set the email is sent with: it decides whether TLS is required "
        "and where bounces and complaints are reported. Unset: the default of the sending domain, "
        "if it has one."
    ),
    example="agent-control",
    accepted="the name of a configuration set",
)

# --- the AWS role of this process, as the hosting hands it over (app/services/aws_role.py) ----------------

AWS_ROLE_ARN = EnvVar(
    name="AWS_ROLE_ARN",
    kind=STRING,
    description=(
        "Set by the platform, not by hand (IRSA on EKS): the role this process takes with the token "
        "of AWS_WEB_IDENTITY_TOKEN_FILE. Read for Amazon SES; the AWS SDK reads it itself."
    ),
    example="arn:aws:iam::111122223333:role/agent-control",
    accepted="the ARN of an IAM role",
)

AWS_WEB_IDENTITY_TOKEN_FILE = EnvVar(
    name="AWS_WEB_IDENTITY_TOKEN_FILE",
    kind=PATH,
    description="Set by the platform, not by hand (IRSA on EKS): the file of the token AWS_ROLE_ARN is taken with.",
    example="/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
    accepted="a path to a file",
)

AWS_CONTAINER_CREDENTIALS_FULL_URI = EnvVar(
    name="AWS_CONTAINER_CREDENTIALS_FULL_URI",
    kind=STRING,
    description=(
        "Set by the platform, not by hand (EKS Pod Identity): where the pod gets the keys of its role. "
        "Read for Amazon SES, which accepts the agent's own address only; the AWS SDK reads it itself."
    ),
    example="http://169.254.170.23/v1/credentials",
    accepted="the address of the EKS Pod Identity agent",
)

AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE = EnvVar(
    name="AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    kind=PATH,
    description="Set by the platform, not by hand (EKS Pod Identity): the file of the token the pod shows its agent.",
    example="/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
    accepted="a path to a file",
)

AWS_CONTAINER_CREDENTIALS_RELATIVE_URI = EnvVar(
    name="AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    kind=STRING,
    description=(
        "Set by the platform, not by hand (Amazon ECS): the path at 169.254.170.2 where a task gets the "
        "keys of its role. Read for Amazon SES; the AWS SDK reads it itself."
    ),
    example="/v2/credentials/00000000-0000-0000-0000-000000000000",
    accepted="a path",
)

# --- Gunicorn (read by gunicorn.conf.py) ----------------------------------------------------------------

GUNICORN_WORKERS = EnvVar(
    name="GUNICORN_WORKERS",
    kind=INTEGER,
    default="2",
    minimum=1,
    description=(
        "Advanced. Worker processes. The Control Plane serves administrators, not traffic: 2 is "
        "enough for most installations. Each worker has its own database pool. Every other "
        "Gunicorn setting is fixed."
    ),
    example="4",
    accepted="a whole number, 1 or more",
)


def _is_hex64(raw: str) -> bool:
    value = raw.strip().lower()
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


# In the order of the generated documents: what an installation must set,
# then what it usually sets, then the rest by subject.
VARIABLES = (
    DATABASE_URL,
    ENCRYPTION_KEY,
    REDIS_URL,
    BRUTOR_EXTRA_CA_FILE,
    BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD,
    BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME,
    BRUTOR_DEFAULT_TENANT_ADMIN_EMAIL,
    BRUTOR_GATEWAY_INTERNAL_URL,
    BRUTOR_GATEWAY_SERVICE_API_KEY,
    BRUTOR_CONTROL_PLANE_PUBLIC_URL,
    BRUTOR_ADMIN_CONSOLE_PUBLIC_URL,
    BRUTOR_CORS_ORIGINS,
    BRUTOR_TRUSTED_PROXIES,
    BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED,
    BRUTOR_CONTROL_PLANE_LISTEN_ADDR,
    BRUTOR_VERSION,
    BRUTOR_LOG_LEVEL,
    BRUTOR_LOG_JSON_ENABLED,
    BRUTOR_CONTROL_PLANE_DB_POOL_SIZE,
    BRUTOR_DB_COMMAND_TIMEOUT_SECS,
    BRUTOR_TOOL_PRICE_CEILING_USD,
    BRUTOR_KEYRING_RELOAD_SECS,
    BRUTOR_KEYRING_REENCRYPT_SECS,
    BRUTOR_KEYRING_BACKEND,
    BRUTOR_KEYRING_REQUIRE_HSM_ENABLED,
    BRUTOR_KEYRING_BACKEND_HEALTH_SECS,
    BRUTOR_KEYRING_AWS_KMS_KEY_ID,
    BRUTOR_KEYRING_AWS_KMS_REGION,
    BRUTOR_KEYRING_AWS_KMS_ENDPOINT,
    BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS,
    BRUTOR_KEYRING_GCP_KMS_KEY,
    BRUTOR_KEYRING_GCP_KMS_ENDPOINT,
    BRUTOR_KEYRING_GCP_CREDENTIALS_FILE,
    BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS,
    BRUTOR_KEYRING_AZURE_KEY_ID,
    BRUTOR_KEYRING_AZURE_TENANT_ID,
    BRUTOR_KEYRING_AZURE_CLIENT_ID,
    BRUTOR_KEYRING_AZURE_CLIENT_SECRET,
    BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE,
    BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE,
    BRUTOR_KEYRING_AZURE_AUTHORITY_HOST,
    BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS,
    IDENTITY_ENDPOINT,
    IDENTITY_HEADER,
    BRUTOR_KEYRING_VAULT_ADDR,
    BRUTOR_KEYRING_VAULT_NAMESPACE,
    BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT,
    BRUTOR_KEYRING_VAULT_TRANSIT_KEY,
    BRUTOR_KEYRING_VAULT_TOKEN,
    BRUTOR_KEYRING_VAULT_TOKEN_FILE,
    BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID,
    BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE,
    BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE,
    BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE,
    BRUTOR_KEYRING_VAULT_AUTH_MOUNT,
    BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS,
    BRUTOR_KEYRING_PKCS11_MODULE,
    BRUTOR_KEYRING_PKCS11_KEY,
    BRUTOR_KEYRING_PKCS11_PIN,
    BRUTOR_KEYRING_PKCS11_PIN_FILE,
    BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS,
    BRUTOR_GATEWAY_DB_POOL_SIZE,
    BRUTOR_EMBEDDING_MODEL,
    BRUTOR_DEFAULT_JUDGE_MODEL,
    BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY,
    BRUTOR_OLLAMA_BASE_URL,
    BRUTOR_A2A_SAMPLE_PUBLIC_URL,
    BRUTOR_SHARED_MCP_SERVERS,
    BRUTOR_LOCAL_WITNESS_URL,
    BRUTOR_LOCAL_WITNESS_PINNED_KEY,
    BRUTOR_LOCAL_WITNESS_OPERATOR,
    BRUTOR_OUTBOUND_ALLOW_HOSTS,
    BRUTOR_OUTBOUND_LIST_LOCK_ENABLED,
    BRUTOR_OUTBOUND_LIST_LIMITS,
    BRUTOR_OUTBOUND_OWN_SERVICES,
    BRUTOR_OUTBOUND_PROXY,
    BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE,
    BRUTOR_OUTBOUND_NO_PROXY,
    HTTPS_PROXY,
    https_proxy,
    HTTP_PROXY,
    http_proxy,
    ALL_PROXY,
    all_proxy,
    NO_PROXY,
    no_proxy,
    BRUTOR_AUDIT_EXPORT_PLAINTEXT_HTTP_ENABLED,
    BRUTOR_GITHUB_TOKEN,
    BRUTOR_SKILL_SOURCE_PLATFORM_REPOS,
    BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS,
    BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED,
    BRUTOR_MAIL_SENDER,
    BRUTOR_RESEND_API_KEY,
    BRUTOR_RESEND_FROM_EMAIL,
    BRUTOR_SES_REGION,
    BRUTOR_SES_FROM_EMAIL,
    BRUTOR_SES_CONFIGURATION_SET,
    AWS_ROLE_ARN,
    AWS_WEB_IDENTITY_TOKEN_FILE,
    AWS_CONTAINER_CREDENTIALS_FULL_URI,
    AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE,
    AWS_CONTAINER_CREDENTIALS_RELATIVE_URI,
    GUNICORN_WORKERS,
)

REGISTRY.register(VARIABLES)
