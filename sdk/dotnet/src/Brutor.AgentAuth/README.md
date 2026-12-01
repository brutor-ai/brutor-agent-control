# Brutor Agent Control — Agent Auth for .NET

Workload identity for .NET agents that call Brutor Agent Control. The agent proves who it is with the
credential of the platform it runs on, so no API key is stored in it. It can also prove that it holds
a private key on every request: a token bound to a key pair (DPoP, RFC 9449), or its SPIFFE
X.509-SVID presented over mutual TLS.

**Edition:** Community (works with both editions of Brutor Agent Control)

## What it is

`Brutor.AgentAuth` is the .NET workload-identity helper for Brutor Agent Control.
Documentation: https://docs.brutor.ai

## Requirements

.NET 8 or .NET 10 (the package targets `net8.0` and `net10.0`). Brutor.AgentAuth depends on the base
class library only.

## Install

```bash
dotnet add package Brutor.AgentAuth            # file, GitHub Actions, GCP, Microsoft Entra; DPoP
dotnet add package Brutor.AgentAuth.Spiffe     # adds the SPIFFE Workload API, and mutual TLS
dotnet add package Brutor.AgentAuth.Aws        # adds AWS IAM
```

## Usage

```csharp
using Brutor.AgentAuth;

await using var auth = new WorkloadAuth(new WorkloadAuthOptions { Audience = "brutor" });
using var client = new HttpClient(auth.CreateHandler());   // signs every request to the gateway
var response = await client.PostAsJsonAsync("https://gateway.example.com/v1/proxy/llm/chat/completions", request);
```

`await auth.GetTokenAsync()` returns a token valid now; `await auth.GetHeadersAsync(method, uri)`
returns the credential headers of one request (`Authorization`, and `X-Tenant-ID` and
`X-Resource-Group` when set) for another client. Sources: `spiffe` (Brutor.AgentAuth.Spiffe), `file`,
`github_actions`, `gcp`, `entra` and `aws` (Brutor.AgentAuth.Aws); unset, the helper reads
`BRUTOR_WORKLOAD_SOURCE` and then detects SPIFFE, a token file or GitHub Actions. Every option falls
back to the same environment variable as the Python and TypeScript helpers (`env_registry.json`).

With `Dpop = true` the exchanged token is bound to an ES256 key pair held in memory, and every request
carries a proof; the gateway's nonces are kept, and a `use_dpop_nonce` answer is sent once more. With
`Mtls = true` (Brutor.AgentAuth.Spiffe), every connection presents the X.509-SVID, TLS 1.3 at least.
The SVID and its key are held in memory; on Windows the key also goes into a temporary key container of
the user's key store, because SChannel cannot use a key held only in process memory, and the container
is deleted when the SVID is replaced or the `WorkloadAuth` disposed.

## Development

From `sdk/dotnet` in the Brutor Agent Control repository (the .NET SDK `global.json` pins). The
`sdk-dotnet.yml` workflow runs these gates:

```bash
dotnet restore Brutor.AgentAuth.slnx --locked-mode
dotnet format Brutor.AgentAuth.slnx --verify-no-changes --no-restore
dotnet build Brutor.AgentAuth.slnx -c Release --no-restore
dotnet test --project tests/Brutor.AgentAuth.Tests -c Release --no-build
```

## Documentation

https://docs.brutor.ai/build-an-agent/identity/sdk-dotnet/

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0.
