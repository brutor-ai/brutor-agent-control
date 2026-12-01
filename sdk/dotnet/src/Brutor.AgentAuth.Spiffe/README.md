# Brutor Agent Control — Agent Auth for .NET: SPIFFE

**Edition:** Community (works with both editions of Brutor Agent Control)

## What it is

The SPIFFE Workload API for [Brutor.AgentAuth](https://www.nuget.org/packages/Brutor.AgentAuth): the
`spiffe` source (a JWT-SVID for the gateway's audience) and mutual TLS with the X.509-SVID, over gRPC
on the Workload API's socket (`SPIFFE_ENDPOINT_SOCKET`, `unix:///path` or `tcp://IP:port`). Install it
beside Brutor.AgentAuth; the helper finds it.

## Requirements

.NET 8 or .NET 10 (the package depends on Brutor.AgentAuth).

## Usage

```csharp
await using var auth = new WorkloadAuth(new WorkloadAuthOptions { Mtls = true, GatewayUrl = "https://gateway.example.com:8443" });
using var client = new HttpClient(auth.CreateHandler());
```

## Documentation

https://docs.brutor.ai/build-an-agent/identity/sdk-dotnet/

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0.
