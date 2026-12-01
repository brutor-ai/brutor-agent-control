# Brutor Agent Control — Agent Auth for .NET: AWS IAM

**Edition:** Community (works with both editions of Brutor Agent Control)

## What it is

AWS IAM for [Brutor.AgentAuth](https://www.nuget.org/packages/Brutor.AgentAuth): the `aws` source, a
SigV4-signed `sts:GetCallerIdentity` request from the AWS SDK's default credential chain, which the
gateway's token exchange sends to STS on the agent's behalf. Install it beside Brutor.AgentAuth; the
helper finds it.

## Requirements

.NET 8 or .NET 10 (the package depends on Brutor.AgentAuth).

## Usage

```csharp
await using var auth = new WorkloadAuth(new WorkloadAuthOptions
{
    Source = WorkloadSources.Aws, GatewayUrl = "https://gateway.example.com", AwsServerId = "brutor:default:3fa9c2d1",
});
```

## Documentation

https://docs.brutor.ai/build-an-agent/identity/sdk-dotnet/

## Security

See SECURITY.md at the repository root.

## License

Apache License, Version 2.0.
