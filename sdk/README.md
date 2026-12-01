# Brutor Agent Control — SDKs

Client libraries for agents that call Brutor Agent Control.

**Edition:** Community (agent authentication); Enterprise (runtime hooks)

## What it is

The SDKs let an agent prove who it is to the Core Gateway with the credential of the platform it
runs on, so no API key is stored in it, and (Enterprise) have the gateway decide each step the
agent takes in its own process. Documentation: https://docs.brutor.ai

## Agent authentication (Community)

Workload identity helpers, Apache License, Version 2.0, in three languages with the same options and
environment variables:

| Language | Directory | Package |
|---|---|---|
| Python (3.11 or later) | [python/brutor-agent-auth](python/brutor-agent-auth) | `brutor-agent-auth` on PyPI |
| TypeScript, for Node.js (22 or later) | [typescript/brutor-agent-auth](typescript/brutor-agent-auth) | `@brutor-ai/agent-auth` on npm |
| .NET (8 or 10) | [dotnet](dotnet) | `Brutor.AgentAuth`, with `Brutor.AgentAuth.Spiffe` and `Brutor.AgentAuth.Aws`, on NuGet |

Each directory has its own README, CHANGELOG, LICENSE and tests, and its own CI workflow
(`sdk-python.yml`, `sdk-typescript.yml`, `sdk-dotnet.yml`).

## Runtime hooks (Enterprise)

Runtime hooks for Python, TypeScript and .NET (`brutor-runtime-hooks`, `@brutor-ai/runtime-hooks`,
`Brutor.RuntimeHooks`) live in `sdk/enterprise`. That directory is Enterprise only, is not part of
the Community build and is absent from the public repository; the Community SDKs above work without
it.

## Security

See SECURITY.md at the repository root.

## License

The Community SDKs are Apache License, Version 2.0: see the `LICENSE` file in each package
directory. The Enterprise SDKs are under the Brutor Enterprise SDK Licence.
