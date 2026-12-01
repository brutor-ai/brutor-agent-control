// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace Brutor.AgentAuth.Internal;

/// <summary>
/// Every environment variable the helper reads, in one place: the helper's registry. Every read goes
/// through <see cref="Read"/>. <c>env_registry.json</c> beside the solution is generated from
/// <see cref="Variables"/> (a test holds the two equal) so the documentation can list them. The
/// helper reads nothing else from the environment (the AWS SDK's credential chain reads the AWS
/// variables it documents). An empty value counts as unset.
/// </summary>
internal sealed class EnvRegistry
{
    internal static readonly IReadOnlyList<KeyValuePair<string, string>> Variables =
    [
        new("BRUTOR_WORKLOAD_SOURCE", "the source to use: spiffe, file, github_actions, gcp, entra or aws"),
        new("BRUTOR_GATEWAY_URL", "the gateway's base URL, for the token exchange"),
        new("BRUTOR_GATEWAY_PUBLIC_URL", "with dpop: the gateway's public URL, the base of every DPoP proof's htu (unset: the gateway URL)"),
        new("BRUTOR_GATEWAY_CA_FILE", "with mtls: a PEM file of the authorities that issue the gateway's server certificate (unset: the trust bundles of the SPIFFE Workload API)"),
        new("BRUTOR_GATEWAY_SPIFFE_ID", "with mtls: the SPIFFE ID the gateway's server certificate must carry as its URI SAN"),
        new("BRUTOR_WORKLOAD_TIMEOUT_SECS", "seconds each request the SDK makes may take in all (connection, answer and body); a positive number, default 10; the Timeout option wins"),
        new("BRUTOR_TENANT_ID", "sent as X-Tenant-ID"),
        new("BRUTOR_RESOURCE_GROUP", "sent as X-Resource-Group"),
        new("BRUTOR_WORKLOAD_TOKEN_FILE", "a projected token file (Kubernetes service account token)"),
        new("BRUTOR_ENTRA_RESOURCE", "the App ID URI the Entra issuer's audience names"),
        new("BRUTOR_AWS_SERVER_ID", "the AWS IAM issuer's server id, sent signed as X-Brutor-Server-Id"),
        new("SPIFFE_ENDPOINT_SOCKET", "the SPIFFE Workload API socket"),
        new("ACTIONS_ID_TOKEN_REQUEST_URL", "GitHub Actions' OIDC token endpoint"),
        new("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GitHub Actions' bearer for that endpoint"),
        new("IDENTITY_ENDPOINT", "Azure App Service and Functions' managed identity endpoint"),
        new("IDENTITY_HEADER", "Azure App Service and Functions' managed identity header"),
        new("AWS_REGION", "the STS region; unset means the global endpoint"),
        new("BRUTOR_AWS_STS_FIPS_ENABLED", "true to sign for the region's FIPS STS endpoint (the US regions and GovCloud only; refused elsewhere and without AWS_REGION); false or unset for the standard one"),
    ];

    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static readonly HashSet<string> Names = Variables.Select(v => v.Key).ToHashSet(StringComparer.Ordinal);

    private readonly Func<string, string?> _source;

    internal EnvRegistry(Func<string, string?> source)
    {
        _source = source;
    }

    /// <summary>The process environment.</summary>
    internal static EnvRegistry Process { get; } = new(Environment.GetEnvironmentVariable);

    /// <summary>The variable's value, or null when it is unset or empty.</summary>
    internal string? Read(string name)
    {
        if (!Names.Contains(name))
        {
            throw new ArgumentException($"{name} is not a variable of this helper", nameof(name));
        }

        var value = _source(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    /// <summary>The registry as the JSON document <c>env_registry.json</c> holds.</summary>
    internal static string RegistryJson()
    {
        var doc = new
        {
            package = "Brutor.AgentAuth",
            variables = Variables.Select(v => new { name = v.Key, description = v.Value }).ToArray(),
        };
        var json = JsonSerializer.Serialize(doc, Indented);
        return json.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
    }
}
