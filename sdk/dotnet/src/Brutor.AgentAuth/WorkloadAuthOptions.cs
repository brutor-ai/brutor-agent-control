// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;

namespace Brutor.AgentAuth;

/// <summary>
/// The options of a <see cref="WorkloadAuth"/>. Every option left null falls back to its environment
/// variable; an explicit empty string means "none".
/// </summary>
public sealed record WorkloadAuthOptions
{
    /// <summary>The issuer's workload audience.</summary>
    public string Audience { get; init; } = "brutor";

    /// <summary>
    /// One of <see cref="WorkloadSources"/>; null reads <c>BRUTOR_WORKLOAD_SOURCE</c>, then detects
    /// SPIFFE, a token file or GitHub Actions from the environment (cloud sources are never guessed).
    /// </summary>
    public string? Source { get; init; }

    /// <summary>The gateway's base URL (<c>BRUTOR_GATEWAY_URL</c>), for the token exchange.</summary>
    public string? GatewayUrl { get; init; }

    /// <summary>Sent as <c>X-Tenant-ID</c> (<c>BRUTOR_TENANT_ID</c>).</summary>
    public string? TenantId { get; init; }

    /// <summary>Sent as <c>X-Resource-Group</c> (<c>BRUTOR_RESOURCE_GROUP</c>).</summary>
    public string? ResourceGroup { get; init; }

    /// <summary>Null: exchange only where the gateway requires it (Entra, AWS); true: always.</summary>
    public bool? Exchange { get; init; }

    /// <summary>A projected token file (<c>BRUTOR_WORKLOAD_TOKEN_FILE</c>).</summary>
    public string? TokenFile { get; init; }

    /// <summary>The SPIFFE Workload API (<c>SPIFFE_ENDPOINT_SOCKET</c>): <c>unix:///path</c> or <c>tcp://IP:port</c>.</summary>
    public string? SpiffeSocket { get; init; }

    /// <summary>The App ID URI the Entra issuer's audience names (<c>BRUTOR_ENTRA_RESOURCE</c>).</summary>
    public string? EntraResource { get; init; }

    /// <summary>The AWS IAM issuer's server id (<c>BRUTOR_AWS_SERVER_ID</c>), sent signed.</summary>
    public string? AwsServerId { get; init; }

    /// <summary>The STS region (<c>AWS_REGION</c>); unset means the global endpoint.</summary>
    public string? AwsRegion { get; init; }

    /// <summary>Sign for the region's FIPS STS endpoint (<c>BRUTOR_AWS_STS_FIPS_ENABLED</c>).</summary>
    public bool? AwsStsFips { get; init; }

    /// <summary>
    /// The time every request the helper makes itself, and the Workload API's first answer, may take
    /// in all (<c>BRUTOR_WORKLOAD_TIMEOUT_SECS</c>, in seconds; unset: 10 seconds).
    /// </summary>
    public TimeSpan? Timeout { get; init; }

    /// <summary>Bind the exchanged token to a key pair held in memory and prove it on every request (RFC 9449).</summary>
    public bool Dpop { get; init; }

    /// <summary>With <see cref="Dpop"/>: the base of every proof's <c>htu</c> (<c>BRUTOR_GATEWAY_PUBLIC_URL</c>).</summary>
    public string? PublicUrl { get; init; }

    /// <summary>Present the SPIFFE X.509-SVID on every connection (needs Brutor.AgentAuth.Spiffe).</summary>
    public bool Mtls { get; init; }

    /// <summary>With <see cref="Mtls"/>: the authorities of the gateway's certificate (<c>BRUTOR_GATEWAY_CA_FILE</c>).</summary>
    public string? GatewayCaFile { get; init; }

    /// <summary>With <see cref="Mtls"/>: the SPIFFE ID the gateway's certificate must carry (<c>BRUTOR_GATEWAY_SPIFFE_ID</c>).</summary>
    public string? GatewaySpiffeId { get; init; }
}
