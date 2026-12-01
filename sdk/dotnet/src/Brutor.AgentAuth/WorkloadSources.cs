// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Generic;

namespace Brutor.AgentAuth;

/// <summary>The sources of a workload token, as <see cref="WorkloadAuthOptions.Source"/> names them.</summary>
public static class WorkloadSources
{
    /// <summary>A JWT-SVID from the SPIFFE Workload API (needs Brutor.AgentAuth.Spiffe).</summary>
    public const string Spiffe = "spiffe";

    /// <summary>A projected token file, read again on every refresh.</summary>
    public const string File = "file";

    /// <summary>The GitHub Actions job's OIDC token.</summary>
    public const string GitHubActions = "github_actions";

    /// <summary>The GCP metadata server's identity token.</summary>
    public const string Gcp = "gcp";

    /// <summary>A Microsoft Entra managed identity's access token (exchanged).</summary>
    public const string Entra = "entra";

    /// <summary>A signed sts:GetCallerIdentity request (exchanged; needs Brutor.AgentAuth.Aws).</summary>
    public const string Aws = "aws";

    internal static readonly IReadOnlyList<string> All = [Spiffe, File, GitHubActions, Gcp, Entra, Aws];

    // Credentials that authenticate only at the token exchange.
    internal static bool ExchangeOnly(string source) => source is Entra or Aws;
}
