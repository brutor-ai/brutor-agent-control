// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;

namespace Brutor.AgentAuth;

/// <summary>
/// No valid token could be had. <see cref="BrutorCode"/> is the gateway's code when the token
/// exchange refused the request (for example <c>subject_token_invalid</c>), <see cref="Error"/> its
/// OAuth error and <see cref="Status"/> the HTTP status. The message never contains a token, a proof,
/// a signed request or a credential.
/// </summary>
public sealed class WorkloadTokenException : Exception
{
    /// <summary>A refusal without a gateway code.</summary>
    public WorkloadTokenException(string message)
        : base(message)
    {
    }

    /// <summary>A refusal, with the gateway's code, OAuth error and HTTP status where it gave them.</summary>
    public WorkloadTokenException(string message, string? brutorCode, string? error, int? status)
        : base(message)
    {
        BrutorCode = brutorCode;
        Error = error;
        Status = status;
    }

    /// <summary>Not used: a refusal always says why.</summary>
    public WorkloadTokenException()
        : base("no workload token could be had")
    {
    }

    /// <summary>Not used: the cause of a refusal is never attached (it may carry a secret).</summary>
    public WorkloadTokenException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>The gateway's code (for example <c>dpop_htu</c>), when the gateway refused.</summary>
    public string? BrutorCode { get; }

    /// <summary>The OAuth error (for example <c>invalid_grant</c> or <c>use_dpop_nonce</c>).</summary>
    public string? Error { get; }

    /// <summary>The HTTP status of the refusal.</summary>
    public int? Status { get; }
}
