// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Amazon.Runtime;
using Amazon.Runtime.Credentials;
using Amazon.Runtime.Internal.Auth;
using Brutor.AgentAuth.Providers;

namespace Brutor.AgentAuth.Aws;

/// <summary>
/// SigV4 signing of the <c>sts:GetCallerIdentity</c> request with the AWS SDK's default credential
/// chain and its signer. The request is signed, never sent: the gateway sends it to STS. Brutor.AgentAuth
/// finds this class when the package is installed; applications do not use it themselves.
/// </summary>
public sealed class AwsRequestSigner : IAwsRequestSigner
{
    // Tests give fixed credentials; null uses the default chain.
    internal static Func<CancellationToken, Task<ImmutableCredentials>>? CredentialsOverride { get; set; }

    /// <inheritdoc/>
    public async Task<IReadOnlyDictionary<string, string>> SignAsync(AwsSigningRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var credentials = await CredentialsAsync(cancellationToken).ConfigureAwait(false);
        var at = request.SignedAt.UtcDateTime;
        var amzDate = at.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in request.Headers)
        {
            headers[name.ToLowerInvariant()] = value.Trim();
        }

        headers["x-amz-date"] = amzDate;
        if (credentials.UseToken)
        {
            headers["x-amz-security-token"] = credentials.Token;
        }

        var signedHeaders = string.Join(";", headers.Keys);
        var canonical = new StringBuilder()
            .Append("POST\n/\n\n")
            .Append(string.Concat(headers.Select(h => $"{h.Key}:{h.Value}\n")))
            .Append('\n')
            .Append(signedHeaders).Append('\n')
            .Append(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(request.Body))).ToLowerInvariant())
            .ToString();
        var result = AWS4Signer.ComputeSignature(credentials, request.SigningRegion, at, "sts", signedHeaders, canonical);
        var added = new Dictionary<string, string>(StringComparer.Ordinal) { ["X-Amz-Date"] = amzDate };
        if (credentials.UseToken)
        {
            added["X-Amz-Security-Token"] = credentials.Token;
        }

        added["Authorization"] = result.ForAuthorizationHeader;
        return added;
    }

    private static async Task<ImmutableCredentials> CredentialsAsync(CancellationToken ct)
    {
        ImmutableCredentials? credentials;
        try
        {
            if (CredentialsOverride is { } given)
            {
                credentials = await given(ct).ConfigureAwait(false);
            }
            else
            {
                var resolved = await new DefaultAWSCredentialsIdentityResolver().ResolveIdentityAsync(null, ct).ConfigureAwait(false);
                credentials = resolved is null ? null : await resolved.GetCredentialsAsync().ConfigureAwait(false);
            }
        }
        catch (AmazonClientException)
        {
            throw new WorkloadTokenException("no AWS credentials found in the AWS SDK's default credential chain");
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            throw new WorkloadTokenException($"AWS credentials could not be loaded ({e.GetType().Name})");
        }

        if (credentials is null || string.IsNullOrEmpty(credentials.AccessKey) || string.IsNullOrEmpty(credentials.SecretKey))
        {
            throw new WorkloadTokenException("no AWS credentials found in the AWS SDK's default credential chain");
        }

        return credentials;
    }
}
