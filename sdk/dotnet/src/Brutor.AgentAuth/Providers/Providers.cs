// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Threading;
using System.Threading.Tasks;

namespace Brutor.AgentAuth.Providers;

/// <summary>
/// The SPIFFE Workload API as the helper uses it, implemented by Brutor.AgentAuth.Spiffe. Not for
/// application code: install that package and choose the <c>spiffe</c> source or <c>Mtls</c>.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public interface ISpiffeWorkloadApi
{
    /// <summary>The JWT-SVID of the workload's default identity for <paramref name="audience"/>.</summary>
    /// <param name="endpoint"><c>unix:///absolute/path</c> or <c>tcp://IP:port</c>.</param>
    /// <param name="audience">The audience the JWT-SVID names.</param>
    /// <param name="timeout">The deadline of the call.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    Task<string> FetchJwtSvidAsync(string endpoint, string audience, TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>
    /// Holds <c>FetchX509SVID</c> open until <paramref name="cancellationToken"/> is cancelled, calling
    /// <paramref name="onUpdate"/> with every message and <paramref name="onProblem"/> with a short reason
    /// (never a secret) when the stream fails; a failed stream is opened again with a capped backoff.
    /// </summary>
    /// <param name="endpoint"><c>unix:///absolute/path</c> or <c>tcp://IP:port</c>.</param>
    /// <param name="onUpdate">Called with each X.509 context.</param>
    /// <param name="onProblem">Called with the reason of each failure.</param>
    /// <param name="cancellationToken">Ends the stream.</param>
    Task WatchX509ContextAsync(string endpoint, Action<X509SvidUpdate> onUpdate, Action<string> onProblem, CancellationToken cancellationToken);
}

/// <summary>One X.509 context of the Workload API: the default X.509-SVID and the trust bundles.</summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class X509SvidUpdate
{
    /// <summary>The context, as the Workload API sent it.</summary>
    /// <param name="spiffeId">The SVID's SPIFFE ID.</param>
    /// <param name="certificateChain">The DER certificates of the chain, leaf first, concatenated.</param>
    /// <param name="privateKey">The PKCS#8 DER private key.</param>
    /// <param name="bundle">The DER certificates of the SVID's own trust domain, concatenated.</param>
    /// <param name="federatedBundles">The DER bundles of the federated trust domains, by trust domain.</param>
    public X509SvidUpdate(string spiffeId, ReadOnlyMemory<byte> certificateChain, ReadOnlyMemory<byte> privateKey, ReadOnlyMemory<byte> bundle, IReadOnlyDictionary<string, ReadOnlyMemory<byte>> federatedBundles)
    {
        SpiffeId = spiffeId;
        CertificateChain = certificateChain;
        PrivateKey = privateKey;
        Bundle = bundle;
        FederatedBundles = federatedBundles;
    }

    /// <summary>The SVID's SPIFFE ID.</summary>
    public string SpiffeId { get; }

    /// <summary>The DER certificates of the chain, leaf first, concatenated.</summary>
    public ReadOnlyMemory<byte> CertificateChain { get; }

    /// <summary>The PKCS#8 DER private key.</summary>
    public ReadOnlyMemory<byte> PrivateKey { get; }

    /// <summary>The DER certificates of the SVID's own trust domain, concatenated.</summary>
    public ReadOnlyMemory<byte> Bundle { get; }

    /// <summary>The DER bundles of the federated trust domains, by trust domain.</summary>
    public IReadOnlyDictionary<string, ReadOnlyMemory<byte>> FederatedBundles { get; }

    /// <summary>Names the SPIFFE ID only.</summary>
    public override string ToString() => $"X509SvidUpdate({SpiffeId})";
}

/// <summary>
/// SigV4 signing of the <c>sts:GetCallerIdentity</c> request with the AWS SDK's default credential
/// chain, implemented by Brutor.AgentAuth.Aws. Not for application code.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public interface IAwsRequestSigner
{
    /// <summary>
    /// The headers SigV4 adds to the request, by name: <c>X-Amz-Date</c>, <c>X-Amz-Security-Token</c>
    /// when the credentials have a session token, and <c>Authorization</c>.
    /// </summary>
    /// <param name="request">What is signed.</param>
    /// <param name="cancellationToken">Cancels the credential lookup.</param>
    Task<IReadOnlyDictionary<string, string>> SignAsync(AwsSigningRequest request, CancellationToken cancellationToken);
}

/// <summary>The STS request to sign: a POST of <see cref="Body"/> to <c>https://Host/</c>.</summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class AwsSigningRequest
{
    /// <summary>The request.</summary>
    /// <param name="host">The STS host.</param>
    /// <param name="signingRegion">The region the signature names.</param>
    /// <param name="headers">The headers signed besides the SigV4 ones, by name, in order.</param>
    /// <param name="body">The form body.</param>
    /// <param name="signedAt">The signing time.</param>
    public AwsSigningRequest(string host, string signingRegion, IReadOnlyList<KeyValuePair<string, string>> headers, string body, DateTimeOffset signedAt)
    {
        Host = host;
        SigningRegion = signingRegion;
        Headers = headers;
        Body = body;
        SignedAt = signedAt;
    }

    /// <summary>The STS host.</summary>
    public string Host { get; }

    /// <summary>The region the signature names.</summary>
    public string SigningRegion { get; }

    /// <summary>The headers signed besides the SigV4 ones.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; }

    /// <summary>The form body.</summary>
    public string Body { get; }

    /// <summary>The signing time.</summary>
    public DateTimeOffset SignedAt { get; }
}
