// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace Brutor.AgentAuth.Internal;

/// <summary>
/// Signs every request with the <see cref="WorkloadAuth"/>'s headers for its method and URI. With
/// DPoP, every answer's <c>DPoP-Nonce</c> is kept, and a <c>use_dpop_nonce</c> answer is sent again
/// once, with that answer's nonce and a new proof; a second one throws. A body that is a stream cannot
/// be sent twice: then the first <c>use_dpop_nonce</c> throws instead, and the nonce is kept, so
/// sending the request again succeeds at once.
/// </summary>
internal sealed class SigningHandler : DelegatingHandler
{
    private static readonly string[] Signed = ["Authorization", "DPoP", "X-Tenant-ID", "X-Resource-Group"];
    private readonly WorkloadAuth _auth;

    internal SigningHandler(WorkloadAuth auth, HttpMessageHandler inner)
        : base(inner)
    {
        _auth = auth;
    }

    internal static WorkloadTokenException NonceError(string reason, int status, string kind)
    {
        var message = kind switch
        {
            "second" => $"the gateway asked for a new DPoP nonce twice in a row: HTTP {status} use_dpop_nonce, {reason}",
            "no_nonce" => $"the gateway asked for a new DPoP nonce without sending one: HTTP {status} use_dpop_nonce, {reason}",
            _ => $"the gateway asked for a new DPoP nonce (HTTP {status} use_dpop_nonce, {reason}) and the request body is a stream, which cannot be sent twice; the nonce is kept, so sending the request again succeeds",
        };
        return new WorkloadTokenException(message, reason, "use_dpop_nonce", status);
    }

    // Bodies that are in memory, or written again from the same value: sent again byte for byte.
    private static bool Replayable(HttpContent? content) => content switch
    {
        null => true,
        ByteArrayContent or ReadOnlyMemoryContent => true,
        MultipartContent multipart => multipart.All(Replayable),
        _ => content.GetType().FullName == "System.Net.Http.Json.JsonContent",
    };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri ?? throw new ArgumentException("the request has no URI", nameof(request));
        var url = WorkloadAuth.UrlOf(uri);
        await Sign(request, url, nonce: null, cancellationToken).ConfigureAwait(false);
        var response = await SendSigned(request, cancellationToken).ConfigureAwait(false);
        if (!_auth.Dpop)
        {
            return response;
        }

        var headers = Headers(response);
        var reason = _auth.ObserveAnswer(url, (int)response.StatusCode, headers);
        if (reason is null)
        {
            return response;
        }

        var status = (int)response.StatusCode;
        var nonce = Challenges.FreshNonce(headers);
        response.Dispose();
        if (nonce is null)
        {
            throw NonceError(reason, status, "no_nonce");
        }

        if (!Replayable(request.Content))
        {
            throw NonceError(reason, status, "stream");
        }

        using var retry = Clone(request);
        await Sign(retry, url, nonce, cancellationToken).ConfigureAwait(false);
        var retried = await SendSigned(retry, cancellationToken).ConfigureAwait(false);
        var again = _auth.ObserveAnswer(url, (int)retried.StatusCode, Headers(retried));
        if (again is not null)
        {
            var s = (int)retried.StatusCode;
            retried.Dispose();
            throw NonceError(again, s, "second");
        }

        return retried;
    }

    private async Task<HttpResponseMessage> SendSigned(HttpRequestMessage request, CancellationToken ct)
    {
        try
        {
            return await base.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException e) when (_auth.Mtls && e.InnerException is AuthenticationException { InnerException: PlatformNotSupportedException } && OperatingSystem.IsMacOS())
        {
            throw new WorkloadTokenException(
                "mutual TLS needs TLS 1.3, which .NET on macOS offers through Network.framework only: set DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1 (or the System.Net.Security.UseNetworkFramework switch) for the application");
        }
    }

    private async Task Sign(HttpRequestMessage request, string url, string? nonce, CancellationToken ct)
    {
        var signed = await _auth.RequestHeadersAsync(request.Method.Method, url, nonce, ct).ConfigureAwait(false);
        foreach (var name in Signed)
        {
            request.Headers.Remove(name);
        }

        foreach (var (name, value) in signed)
        {
            request.Headers.TryAddWithoutValidation(name, value);
        }
    }

    private static List<KeyValuePair<string, IEnumerable<string>>> Headers(HttpResponseMessage response) =>
        response.Headers.Concat(response.Content.Headers).ToList();

    private static HttpRequestMessage Clone(HttpRequestMessage request)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri)
        {
            Content = request.Content,
            Version = request.Version,
            VersionPolicy = request.VersionPolicy,
        };
        foreach (var (name, values) in request.Headers)
        {
            copy.Headers.TryAddWithoutValidation(name, values);
        }

        foreach (var option in request.Options)
        {
            ((IDictionary<string, object?>)copy.Options)[option.Key] = option.Value;
        }

        return copy;
    }
}

/// <summary>Sends each request through the connection pool of the current mTLS material.</summary>
internal sealed class MtlsRouter : HttpMessageHandler
{
    private readonly Material _material;

    internal MtlsRouter(Material material)
    {
        _material = material;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var invoker = await _material.InvokerAsync(cancellationToken).ConfigureAwait(false);
        return await invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
