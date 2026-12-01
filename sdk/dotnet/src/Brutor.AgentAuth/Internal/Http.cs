// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Brutor.AgentAuth.Internal;

/// <summary>One answer to one of the helper's own requests.</summary>
internal sealed record Answer(int Status, byte[] Body, List<KeyValuePair<string, IEnumerable<string>>> Headers);

/// <summary>The helper's own requests: no redirects, a size cap, a timeout, a direct route to metadata servers.</summary>
internal sealed class Http : IDisposable
{
    // No answer the helper reads is anywhere near this.
    internal const int MaxBody = 1024 * 1024;

    private readonly HttpMessageInvoker _proxied;
    private readonly HttpMessageInvoker _direct;

    internal Http()
    {
        _proxied = new HttpMessageInvoker(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) }, disposeHandler: true);
        // Link-local metadata servers are reached directly, never through a proxy.
        _direct = new HttpMessageInvoker(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) }, disposeHandler: true);
    }

    /// <summary>
    /// One request. Any status is returned; a transport failure throws. <paramref name="what"/> names
    /// the endpoint in errors. <paramref name="via"/> sends it through another handler (mutual TLS).
    /// </summary>
    internal async Task<Answer> SendAsync(
        HttpMethod method,
        string url,
        string what,
        TimeSpan timeout,
        IEnumerable<KeyValuePair<string, string>>? headers = null,
        HttpContent? content = null,
        bool direct = false,
        HttpMessageInvoker? via = null,
        CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new WorkloadTokenException($"the {what} URL is not http or https");
        }

        using var request = new HttpRequestMessage(method, uri) { Content = content };
        foreach (var (name, value) in headers ?? [])
        {
            if (!request.Headers.TryAddWithoutValidation(name, value))
            {
                request.Content?.Headers.TryAddWithoutValidation(name, value);
            }
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        try
        {
            using var response = await (via ?? (direct ? _direct : _proxied)).SendAsync(request, cts.Token).ConfigureAwait(false);
            var body = await ReadCapped(response, what, cts.Token).ConfigureAwait(false);
            var all = response.Headers.Concat(response.Content.Headers).ToList();
            return new Answer((int)response.StatusCode, body, all);
        }
        catch (WorkloadTokenException)
        {
            throw;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new WorkloadTokenException($"the {what} is unreachable (timeout)");
        }
        catch (HttpRequestException e)
        {
            var why = e.InnerException is SocketException s ? s.SocketErrorCode.ToString() : e.HttpRequestError.ToString();
            throw new WorkloadTokenException($"the {what} is unreachable ({why})");
        }
    }

    private static async Task<byte[]> ReadCapped(HttpResponseMessage response, string what, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxBody)
            {
                throw new WorkloadTokenException($"the {what}'s answer is too large");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    public void Dispose()
    {
        _proxied.Dispose();
        _direct.Dispose();
    }
}
