// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Brutor.AgentAuth.Providers;
using Grpc.Core;
using Grpc.Net.Client;

namespace Brutor.AgentAuth.Spiffe;

/// <summary>
/// The SPIFFE Workload API over gRPC, on its Unix socket (<c>unix:///path</c>) or a TCP address
/// (<c>tcp://IP:port</c>). Every call carries the <c>workload.spiffe.io: true</c> header the Workload
/// API requires. Brutor.AgentAuth finds this class when the package is installed; applications do not
/// use it themselves.
/// </summary>
public sealed class SpiffeWorkloadApi : ISpiffeWorkloadApi
{
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(30);

    /// <inheritdoc/>
    public async Task<string> FetchJwtSvidAsync(string endpoint, string audience, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var channel = Channel(endpoint);
        var client = new SpiffeWorkloadAPI.SpiffeWorkloadAPIClient(channel);
        var request = new JWTSVIDRequest();
        request.Audience.Add(audience);
        try
        {
            var answer = await client.FetchJWTSVIDAsync(request, Headers(), DateTime.UtcNow.Add(timeout), cancellationToken).ConfigureAwait(false);
            var token = answer.Svids.FirstOrDefault()?.Svid;
            return string.IsNullOrEmpty(token) ? throw new WorkloadTokenException("the SPIFFE Workload API gave no JWT-SVID") : token;
        }
        catch (RpcException e)
        {
            throw new WorkloadTokenException($"the SPIFFE Workload API gave no JWT-SVID ({e.StatusCode})");
        }
    }

    /// <inheritdoc/>
    public async Task WatchX509ContextAsync(string endpoint, Action<X509SvidUpdate> onUpdate, Action<string> onProblem, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onUpdate);
        ArgumentNullException.ThrowIfNull(onProblem);
        var backoff = TimeSpan.Zero;
        using var channel = Channel(endpoint);
        var client = new SpiffeWorkloadAPI.SpiffeWorkloadAPIClient(channel);
        while (!cancellationToken.IsCancellationRequested)
        {
            string why;
            try
            {
                using var call = client.FetchX509SVID(new X509SVIDRequest(), Headers(), cancellationToken: cancellationToken);
                while (await call.ResponseStream.MoveNext(cancellationToken).ConfigureAwait(false))
                {
                    backoff = TimeSpan.Zero;
                    var message = call.ResponseStream.Current;
                    var svid = message.Svids.FirstOrDefault();
                    if (svid is null)
                    {
                        onProblem("an answer without an X.509-SVID");
                        continue;
                    }

                    var federated = message.FederatedBundles.ToDictionary(kv => kv.Key, kv => (ReadOnlyMemory<byte>)kv.Value.Memory, StringComparer.Ordinal);
                    onUpdate(new X509SvidUpdate(svid.SpiffeId, svid.X509Svid.Memory, svid.X509SvidKey.Memory, svid.Bundle.Memory, federated));
                }

                why = "the stream ended";
            }
            catch (RpcException e) when (e.StatusCode == StatusCode.Cancelled && cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (RpcException e)
            {
                why = e.StatusCode.ToString();
            }
            catch (Exception e) when (e is HttpRequestException or IOException or SocketException or InvalidOperationException)
            {
                why = e.GetType().Name;
            }

            onProblem(why);
            backoff = backoff == TimeSpan.Zero ? TimeSpan.FromMilliseconds(100) : TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, MaxBackoff.Ticks));
            try
            {
                await Task.Delay(backoff, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private static Metadata Headers() => new() { { "workload.spiffe.io", "true" } };

    /// <summary>A channel to the Workload API: a Unix socket or a TCP address, HTTP/2 without TLS.</summary>
    internal static GrpcChannel Channel(string endpoint)
    {
        if (endpoint.StartsWith("unix://", StringComparison.Ordinal))
        {
            var path = endpoint["unix://".Length..];
            var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectCallback = async (_, ct) =>
                {
                    var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    try
                    {
                        await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), ct).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                },
            };
            return GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions { HttpHandler = handler, DisposeHttpClient = true });
        }

        if (endpoint.StartsWith("tcp://", StringComparison.Ordinal))
        {
            return GrpcChannel.ForAddress("http://" + endpoint["tcp://".Length..], new GrpcChannelOptions { HttpHandler = new SocketsHttpHandler { UseProxy = false }, DisposeHttpClient = true });
        }

        throw new WorkloadTokenException("the SPIFFE Workload API socket must be unix:///<absolute path> or tcp://<IP>:<port>");
    }
}
