// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>
/// A fake SPIFFE Workload API: gRPC on a Unix socket, as a SPIRE agent serves it; on Windows on loopback
/// TCP. A <c>unix:</c> address holds an absolute POSIX path (the Workload Endpoint specification), which
/// a Windows file path is not, so on Windows the Workload API is a <c>tcp://IP:port</c> address.
/// </summary>
internal sealed class FakeWorkloadApi : IAsyncDisposable
{
    private WebApplication? _app;

    private readonly string _socketPath = Path.Combine(Path.GetTempPath(), $"spiffe-{Guid.NewGuid():N}"[..20] + ".sock");

    private int _port;

    /// <summary>The address, as <c>SPIFFE_ENDPOINT_SOCKET</c> names it.</summary>
    internal string Endpoint => Endpoints[0];

    /// <summary>Every form of the address the specification allows: <c>unix:///path</c> and <c>unix:/path</c>, or <c>tcp://IP:port</c>.</summary>
    internal string[] Endpoints => OperatingSystem.IsWindows() ? [$"tcp://127.0.0.1:{_port}"] : ["unix://" + _socketPath, "unix:" + _socketPath];

    /// <summary>An address of the platform's form at which no Workload API listens.</summary>
    internal static string NotRunning(string dir)
    {
        if (!OperatingSystem.IsWindows())
        {
            return "unix://" + Path.Combine(dir, "none.sock");
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return $"tcp://127.0.0.1:{port}";
    }

    internal ConcurrentQueue<(string[] Audience, string? SecurityHeader)> JwtCalls { get; } = new();

    internal int X509Calls;

    /// <summary>The JWT-SVID answered; a status makes FetchJWTSVID fail with it.</summary>
    internal JWTSVIDResponse? Jwt { get; set; } = new();

    internal StatusCode? JwtFailure { get; set; }

    /// <summary>The first X.509 answer of a new stream; null sends nothing.</summary>
    internal X509SVIDResponse? X509 { get; set; }

    internal StatusCode? X509Failure { get; set; }

    internal ConcurrentDictionary<int, Channel<X509SVIDResponse>> Streams { get; } = new();

    private int _streamIds;

    internal static async Task<FakeWorkloadApi> StartAsync()
    {
        var api = new FakeWorkloadApi();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Services.AddGrpc();
        builder.Services.AddSingleton(api);
        builder.WebHost.ConfigureKestrel(k =>
        {
            if (OperatingSystem.IsWindows())
            {
                k.Listen(IPAddress.Loopback, 0, o => o.Protocols = HttpProtocols.Http2);
            }
            else
            {
                k.ListenUnixSocket(api._socketPath, o => o.Protocols = HttpProtocols.Http2);
            }
        });
        var app = builder.Build();
        app.MapGrpcService<Service>();
        await app.StartAsync();
        api._app = app;
        if (OperatingSystem.IsWindows())
        {
            api._port = new Uri(Assert.Single(app.Services.GetRequiredService<IServer>().Features.GetRequiredFeature<IServerAddressesFeature>().Addresses)).Port;
        }

        return api;
    }

    /// <summary>A new X.509 context on every open stream: a rotation.</summary>
    internal void Push(X509SVIDResponse response)
    {
        foreach (var s in Streams.Values)
        {
            s.Writer.TryWrite(response);
        }
    }

    /// <summary>End every open stream with an error (the agent restarted).</summary>
    internal void BreakStreams()
    {
        foreach (var (id, s) in Streams)
        {
            s.Writer.TryComplete(new RpcException(new Status(StatusCode.Unavailable, "the agent went away")));
            Streams.TryRemove(id, out _);
        }
    }

    internal static X509SVIDResponse Context(string spiffeId, X509Certificate2 leaf, byte[] key, X509Certificate2[] bundle, (string TrustDomain, X509Certificate2[] Cas)[]? federated = null)
    {
        var response = new X509SVIDResponse();
        response.Svids.Add(new X509SVID
        {
            SpiffeId = spiffeId,
            X509Svid = ByteString.CopyFrom(leaf.RawData),
            X509SvidKey = ByteString.CopyFrom(key),
            Bundle = ByteString.CopyFrom(bundle.SelectMany(c => c.RawData).ToArray()),
        });
        foreach (var (td, cas) in federated ?? [])
        {
            response.FederatedBundles[td] = ByteString.CopyFrom(cas.SelectMany(c => c.RawData).ToArray());
        }

        return response;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var s in Streams.Values)
        {
            s.Writer.TryComplete();
        }

        if (_app is not null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        File.Delete(_socketPath);
    }

    private sealed class Service(FakeWorkloadApi api) : SpiffeWorkloadAPI.SpiffeWorkloadAPIBase
    {
        public override Task<JWTSVIDResponse> FetchJWTSVID(JWTSVIDRequest request, ServerCallContext context)
        {
            var header = context.RequestHeaders.GetValue("workload.spiffe.io");
            api.JwtCalls.Enqueue((request.Audience.ToArray(), header));
            if (header != "true")
            {
                throw new RpcException(new Status(StatusCode.InvalidArgument, "security header missing from request"));
            }

            if (api.JwtFailure is { } code)
            {
                throw new RpcException(new Status(code, "the fake refuses"));
            }

            return Task.FromResult(api.Jwt ?? new JWTSVIDResponse());
        }

        public override async Task FetchX509SVID(X509SVIDRequest request, IServerStreamWriter<X509SVIDResponse> responseStream, ServerCallContext context)
        {
            Interlocked.Increment(ref api.X509Calls);
            if (context.RequestHeaders.GetValue("workload.spiffe.io") != "true")
            {
                throw new RpcException(new Status(StatusCode.InvalidArgument, "security header missing from request"));
            }

            if (api.X509Failure is { } code)
            {
                throw new RpcException(new Status(code, "the fake refuses"));
            }

            var channel = Channel.CreateUnbounded<X509SVIDResponse>();
            var id = Interlocked.Increment(ref api._streamIds);
            api.Streams[id] = channel;
            try
            {
                if (api.X509 is { } first)
                {
                    await responseStream.WriteAsync(first);
                }

                await foreach (var next in channel.Reader.ReadAllAsync(context.CancellationToken))
                {
                    await responseStream.WriteAsync(next);
                }
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                api.Streams.TryRemove(id, out _);
            }
        }
    }
}

/// <summary>Test certificates: trust domain authorities, X.509-SVIDs (a URI SAN, P-256 keys), server certificates.</summary>
internal static class Certs
{
    internal sealed record Issued(X509Certificate2 Certificate, byte[] Pkcs8, ECDsa Key)
    {
        /// <summary>The certificate with its key, as a server presents it (re-imported so every platform can use it).</summary>
        internal X509Certificate2 WithKey()
        {
            using var withKey = Certificate.CopyWithPrivateKey(Key);
            return LoadPfx(withKey.Export(X509ContentType.Pkcs12, "test"), "test");
        }
    }

    internal static Issued Authority(string trustDomain)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={trustDomain}", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri($"spiffe://{trustDomain}"));
        req.CertificateExtensions.Add(san.Build());
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(2));
        return new Issued(LoadCert(cert.RawData), key.ExportPkcs8PrivateKey(), key);
    }

    internal static Issued Leaf(Issued ca, string[]? uris = null, string[]? dns = null, IPAddress[]? ips = null)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=leaf", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")], false));
        var san = new SubjectAlternativeNameBuilder();
        var any = false;
        foreach (var u in uris ?? [])
        {
            san.AddUri(new Uri(u));
            any = true;
        }

        foreach (var d in dns ?? [])
        {
            san.AddDnsName(d);
            any = true;
        }

        foreach (var ip in ips ?? [])
        {
            san.AddIpAddress(ip);
            any = true;
        }

        if (any)
        {
            req.CertificateExtensions.Add(san.Build());
        }

        var serial = RandomNumberGenerator.GetBytes(12);
        serial[0] &= 0x7f;
        using var issuer = ca.Certificate.CopyWithPrivateKey(ca.Key);
        var cert = req.Create(issuer, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1), serial);
        return new Issued(LoadCert(cert.RawData), key.ExportPkcs8PrivateKey(), key);
    }

    internal static X509Certificate2 LoadCert(byte[] der) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadCertificate(der);
#else
        new(der);
#endif

    internal static X509Certificate2 LoadPfx(byte[] pfx, string password) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.Exportable);
#else
        new(pfx, password, X509KeyStorageFlags.Exportable);
#endif

    internal static string Pem(X509Certificate2 cert) => cert.ExportCertificatePem() + "\n";
}
