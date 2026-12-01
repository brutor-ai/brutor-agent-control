// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using Brutor.AgentAuth.Internal;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>
/// Mutual TLS with the X.509-SVID of the SPIFFE Workload API, against the fake Workload API's stream.
/// The handshakes are real TLS 1.3 on loopback; macOS's server-side TLS has no TLS 1.3, so they run on
/// Linux and Windows (CI runs them there; the material tests run everywhere).
/// </summary>
public sealed class MtlsTests : IAsyncLifetime
{
    private const string Agent = "spiffe://example.org/agent";
    private const string GatewayId = "spiffe://example.org/gateway";
    private static readonly Certs.Issued CaA = Certs.Authority("example.org");
    private static readonly Certs.Issued CaB = Certs.Authority("partner.example");
    private static readonly Certs.Issued CaOther = Certs.Authority("nobody.example");
    private static readonly Certs.Issued Svid1 = Certs.Leaf(CaA, uris: [Agent]);
    private static readonly Certs.Issued Svid2 = Certs.Leaf(CaA, uris: [Agent]);
    private static readonly IPAddress[] Loopback = [IPAddress.Loopback];
    private static readonly Certs.Issued GatewayA = Certs.Leaf(CaA, [GatewayId], ["localhost"], Loopback);
    private static readonly Certs.Issued GatewayB = Certs.Leaf(CaB, ["spiffe://partner.example/gateway"], ["localhost"], Loopback);
    private static readonly Certs.Issued GatewayOther = Certs.Leaf(CaOther, [GatewayId], ["localhost"], Loopback);
    private static readonly Certs.Issued GatewayWrongHost = Certs.Leaf(CaA, [GatewayId], ["gateway.elsewhere.example"]);
    private static readonly Certs.Issued GatewayTwoUris = Certs.Leaf(CaA, [GatewayId, "spiffe://example.org/other"], ["localhost"], Loopback);
    private static readonly Certs.Issued GatewayNoUri = Certs.Leaf(CaA, null, ["localhost"], Loopback);
    private static readonly Certs.Issued GatewayOtherId = Certs.Leaf(CaA, ["spiffe://example.org/not-the-gateway"], ["localhost"], Loopback);

    private readonly World _world = new();
    private readonly ConcurrentBag<IAsyncDisposable> _open = [];
    private FakeWorkloadApi _api = null!;

    public async ValueTask InitializeAsync()
    {
        _api = await FakeWorkloadApi.StartAsync();
        _api.X509 = Context(Svid1);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var o in _open)
        {
            await o.DisposeAsync();
        }

        _world.Dispose();
        await _api.DisposeAsync();
    }

    private static bool HandshakesHere => !OperatingSystem.IsMacOS();

    private static X509SVIDResponse Context(Certs.Issued svid, Certs.Issued[]? bundle = null, (string, Certs.Issued[])[]? federated = null, byte[]? key = null) =>
        FakeWorkloadApi.Context(Agent, svid.Certificate, key ?? svid.Pkcs8, (bundle ?? [CaA]).Select(c => c.Certificate).ToArray(), federated?.Select(f => (f.Item1, f.Item2.Select(c => c.Certificate).ToArray())).ToArray());

    private WorkloadAuth Mtls(string gatewayUrl, string? caFile = null, string? spiffeId = null, bool exchange = false, TimeSpan? timeout = null) =>
        _world.Auth(new WorkloadAuthOptions
        {
            Source = "spiffe",
            SpiffeSocket = _api.Endpoint,
            Mtls = true,
            GatewayUrl = gatewayUrl,
            GatewayCaFile = caFile,
            GatewaySpiffeId = spiffeId,
            Exchange = exchange,
            Timeout = timeout ?? TimeSpan.FromSeconds(10),
        });

    private string PemFile(string name, string pem)
    {
        var path = Path.Combine(_world.Dir, name);
        File.WriteAllText(path, pem);
        return path;
    }

    /// <summary>An HTTPS server that asks for a client certificate and records what it saw.</summary>
    private sealed class TlsServer : IAsyncDisposable
    {
        private WebApplication? _app;

        internal string Url { get; private set; } = string.Empty;

        internal ConcurrentQueue<(byte[]? ClientCert, string? Authorization, string Path)> Seen { get; } = new();

        internal static async Task<TlsServer> StartAsync(Certs.Issued cert, SslProtocols protocols = SslProtocols.Tls12 | SslProtocols.Tls13, Func<string, (int, string)>? answer = null)
        {
            var server = new TlsServer();
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, o => o.UseHttps(h =>
            {
                h.ServerCertificate = cert.WithKey();
                h.SslProtocols = protocols;
                h.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                h.ClientCertificateValidation = (c, _, _) => c.Issuer == CaA.Certificate.Subject;
            })));
            var app = builder.Build();
            app.Run(async ctx =>
            {
                var client = await ctx.Connection.GetClientCertificateAsync();
                server.Seen.Enqueue((client?.RawData, ctx.Request.Headers.Authorization.FirstOrDefault(), ctx.Request.Path.Value ?? "/"));
                var (status, body) = answer?.Invoke(ctx.Request.Path.Value ?? "/") ?? (200, "{\"ok\":true}");
                ctx.Response.StatusCode = status;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync(body);
            });
            await app.StartAsync();
            server._app = app;
            server.Url = "https://localhost:" + new Uri(app.Urls.First()).Port;
            return server;
        }

        public async ValueTask DisposeAsync()
        {
            if (_app is not null)
            {
                await _app.StopAsync();
                await _app.DisposeAsync();
            }
        }
    }

    private async Task<TlsServer> Serve(Certs.Issued cert, SslProtocols protocols = SslProtocols.Tls12 | SslProtocols.Tls13, Func<string, (int, string)>? answer = null)
    {
        var s = await TlsServer.StartAsync(cert, protocols, answer);
        _open.Add(s);
        return s;
    }

    private static async Task<HttpStatusCode> Get(WorkloadAuth auth, string url)
    {
        using var client = new HttpClient(auth.CreateHandler());
        using var response = await client.GetAsync(url);
        await response.Content.ReadAsStringAsync();
        return response.StatusCode;
    }

    // --- the material (every platform) -------------------------------------------------------------

    [Fact]
    public async Task The_svid_and_its_key_are_held_in_memory_from_one_stream()
    {
        var auth = Mtls("https://localhost:1");
        using (var cert = await auth.GetClientCertificateAsync())
        {
            Assert.True(cert.HasPrivateKey);
            Assert.Equal(Svid1.Certificate.RawData, cert.RawData);
        }

        // The caller owns each copy: the one disposed above leaves the material untouched.
        using var again = await auth.GetClientCertificateAsync();
        Assert.True(again.HasPrivateKey);
        using var key = again.GetECDsaPrivateKey()!;
        Assert.True(Svid1.Key.VerifyData("signed"u8, key.SignData("signed"u8, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256));
        Assert.Equal(1, _api.X509Calls);
    }

    [Fact]
    public void The_schannel_copy_keeps_the_certificate_and_its_key()
    {
        // Windows runs this on every SVID; the PKCS#12 round trip is checked on every platform.
        using var copy = Material.ForSchannel(Svid1.Certificate.CopyWithPrivateKey(Svid1.Key));
        Assert.Equal(Svid1.Certificate.RawData, copy.RawData);
        using var key = copy.GetECDsaPrivateKey()!;
        Assert.True(Svid1.Key.VerifyData("signed"u8, key.SignData("signed"u8, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256));
    }

    [Fact]
    public async Task The_source_gives_up_after_the_timeout_and_on_a_refusal()
    {
        _api.X509 = null;
        Assert.Contains("gave no X.509-SVID (timeout)", (await Assert.ThrowsAsync<WorkloadTokenException>(() => Mtls("https://localhost:1", timeout: TimeSpan.FromMilliseconds(300)).GetClientCertificateAsync())).Message, StringComparison.Ordinal);
        _api.X509Failure = StatusCode.PermissionDenied;
        Assert.Contains("gave no X.509-SVID (PermissionDenied)", (await Assert.ThrowsAsync<WorkloadTokenException>(() => Mtls("https://localhost:1").GetClientCertificateAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_answer_without_a_trust_bundle_or_with_a_foreign_key_is_refused()
    {
        _api.X509 = Context(Svid1, bundle: []);
        Assert.Contains("no trust bundle to verify the gateway", (await Assert.ThrowsAsync<WorkloadTokenException>(() => Mtls("https://localhost:1").GetClientCertificateAsync())).Message, StringComparison.Ordinal);
        _api.X509 = Context(Svid1, key: Svid2.Pkcs8);
        Assert.Contains("private key", (await Assert.ThrowsAsync<WorkloadTokenException>(() => Mtls("https://localhost:1").GetClientCertificateAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_unreadable_or_empty_ca_file_is_an_error()
    {
        Assert.Contains("the gateway CA file cannot be read", (await Assert.ThrowsAsync<WorkloadTokenException>(() => Mtls("https://localhost:1", caFile: Path.Combine(_world.Dir, "none.pem")).GetClientCertificateAsync())).Message, StringComparison.Ordinal);
        Assert.Contains("the gateway CA file", (await Assert.ThrowsAsync<WorkloadTokenException>(() => Mtls("https://localhost:1", caFile: PemFile("bad.pem", "not a certificate")).GetClientCertificateAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_rotation_replaces_the_svid_and_a_failed_one_keeps_the_last_good_material()
    {
        using var log = new LogCapture();
        var auth = Mtls("https://localhost:1");
        await auth.GetClientCertificateAsync();
        _api.Push(Context(Svid2, key: Svid1.Pkcs8));
        await Wait.Until(() => log.Lines.Any(l => l.Message.Contains("update was not applied", StringComparison.Ordinal)));
        Assert.Equal(Svid1.Certificate.RawData, (await auth.GetClientCertificateAsync()).RawData);
        _api.Push(Context(Svid2));
        await Wait.UntilAsync(async () => (await auth.GetClientCertificateAsync()).RawData.SequenceEqual(Svid2.Certificate.RawData));
    }

    [Fact]
    public async Task A_broken_stream_is_opened_again_and_its_next_update_is_applied()
    {
        var auth = Mtls("https://localhost:1");
        await auth.GetClientCertificateAsync();
        _api.X509 = Context(Svid2);
        _api.BreakStreams();
        await Wait.Until(() => _api.X509Calls >= 2, 10_000);
        await Wait.UntilAsync(async () => (await auth.GetClientCertificateAsync()).RawData.SequenceEqual(Svid2.Certificate.RawData));
    }

    [Fact]
    public async Task Dispose_stops_the_stream_and_the_instance_is_unusable_afterwards()
    {
        var auth = Mtls("https://localhost:1");
        await auth.GetClientCertificateAsync();
        await Wait.Until(() => !_api.Streams.IsEmpty);
        await auth.DisposeAsync();
        await Wait.Until(() => _api.Streams.IsEmpty);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => auth.GetClientCertificateAsync());
        Assert.Throws<ObjectDisposedException>(() => auth.CreateHandler());
    }

    [Fact]
    public void The_configuration_is_checked_when_the_instance_is_made()
    {
        Assert.Contains("SpiffeSocket or SPIFFE_ENDPOINT_SOCKET", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "file", TokenFile = "/x", Mtls = true })).Message, StringComparison.Ordinal);
        Assert.Contains("https GatewayUrl", Assert.Throws<ArgumentException>(() => _world.Auth(new() { Source = "spiffe", SpiffeSocket = _api.Endpoint, Mtls = true, GatewayUrl = "http://localhost:8100" })).Message, StringComparison.Ordinal);
        foreach (var bad in new[] { "spiffe://Example.org/x", "https://example.org/x", "spiffe://example.org/a b", "spiffe://" })
        {
            Assert.Contains("must be a SPIFFE ID", Assert.Throws<ArgumentException>(() => Mtls("https://localhost:1", spiffeId: bad)).Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Without_mtls_there_is_no_client_certificate() =>
        await Assert.ThrowsAsync<InvalidOperationException>(() => _world.Auth(new() { Source = "spiffe", SpiffeSocket = _api.Endpoint }).GetClientCertificateAsync());

    [Fact]
    public void The_uri_sans_of_a_certificate() =>
        Assert.Equal(new[] { GatewayId, "spiffe://example.org/other" }, Material.UriSans(GatewayTwoUris.Certificate));

    [Fact]
    public void Inspect_names_no_key()
    {
        var auth = Mtls("https://localhost:1");
        Assert.DoesNotContain("PRIVATE", auth.ToString(), StringComparison.Ordinal);
        Assert.Contains("mtls=True", auth.ToString(), StringComparison.Ordinal);
    }

    // --- handshakes (Linux and Windows) ------------------------------------------------------------

    [Fact]
    public async Task A_handshake_presents_the_svid_verifies_the_server_and_sends_no_authorization()
    {
        Assert.SkipUnless(HandshakesHere, "macOS's server-side TLS has no TLS 1.3");
        var gw = await Serve(GatewayA);
        var auth = Mtls(gw.Url);
        (await auth.GetClientCertificateAsync()).Dispose();
        Assert.Equal(HttpStatusCode.OK, await Get(auth, gw.Url + "/v1/models"));
        var seen = Assert.Single(gw.Seen);
        Assert.Equal(Svid1.Certificate.RawData, seen.ClientCert);
        Assert.Null(seen.Authorization);
        Assert.Empty(await auth.GetHeadersAsync(HttpMethod.Get, new Uri(gw.Url + "/v1/models")));
    }

    [Fact]
    public async Task A_server_of_a_federated_trust_domain_is_trusted()
    {
        Assert.SkipUnless(HandshakesHere, "macOS's server-side TLS has no TLS 1.3");
        _api.X509 = Context(Svid1, federated: [("spiffe://partner.example", [CaB])]);
        var gw = await Serve(GatewayB);
        Assert.Equal(HttpStatusCode.OK, await Get(Mtls(gw.Url), gw.Url + "/v1/models"));
    }

    public static TheoryData<string> Refused => new("outside the bundles", "wrong host", "TLS 1.2", "another SPIFFE ID", "a second URI SAN", "no URI SAN");

    [Theory]
    [MemberData(nameof(Refused))]
    public async Task A_server_is_refused_before_any_byte_of_the_request(string how)
    {
        Assert.SkipUnless(HandshakesHere, "macOS's server-side TLS has no TLS 1.3");
        var (cert, protocols, pin) = how switch
        {
            "outside the bundles" => (GatewayOther, SslProtocols.Tls13, (string?)null),
            "wrong host" => (GatewayWrongHost, SslProtocols.Tls13, null),
            "TLS 1.2" => (GatewayA, SslProtocols.Tls12, null),
            "another SPIFFE ID" => (GatewayOtherId, SslProtocols.Tls13, GatewayId),
            "a second URI SAN" => (GatewayTwoUris, SslProtocols.Tls13, GatewayId),
            _ => (GatewayNoUri, SslProtocols.Tls13, GatewayId),
        };
        var gw = await Serve(cert, protocols);
        await Assert.ThrowsAsync<HttpRequestException>(() => Get(Mtls(gw.Url, spiffeId: pin), gw.Url + "/v1/x"));
        Assert.Empty(gw.Seen);
    }

    [Fact]
    public async Task The_gateway_spiffe_id_matches_and_a_ca_file_replaces_the_bundles()
    {
        Assert.SkipUnless(HandshakesHere, "macOS's server-side TLS has no TLS 1.3");
        var gw = await Serve(GatewayA);
        Assert.Equal(HttpStatusCode.OK, await Get(Mtls(gw.Url, spiffeId: GatewayId), gw.Url + "/v1/x"));
        var other = await Serve(GatewayOther);
        var caFile = PemFile("other-ca.pem", Certs.Pem(CaOther.Certificate));
        Assert.Equal(HttpStatusCode.OK, await Get(Mtls(other.Url, caFile: caFile), other.Url + "/v1/x"));
        await Assert.ThrowsAsync<HttpRequestException>(() => Get(Mtls(gw.Url, caFile: caFile), gw.Url + "/v1/x"));
        _world.Env["BRUTOR_GATEWAY_CA_FILE"] = caFile;
        var fromVariable = _world.Auth(new() { Source = "spiffe", SpiffeSocket = _api.Endpoint, Mtls = true, GatewayUrl = other.Url });
        Assert.Equal(caFile, fromVariable.GatewayCaFile);
        Assert.Equal(HttpStatusCode.OK, await Get(fromVariable, other.Url + "/v1/x"));
    }

    [Fact]
    public async Task A_rotated_svid_is_presented_and_a_removed_authority_is_not_trusted_on_new_connections()
    {
        Assert.SkipUnless(HandshakesHere, "macOS's server-side TLS has no TLS 1.3");
        _api.X509 = Context(Svid1, federated: [("spiffe://partner.example", [CaB])]);
        var gw = await Serve(GatewayA);
        var gwB = await Serve(GatewayB);
        // No gateway URL: the handler serves both servers (they are on two ports).
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "spiffe", SpiffeSocket = _api.Endpoint, Mtls = true });
        using var client = new HttpClient(auth.CreateHandler());
        (await client.GetAsync(gw.Url + "/v1/a")).Dispose();
        (await client.GetAsync(gwB.Url + "/v1/a")).Dispose();
        _api.Push(Context(Svid2));
        await Wait.UntilAsync(async () => (await auth.GetClientCertificateAsync()).RawData.SequenceEqual(Svid2.Certificate.RawData));
        (await client.GetAsync(gw.Url + "/v1/b")).Dispose();
        Assert.Equal(Svid2.Certificate.RawData, gw.Seen.Last().ClientCert);
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(gwB.Url + "/v1/b"));
    }

    [Fact]
    public async Task The_exchange_runs_over_mtls()
    {
        Assert.SkipUnless(HandshakesHere, "macOS's server-side TLS has no TLS 1.3");
        _api.Jwt = new JWTSVIDResponse { Svids = { new JWTSVID { SpiffeId = Agent, Svid = Fixtures.Jwt(new { sub = Agent, exp = _world.Now + 600 }) } } };
        var issued = Fixtures.Jwt(new { sub = "agent-1", exp = _world.Now + 900 });
        var gw = await Serve(GatewayA, answer: path => path == "/v1/auth/token" ? (200, $"{{\"access_token\":\"{issued}\",\"token_type\":\"Bearer\"}}") : (200, "{}"));
        var auth = Mtls(gw.Url, exchange: true);
        Assert.Equal(issued, await auth.GetTokenAsync());
        var exchange = gw.Seen.First();
        Assert.Equal("/v1/auth/token", exchange.Path);
        Assert.Equal(Svid1.Certificate.RawData, exchange.ClientCert);
        await Get(auth, gw.Url + "/v1/models");
        Assert.Equal($"Bearer {issued}", gw.Seen.Last().Authorization);
    }
}
