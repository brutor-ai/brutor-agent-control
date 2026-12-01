// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Brutor.AgentAuth.Internal;
using Grpc.Core;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>When a token is reused, refreshed, kept after a failed refresh, or refused; where it comes from.</summary>
public sealed class RefreshAndSourcesTests : IAsyncLifetime
{
    private const string ExchangePath = "/v1/auth/token";
    private const string GitHubPath = "/_apis/token";
    private readonly World _world = new();
    private FakeServer _server = null!;
    private string _file = null!;

    public async ValueTask InitializeAsync()
    {
        _server = await FakeServer.StartAsync();
        _file = Path.Combine(_world.Dir, "token");
    }

    public async ValueTask DisposeAsync()
    {
        Sources.GcpIdentityUrl = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";
        Sources.EntraImdsUrl = "http://169.254.169.254/metadata/identity/oauth2/token";
        _world.Dispose();
        await _server.DisposeAsync();
    }

    private string Write(long lifetime, string sub = "w")
    {
        var token = Fixtures.Jwt(new { sub, iat = _world.Now, exp = _world.Now + lifetime });
        File.WriteAllText(_file, token + "\n");
        return token;
    }

    private string Jwt(long lifetime = 600, string sub = "w") => Fixtures.Jwt(new { sub, exp = _world.Now + lifetime });

    private WorkloadAuth FileAuth(bool exchange = false) =>
        _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _file, Exchange = exchange, GatewayUrl = exchange ? _server.Url : null });

    private void GitHub(string query = "?api-version=2.0")
    {
        _world.Env["ACTIONS_ID_TOKEN_REQUEST_URL"] = _server.Url + GitHubPath + query;
        _world.Env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "request-token";
    }

    // --- refresh -----------------------------------------------------------------------------------

    [Fact]
    public async Task A_token_is_reused_until_half_its_lifetime()
    {
        var first = Write(600);
        var auth = FileAuth();
        Assert.Equal(first, await auth.GetTokenAsync());
        var second = Write(600, "w2");
        _world.Advance(299);
        Assert.Equal(first, await auth.GetTokenAsync());
        _world.Advance(1);
        Assert.Equal(second, await auth.GetTokenAsync());
    }

    [Fact]
    public async Task A_short_token_is_refreshed_when_60_s_remain()
    {
        var first = Write(100);
        var auth = FileAuth();
        Assert.Equal(first, await auth.GetTokenAsync());
        var second = Write(100, "w2");
        _world.Advance(39);
        Assert.Equal(first, await auth.GetTokenAsync());
        _world.Advance(1);
        Assert.Equal(second, await auth.GetTokenAsync());
    }

    [Fact]
    public async Task The_projected_file_is_read_again_after_the_kubelet_rotates_it()
    {
        Write(3600);
        var auth = FileAuth();
        await auth.GetTokenAsync();
        _world.Advance(1800);
        var rotated = Write(3600, "rotated");
        Assert.Equal(rotated, await auth.GetTokenAsync());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(_world.Now + 3600), auth.ExpiresAt);
    }

    [Fact]
    public async Task A_failed_refresh_keeps_a_token_with_30_s_left_and_says_so_without_the_token()
    {
        using var log = new LogCapture();
        var first = Write(100);
        var auth = FileAuth();
        Assert.Equal(first, await auth.GetTokenAsync());
        File.Delete(_file);
        _world.Advance(70);
        Assert.Equal(first, await auth.GetTokenAsync());
        Assert.Contains(log.Lines, l => l.Message.Contains("refreshing the file token failed (no code); the current one has 30 s left", StringComparison.Ordinal));
        var second = Write(100, "w2");
        Assert.Equal(second, await auth.GetTokenAsync());
    }

    [Fact]
    public async Task A_failed_refresh_under_30_s_left_fails_closed()
    {
        Write(100);
        var auth = FileAuth();
        await auth.GetTokenAsync();
        File.Delete(_file);
        _world.Advance(71);
        await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync());
        Assert.Equal(DateTimeOffset.UnixEpoch, auth.ExpiresAt);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    public async Task An_expired_token_is_never_returned(long offset)
    {
        File.WriteAllText(_file, Fixtures.Jwt(new { sub = "w", exp = _world.Now + offset }));
        Assert.Contains("expired", (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{\"sub\":\"w\"}")]
    [InlineData("{\"sub\":\"w\",\"exp\":\"1795003200\"}")]
    [InlineData("{\"sub\":\"w\",\"exp\":true}")]
    public async Task A_token_without_a_numeric_expiry_is_refused(string claims)
    {
        File.WriteAllText(_file, Fixtures.JwtRaw(System.Text.Json.Nodes.JsonNode.Parse(claims)!));
        Assert.Contains("no exp", (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not-a-jwt")]
    [InlineData("a.b")]
    [InlineData("a.!!!.c")]
    [InlineData("a.W10.c")]
    [InlineData("a..c")]
    public async Task A_value_that_is_not_a_jwt_is_refused(string value)
    {
        File.WriteAllText(_file, value);
        Assert.Contains("not a JWT", (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Invalidate_drops_the_cached_token()
    {
        var first = Write(600);
        var auth = FileAuth();
        Assert.Equal(first, await auth.GetTokenAsync());
        var second = Write(600, "w2");
        auth.Invalidate();
        Assert.Equal(DateTimeOffset.UnixEpoch, auth.ExpiresAt);
        Assert.Equal(second, await auth.GetTokenAsync());
    }

    [Fact]
    public async Task Sixteen_concurrent_calls_cause_one_fetch()
    {
        GitHub();
        var token = Fixtures.Jwt(new { sub = "repo:o/r", exp = _world.Now + 300 });
        _server.Route("GET", GitHubPath, async _ =>
        {
            await Task.Delay(200);
            return Reply.Json(200, new { value = token });
        });
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "github_actions" });
        var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() => auth.GetTokenAsync())));
        Assert.All(results, r => Assert.Equal(token, r));
        Assert.Single(_server.To(GitHubPath));
    }

    [Fact]
    public async Task An_invalidate_during_a_fetch_does_not_let_the_stale_token_in()
    {
        Write(600);
        var calls = 0;
        _server.Route("POST", ExchangePath, async _ =>
        {
            var n = System.Threading.Interlocked.Increment(ref calls);
            await Task.Delay(150);
            return Reply.Json(200, new { access_token = Fixtures.Jwt(new { n, exp = _world.Now + 900 }) });
        });
        var auth = FileAuth(exchange: true);
        var first = auth.GetTokenAsync();
        await Task.Delay(30);
        auth.Invalidate();
        await first;
        var second = await auth.GetTokenAsync();
        Assert.Equal(2, Fixtures.Decode(second).Payload.GetProperty("n").GetInt32());
        Assert.Equal(second, await auth.GetTokenAsync());
    }

    // --- detection and configuration ---------------------------------------------------------------

    [Fact]
    public void Nothing_in_the_environment_is_an_error() =>
        Assert.Contains("no workload identity source found", Assert.Throws<WorkloadTokenException>(() => _world.Auth()).Message, StringComparison.Ordinal);

    [Fact]
    public void Detection_order_spiffe_then_file_then_github()
    {
        GitHub();
        Assert.Equal("github_actions", _world.Auth().Source);
        _world.Env["BRUTOR_WORKLOAD_TOKEN_FILE"] = _file;
        Assert.Equal("file", _world.Auth().Source);
        _world.Env["SPIFFE_ENDPOINT_SOCKET"] = "unix:///tmp/agent.sock";
        Assert.Equal("spiffe", _world.Auth().Source);
    }

    [Fact]
    public void Cloud_sources_are_never_detected()
    {
        _world.Env["IDENTITY_ENDPOINT"] = "http://x";
        _world.Env["IDENTITY_HEADER"] = "h";
        _world.Env["AWS_REGION"] = "eu-west-1";
        _world.Env["BRUTOR_ENTRA_RESOURCE"] = "api://b";
        Assert.Throws<WorkloadTokenException>(() => _world.Auth());
        _world.Env["BRUTOR_WORKLOAD_SOURCE"] = "gcp";
        Assert.Equal("gcp", _world.Auth().Source);
    }

    [Fact]
    public void Unknown_sources_and_missing_settings_are_errors()
    {
        Assert.Contains("unknown source \"kerberos\"; one of spiffe, file, github_actions, gcp, entra, aws", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "kerberos" })).Message, StringComparison.Ordinal);
        Assert.Contains("TokenFile or BRUTOR_WORKLOAD_TOKEN_FILE", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "file" })).Message, StringComparison.Ordinal);
        Assert.Contains("SPIFFE_ENDPOINT_SOCKET", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "spiffe" })).Message, StringComparison.Ordinal);
        Assert.Contains("BRUTOR_ENTRA_RESOURCE", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "entra", GatewayUrl = _server.Url })).Message, StringComparison.Ordinal);
        Assert.Contains("BRUTOR_AWS_SERVER_ID", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "aws", GatewayUrl = _server.Url })).Message, StringComparison.Ordinal);
        Assert.Contains("audience", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Audience = string.Empty, Source = "file", TokenFile = _file })).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentOutOfRangeException>(() => _world.Auth(new() { Source = "file", TokenFile = _file, Timeout = TimeSpan.Zero }));
    }

    [Fact]
    public void The_timeout_defaults_to_ten_seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(10), _world.Auth(new() { Source = "file", TokenFile = _file }).Timeout);
    }

    [Fact]
    public void The_timeout_variable_sets_it_and_the_option_wins()
    {
        _world.Env["BRUTOR_WORKLOAD_TIMEOUT_SECS"] = "2.5";
        Assert.Equal(TimeSpan.FromSeconds(2.5), _world.Auth(new() { Source = "file", TokenFile = _file }).Timeout);
        Assert.Equal(TimeSpan.FromSeconds(4), _world.Auth(new() { Source = "file", TokenFile = _file, Timeout = TimeSpan.FromSeconds(4) }).Timeout);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-3")]
    [InlineData("inf")]
    [InlineData("nan")]
    [InlineData("ten")]
    [InlineData("1e999")]
    [InlineData("1e300")]
    public void A_timeout_variable_that_is_not_a_positive_finite_number_is_refused(string raw)
    {
        _world.Env["BRUTOR_WORKLOAD_TIMEOUT_SECS"] = raw;
        Assert.Contains("BRUTOR_WORKLOAD_TIMEOUT_SECS", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "file", TokenFile = _file })).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_empty_argument_means_none_and_does_not_fall_back_to_the_variable()
    {
        _world.Env["BRUTOR_WORKLOAD_TOKEN_FILE"] = _file;
        Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "file", TokenFile = string.Empty }));
    }

    [Theory]
    [InlineData("entra")]
    [InlineData("aws")]
    public void Exchange_only_sources_cannot_turn_the_exchange_off_and_need_the_gateway(string source)
    {
        Assert.Contains("exchange", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = source, Exchange = false, GatewayUrl = "http://127.0.0.1:9", EntraResource = "api://b", AwsServerId = "brutor:default:1" })).Message, StringComparison.Ordinal);
        Assert.Contains("BRUTOR_GATEWAY_URL", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = source, EntraResource = "api://b", AwsServerId = "brutor:default:1" })).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_mtls_and_dpop_options_are_refused_where_they_do_not_apply()
    {
        Assert.Throws<ArgumentException>(() => _world.Auth(new() { Source = "file", TokenFile = _file, GatewayCaFile = "/x" }));
        Assert.Throws<ArgumentException>(() => _world.Auth(new() { Source = "file", TokenFile = _file, GatewaySpiffeId = "spiffe://x/y" }));
        _world.Env["BRUTOR_GATEWAY_CA_FILE"] = "/ca";
        _world.Env["BRUTOR_GATEWAY_SPIFFE_ID"] = "not a spiffe id";
        var auth = _world.Auth(new() { Source = "file", TokenFile = _file });
        Assert.Null(auth.GatewayCaFile);
        Assert.Null(auth.GatewaySpiffeId);
    }

    // --- the sources -------------------------------------------------------------------------------

    [Fact]
    public async Task GitHub_actions_asks_for_the_audience()
    {
        var token = Jwt(600, "repo:o/r:environment:prod");
        _server.Json("GET", GitHubPath, 200, new { value = token });
        GitHub();
        Assert.Equal(token, await _world.Auth(new() { Audience = "brutor gw" }).GetTokenAsync());
        var sent = _server.To(GitHubPath)[0];
        Assert.Equal("2.0", sent.Query["api-version"]);
        Assert.Equal("brutor gw", sent.Query["audience"]);
        Assert.Contains("audience=brutor%20gw", sent.Target, StringComparison.Ordinal);
        Assert.Equal("bearer request-token", sent.Header("Authorization"));
    }

    [Fact]
    public async Task GitHub_a_url_without_a_query_gets_one_and_explicitly_needs_its_variables()
    {
        _server.Json("GET", GitHubPath, 200, new { value = Jwt() });
        GitHub(string.Empty);
        await _world.Auth().GetTokenAsync();
        Assert.Equal("brutor", Assert.Single(_server.To(GitHubPath)).Query["audience"]);
        _world.Env.Clear();
        Assert.Contains("id-token: write", (await Assert.ThrowsAsync<WorkloadTokenException>(() => _world.Auth(new() { Source = "github_actions" }).GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_redirect_is_never_followed_and_an_oversized_answer_is_refused()
    {
        _server.Route("GET", GitHubPath, _ => new Reply(302, new() { ["Location"] = _server.Url + "/elsewhere" }));
        GitHub();
        Assert.Contains("302", (await Assert.ThrowsAsync<WorkloadTokenException>(() => _world.Auth().GetTokenAsync())).Message, StringComparison.Ordinal);
        Assert.Empty(_server.To("/elsewhere"));
        _server.Text("GET", GitHubPath, 200, new string('x', 2 * 1024 * 1024));
        Assert.Contains("too large", (await Assert.ThrowsAsync<WorkloadTokenException>(() => _world.Auth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(500, "{}", "HTTP 500")]
    [InlineData(200, "not json", "not JSON")]
    [InlineData(200, "[]", "no value")]
    [InlineData(200, "{\"value\": \"\"}", "no value")]
    [InlineData(200, "{\"value\": 7}", "no value")]
    public async Task GitHub_answers_that_give_no_token(int status, string body, string match)
    {
        _server.Route("GET", GitHubPath, _ => new Reply(status, null, Encoding.UTF8.GetBytes(body)));
        GitHub();
        Assert.Contains(match, (await Assert.ThrowsAsync<WorkloadTokenException>(() => _world.Auth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Gcp_asks_the_metadata_server()
    {
        const string Path = "/computeMetadata/v1/instance/service-accounts/default/identity";
        var token = Jwt(600, "1234567890");
        _server.Text("GET", Path, 200, token);
        Sources.GcpIdentityUrl = _server.Url + Path;
        Assert.Equal(token, await _world.Auth(new() { Source = "gcp" }).GetTokenAsync());
        var sent = _server.To(Path)[0];
        Assert.Equal("brutor", sent.Query["audience"]);
        Assert.Equal("full", sent.Query["format"]);
        Assert.Equal("Google", sent.Header("Metadata-Flavor"));
    }

    [Theory]
    [InlineData(404, "nope")]
    [InlineData(200, "  ")]
    public async Task Gcp_answers_that_give_no_token(int status, string body)
    {
        _server.Text("GET", "/identity", status, body);
        Sources.GcpIdentityUrl = _server.Url + "/identity";
        Assert.Contains("GCP metadata server", (await Assert.ThrowsAsync<WorkloadTokenException>(() => _world.Auth(new() { Source = "gcp" }).GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Entra_on_app_service_then_the_exchange()
    {
        var subject = Jwt(600, "entra-object-id");
        var issued = Jwt(900, "agent-1");
        _server.Json("GET", "/msi/token", 200, new { access_token = subject, expires_on = (_world.Now + 600).ToString(System.Globalization.CultureInfo.InvariantCulture) });
        _server.Route("POST", ExchangePath, FakeServer.ExchangeReply(issued));
        _world.Env["IDENTITY_ENDPOINT"] = _server.Url + "/msi/token";
        _world.Env["IDENTITY_HEADER"] = "identity-header";
        var auth = _world.Auth(new() { Source = "entra", EntraResource = "api://brutor", GatewayUrl = _server.Url + "/", TenantId = "default" });
        Assert.Equal(issued, await auth.GetTokenAsync());
        var sent = _server.To("/msi/token")[0];
        Assert.Equal("api://brutor", sent.Query["resource"]);
        Assert.Equal("2019-08-01", sent.Query["api-version"]);
        Assert.Equal("identity-header", sent.Header("X-Identity-Header"));
        var form = _server.To(ExchangePath)[0].Form();
        Assert.Equal(subject, form["subject_token"]);
        Assert.Equal("urn:ietf:params:oauth:token-type:access_token", form["subject_token_type"]);
        Assert.Equal("default", _server.To(ExchangePath)[0].Header("X-Tenant-ID"));
    }

    [Fact]
    public async Task Entra_through_imds()
    {
        _server.Json("GET", "/metadata/identity/oauth2/token", 200, new { access_token = Jwt() });
        _server.Route("POST", ExchangePath, FakeServer.ExchangeReply(Jwt(900, "agent-1")));
        Sources.EntraImdsUrl = _server.Url + "/metadata/identity/oauth2/token";
        _world.Env["BRUTOR_ENTRA_RESOURCE"] = "api://brutor";
        _world.Env["BRUTOR_GATEWAY_URL"] = _server.Url;
        await _world.Auth(new() { Source = "entra" }).GetTokenAsync();
        var sent = _server.To("/metadata/identity/oauth2/token")[0];
        Assert.Equal("2018-02-01", sent.Query["api-version"]);
        Assert.Equal("true", sent.Header("Metadata"));
    }

    [Fact]
    public void The_default_endpoints_are_the_metadata_servers()
    {
        Assert.Equal("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity", Sources.GcpIdentityUrl);
        Assert.Equal("http://169.254.169.254/metadata/identity/oauth2/token", Sources.EntraImdsUrl);
    }

    [Fact]
    public async Task The_spiffe_source_fetches_a_jwt_svid_for_the_audience()
    {
        await using var api = await FakeWorkloadApi.StartAsync();
        var token = Jwt(600, "spiffe://example.org/agent");
        api.Jwt = new JWTSVIDResponse { Svids = { new JWTSVID { SpiffeId = "spiffe://example.org/agent", Svid = token } } };
        Assert.Equal(token, await _world.Auth(new() { Source = "spiffe", SpiffeSocket = api.Endpoint, Audience = "brutor" }).GetTokenAsync());
        var call = Assert.Single(api.JwtCalls);
        Assert.Equal(new[] { "brutor" }, call.Audience);
        Assert.Equal("true", call.SecurityHeader);
        foreach (var endpoint in api.Endpoints)
        {
            _world.Env["SPIFFE_ENDPOINT_SOCKET"] = endpoint;
            Assert.Equal(token, await _world.Auth().GetTokenAsync());
        }
    }

    [Theory]
    [InlineData("error")]
    [InlineData("none")]
    [InlineData("empty")]
    public async Task Spiffe_answers_that_give_no_token(string how)
    {
        await using var api = await FakeWorkloadApi.StartAsync();
        if (how == "error")
        {
            api.JwtFailure = StatusCode.PermissionDenied;
        }
        else
        {
            api.Jwt = how == "none" ? new JWTSVIDResponse() : new JWTSVIDResponse { Svids = { new JWTSVID { SpiffeId = "spiffe://example.org/a", Svid = string.Empty } } };
        }

        Assert.Contains("no JWT-SVID", (await Assert.ThrowsAsync<WorkloadTokenException>(() => _world.Auth(new() { Source = "spiffe", SpiffeSocket = api.Endpoint }).GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_workload_api_that_is_not_running_is_an_error_within_the_timeout()
    {
        var auth = _world.Auth(new() { Source = "spiffe", SpiffeSocket = FakeWorkloadApi.NotRunning(_world.Dir), Timeout = TimeSpan.FromMilliseconds(500) });
        var started = DateTime.UtcNow;
        Assert.Contains("no JWT-SVID", (await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync())).Message, StringComparison.Ordinal);
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(5));
    }

    [Theory]
    [InlineData("/tmp/agent.sock")]
    [InlineData("http://127.0.0.1:1")]
    [InlineData("unix://relative/path")]
    [InlineData(@"unix://C:\agent\agent.sock")]
    [InlineData("tcp://example.org:80")]
    public void A_socket_address_the_workload_api_does_not_use_is_refused(string bad) =>
        Assert.Contains("SPIFFE Workload API socket", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new() { Source = "spiffe", SpiffeSocket = bad })).Message, StringComparison.Ordinal);

    [Fact]
    public void A_missing_package_is_named_with_its_install_line()
    {
        var e = Assert.Throws<WorkloadTokenException>(() => ProviderLoader.Load<Providers.ISpiffeWorkloadApi>(
            "Brutor.AgentAuth.Spiffe.NotInstalled, Brutor.AgentAuth.NotInstalled",
            "the spiffe source needs the Brutor.AgentAuth.Spiffe package: dotnet add package Brutor.AgentAuth.Spiffe"));
        Assert.Contains("dotnet add package Brutor.AgentAuth.Spiffe", e.Message, StringComparison.Ordinal);
    }

    // --- the exchange and the headers --------------------------------------------------------------

    [Fact]
    public async Task No_exchange_by_default_for_a_direct_source()
    {
        var subject = Write(600);
        Assert.Equal(subject, await _world.Auth(new() { Source = "file", TokenFile = _file, GatewayUrl = _server.Url }).GetTokenAsync());
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task An_expired_subject_is_not_sent()
    {
        File.WriteAllText(_file, Fixtures.Jwt(new { sub = "w", exp = _world.Now - 5 }));
        Assert.Contains("expired", (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth(exchange: true).GetTokenAsync())).Message, StringComparison.Ordinal);
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task Unreadable_and_unreachable_exchanges_are_errors()
    {
        Write(600);
        _server.Text("POST", ExchangePath, 502, "<html>bad gateway</html>");
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth(exchange: true).GetTokenAsync());
        Assert.Equal(502, e.Status);
        Assert.Null(e.BrutorCode);
        var unreachable = _world.Auth(new() { Source = "file", TokenFile = _file, GatewayUrl = "http://127.0.0.1:9", Exchange = true, Timeout = TimeSpan.FromSeconds(1) });
        Assert.Contains("unreachable", (await Assert.ThrowsAsync<WorkloadTokenException>(() => unreachable.GetTokenAsync())).Message, StringComparison.Ordinal);
        _server.Route("POST", ExchangePath, async _ =>
        {
            await Task.Delay(5000);
            return Reply.Text(200, "late");
        });
        var slow = _world.Auth(new() { Source = "file", TokenFile = _file, GatewayUrl = _server.Url, Exchange = true, Timeout = TimeSpan.FromMilliseconds(300) });
        Assert.Contains("unreachable (timeout)", (await Assert.ThrowsAsync<WorkloadTokenException>(() => slow.GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("something else", "the token exchange refused the request: HTTP 400 invalid_request, request_invalid")]
    [InlineData("request_invalid: name the group in X-Resource-Group.", "the token exchange refused the request: HTTP 400 invalid_request, request_invalid (name the group in X-Resource-Group.)")]
    public async Task A_refusal_keeps_its_sentence_only_when_it_is_the_gateways(string description, string message)
    {
        Write(600);
        _server.Json("POST", ExchangePath, 400, new { error = "invalid_request", error_description = description, brutor_code = "request_invalid" });
        Assert.Equal(message, (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth(exchange: true).GetTokenAsync())).Message);
    }

    [Fact]
    public async Task A_description_that_repeats_the_subject_token_is_left_out()
    {
        var subject = Write(600);
        _server.Json("POST", ExchangePath, 401, new { error = "invalid_grant", error_description = $"subject_token_invalid: {subject}", brutor_code = "subject_token_invalid" });
        Assert.Equal("the token exchange refused the request: HTTP 401 invalid_grant, subject_token_invalid", (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth(exchange: true).GetTokenAsync())).Message);
    }

    [Fact]
    public async Task An_exchange_answer_without_a_token_or_already_expired_is_refused()
    {
        Write(600);
        _server.Json("POST", ExchangePath, 200, new { token_type = "Bearer" });
        Assert.Contains("without an access_token", (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth(exchange: true).GetTokenAsync())).Message, StringComparison.Ordinal);
        _server.Json("POST", ExchangePath, 200, new { access_token = Fixtures.Jwt(new { exp = _world.Now }) });
        Assert.Contains("issued token has expired", (await Assert.ThrowsAsync<WorkloadTokenException>(() => FileAuth(exchange: true).GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Headers_name_the_tenant_and_the_group()
    {
        var token = Write(600);
        _world.Env["BRUTOR_WORKLOAD_TOKEN_FILE"] = _file;
        _world.Env["BRUTOR_TENANT_ID"] = "default";
        _world.Env["BRUTOR_RESOURCE_GROUP"] = "rg-loans";
        var headers = await _world.Auth().GetHeadersAsync();
        Assert.Equal($"Bearer {token}", headers["Authorization"]);
        Assert.Equal("default", headers["X-Tenant-ID"]);
        Assert.Equal("rg-loans", headers["X-Resource-Group"]);
        var other = await _world.Auth(new() { TenantId = "other", ResourceGroup = string.Empty }).GetHeadersAsync();
        Assert.Equal(new[] { "Authorization", "X-Tenant-ID" }, other.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task The_shared_token_keeps_one_instance_per_options()
    {
        try
        {
            var a = Path.Combine(_world.Dir, "a");
            File.WriteAllText(a, Fixtures.Jwt(new { sub = "a", exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600 }));
            var first = await WorkloadAuth.GetSharedTokenAsync(new WorkloadAuthOptions { Source = "file", TokenFile = a });
            File.WriteAllText(a, Fixtures.Jwt(new { sub = "a2", exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600 }));
            Assert.Equal(first, await WorkloadAuth.GetSharedTokenAsync(new WorkloadAuthOptions { Source = "file", TokenFile = a }));
        }
        finally
        {
            WorkloadAuth.ResetShared();
        }
    }

    // --- AWS ---------------------------------------------------------------------------------------

    [Theory]
    [InlineData(null, "sts.amazonaws.com")]
    [InlineData("eu-west-1", "sts.eu-west-1.amazonaws.com")]
    [InlineData("us-gov-west-1", "sts.us-gov-west-1.amazonaws.com")]
    [InlineData("cn-north-1", "sts.cn-north-1.amazonaws.com.cn")]
    [InlineData("cn-northwest-1", "sts.cn-northwest-1.amazonaws.com.cn")]
    public void The_sts_host_is_the_regions_partitions(string? region, string host) => Assert.Equal(host, Internal.Aws.StsHost(region, false));

    [Theory]
    [InlineData("us-east-1", "sts-fips.us-east-1.amazonaws.com")]
    [InlineData("us-west-2", "sts-fips.us-west-2.amazonaws.com")]
    [InlineData("us-gov-west-1", "sts.us-gov-west-1.amazonaws.com")]
    [InlineData("us-gov-east-1", "sts.us-gov-east-1.amazonaws.com")]
    public void Fips_signs_for_the_regions_fips_endpoint(string region, string host) => Assert.Equal(host, Internal.Aws.StsHost(region, true));

    [Theory]
    [InlineData(null, "needs AWS_REGION")]
    [InlineData("eu-west-1", "no FIPS STS endpoint in eu-west-1")]
    [InlineData("ca-central-1", "no FIPS STS endpoint in ca-central-1")]
    [InlineData("cn-north-1", "no FIPS STS endpoint in cn-north-1")]
    public void Fips_is_refused_where_aws_has_none(string? region, string why) =>
        Assert.Contains(why, Assert.Throws<WorkloadTokenException>(() => Internal.Aws.StsHost(region, true)).Message, StringComparison.Ordinal);

    [Fact]
    public void Fips_comes_from_its_variable_and_is_refused_at_construction()
    {
        var common = new WorkloadAuthOptions { Source = "aws", GatewayUrl = "http://127.0.0.1:9", AwsServerId = "brutor:default:1" };
        _world.Env["BRUTOR_AWS_STS_FIPS_ENABLED"] = "true";
        _world.Env["AWS_REGION"] = "us-east-1";
        Assert.True(_world.Auth(common).AwsStsFips);
        _world.Env["AWS_REGION"] = "eu-west-1";
        Assert.Contains("eu-west-1", Assert.Throws<WorkloadTokenException>(() => _world.Auth(common)).Message, StringComparison.Ordinal);
        _world.Env["BRUTOR_AWS_STS_FIPS_ENABLED"] = "yes";
        Assert.Contains("BRUTOR_AWS_STS_FIPS_ENABLED must be true or false", Assert.Throws<WorkloadTokenException>(() => _world.Auth(common)).Message, StringComparison.Ordinal);
        _world.Env.Remove("BRUTOR_AWS_STS_FIPS_ENABLED");
        Assert.False(_world.Auth(common).AwsStsFips);
        _world.Env["AWS_REGION"] = "us-gov-west-1";
        Assert.True(_world.Auth(common with { AwsStsFips = true }).AwsStsFips);
    }
}
