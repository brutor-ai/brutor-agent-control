// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Brutor.AgentAuth.Internal;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>
/// The gateway's DPoP proof cases (every proof_shape and nonce_dialogue row, the thumbprint and htu
/// vectors), then DPoP end to end against the fake gateway: binding, nonces, the key pair, refusals.
/// </summary>
public sealed class DpopTests : IAsyncLifetime
{
    private const string Public = "https://gw.example.com";
    private const string ExchangePath = FakeGateway.ExchangePath;
    private static readonly JsonElement Cases = Fixtures.Load("dpop_proof_cases.json");
    private static readonly JsonElement[] Sdk = Cases.GetProperty("sdk_cases").EnumerateArray().ToArray();
    private readonly World _world = new();
    private FakeServer _server = null!;
    private FakeGateway _gateway = null!;

    public static TheoryData<string> Shapes => new(Sdk.Where(c => c.GetProperty("kind").GetString() == "proof_shape").Select(c => c.GetProperty("name").GetString()!));

    public static TheoryData<string> Dialogues => new(Sdk.Where(c => c.GetProperty("kind").GetString() == "nonce_dialogue").Select(c => c.GetProperty("name").GetString()!));

    public static TheoryData<string> Keys => new(Cases.GetProperty("keys").EnumerateObject().Select(p => p.Name));

    public static TheoryData<int> ThumbprintCases => new(Enumerable.Range(0, Cases.GetProperty("thumbprint_cases").GetArrayLength()));

    public static TheoryData<int> HtuCases => new(Enumerable.Range(0, Cases.GetProperty("htu_cases").GetArrayLength()));

    public async ValueTask InitializeAsync()
    {
        _server = await FakeServer.StartAsync();
        _gateway = new FakeGateway(_server, _world);
    }

    public async ValueTask DisposeAsync()
    {
        _world.Dispose();
        await _server.DisposeAsync();
    }

    private static JsonElement SdkCase(string name) => Sdk.First(c => c.GetProperty("name").GetString() == name);

    private WorkloadAuth DpopAuth(string? tenant = null, string? group = null) =>
        _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = _server.Url, PublicUrl = Public, TenantId = tenant, ResourceGroup = group });

    private static string Origin(string url) => url[..(url.IndexOf('/', url.IndexOf("//", StringComparison.Ordinal) + 2) is var i and > 0 ? i : url.Length)];

    private static JsonElement Claims(string token) => Fixtures.Decode(token).Payload;

    // --- the fixture ------------------------------------------------------------------------------

    [Fact]
    public void The_fixture_is_the_schema_this_helper_reads()
    {
        Assert.Equal("brutor/dpop-proof-cases/1", Cases.GetProperty("schema").GetString());
        Assert.Equal(8, Shapes.Count);
        Assert.Equal(4, Dialogues.Count);
        Assert.Equal(new[] { "nonce_dialogue", "proof_shape" }, Sdk.Select(c => c.GetProperty("kind").GetString()).Distinct().Order(StringComparer.Ordinal));
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void The_thumbprint_of_each_fixture_key(string name)
    {
        var key = Cases.GetProperty("keys").GetProperty(name);
        Assert.Equal(key.GetProperty("thumbprint_input").GetString(), Thumbprints.Input(key.GetProperty("jwk")));
        Assert.Equal(key.GetProperty("jkt").GetString(), Thumbprints.Compute(key.GetProperty("jwk")));
    }

    [Theory]
    [MemberData(nameof(ThumbprintCases))]
    public void Thumbprint_vectors(int index)
    {
        var c = Cases.GetProperty("thumbprint_cases")[index];
        Assert.Equal(c.GetProperty("jkt").GetString(), Thumbprints.Compute(c.GetProperty("jwk")));
    }

    [Theory]
    [InlineData("{\"kty\":\"RSA\",\"n\":\"x\",\"e\":\"AQAB\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"a\"}")]
    [InlineData("{}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":1,\"y\":\"b\"}")]
    public void A_key_the_thumbprint_does_not_know_is_refused(string jwk) =>
        Assert.Contains("thumbprint", Assert.Throws<ArgumentException>(() => Thumbprints.Compute(JsonDocument.Parse(jwk).RootElement)).Message, StringComparison.Ordinal);

    [Fact]
    public void The_helpers_key_thumbprint_is_rfc_7638()
    {
        using var key = DpopKey.Generate();
        var jwk = JsonDocument.Parse(key.JwkJson).RootElement;
        Assert.Equal(FakeGateway.Jkt(jwk), key.Jkt);
        Assert.Equal(new[] { "crv", "kty", "x", "y" }, jwk.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    [Theory]
    [MemberData(nameof(HtuCases))]
    public void Htu_normaliser_vectors(int index)
    {
        var c = Cases.GetProperty("htu_cases")[index];
        var input = c.GetProperty("input").GetString()!;
        if (c.TryGetProperty("normalised", out var normalised))
        {
            Assert.Equal(normalised.GetString(), Urls.NormaliseHtu(input));
            Assert.Equal(normalised.GetString(), Urls.NormaliseHtu(normalised.GetString()!));
        }
        else
        {
            Assert.Equal(c.GetProperty("error").GetString(), Assert.Throws<HtuException>(() => Urls.NormaliseHtu(input)).Code);
        }
    }

    [Theory]
    [MemberData(nameof(Shapes))]
    public void Proof_shape(string name)
    {
        var c = SdkCase(name);
        var url = c.GetProperty("url").GetString()!;
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = Origin(url), PublicUrl = c.GetProperty("public_url").GetString() });
        var prover = auth.ProverForTests!;
        if (c.GetProperty("cached_nonce").ValueKind != JsonValueKind.Null)
        {
            var nonceUrl = Origin(url) + (c.GetProperty("audience").GetString() == "token" ? ExchangePath : "/v1/x");
            Assert.False(auth.Observe(new Uri(nonceUrl), 200, [new("DPoP-Nonce", [c.GetProperty("cached_nonce").GetString()!])]));
        }

        Assert.Equal(c.GetProperty("audience").GetString(), prover.Audience(url));
        var accessToken = c.GetProperty("access_token").ValueKind == JsonValueKind.Null ? null : c.GetProperty("access_token").GetString();
        var e = c.GetProperty("expect");
        var jtis = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < 3; i++)
        {
            var (header, payload) = FakeGateway.Verify(prover.Proof(c.GetProperty("method").GetString()!, url, accessToken));
            var eh = e.GetProperty("header");
            var ep = e.GetProperty("payload");
            Assert.Equal(eh.GetProperty("typ").GetString(), header.GetProperty("typ").GetString());
            Assert.Equal(eh.GetProperty("alg").GetString(), header.GetProperty("alg").GetString());
            Assert.Equal(eh.GetProperty("members").EnumerateArray().Select(m => m.GetString()), header.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            Assert.Equal(eh.GetProperty("jwk_members").EnumerateArray().Select(m => m.GetString()), header.GetProperty("jwk").EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            Assert.Equal(ep.GetProperty("members").EnumerateArray().Select(m => m.GetString()), payload.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            foreach (var member in new[] { "htm", "htu", "ath", "nonce" })
            {
                if (ep.TryGetProperty(member, out var expected))
                {
                    Assert.Equal(expected.GetString(), payload.GetProperty(member).GetString());
                }
            }

            Assert.Equal(JsonValueKind.Number, payload.GetProperty("iat").ValueKind);
            Assert.Equal(_world.Now, payload.GetProperty("iat").GetInt64());
            var jti = payload.GetProperty("jti").GetString()!;
            Assert.InRange(jti.Length, e.GetProperty("jti").GetProperty("min_chars").GetInt32(), e.GetProperty("jti").GetProperty("max_chars").GetInt32());
            jtis.Add(jti);
        }

        Assert.Equal(3, jtis.Count);
    }

    [Fact]
    public void A_thousand_proofs_never_repeat_a_jti()
    {
        var prover = DpopAuth().ProverForTests!;
        var seen = Enumerable.Range(0, 1000).Select(_ => Fixtures.Decode(prover.Proof("POST", _server.Url + "/v1/chat/completions", "t")).Payload.GetProperty("jti").GetString()).ToHashSet();
        Assert.Equal(1000, seen.Count);
    }

    // --- the nonce dialogue ------------------------------------------------------------------------

    private sealed class Script(JsonElement[] answers, World world)
    {
        private readonly Queue<JsonElement> _answers = new(answers);

        internal List<(JsonElement Payload, JsonElement Jwk, byte[] Body)> Proofs { get; } = [];

        internal int Calls { get; private set; }

        internal Reply Route(Recorded r)
        {
            Calls++;
            var (header, payload) = FakeGateway.Verify(r.HeaderAll("DPoP")[0]);
            Proofs.Add((payload, header.GetProperty("jwk"), r.Body));
            if (!_answers.TryDequeue(out var answer))
            {
                return Reply.Json(500, new { error = "no more answers: the helper sent a request too many" });
            }

            object body = JsonSerializer.Deserialize<JsonElement>(answer.GetProperty("body").GetRawText());
            if (answer.GetProperty("status").GetInt32() == 200 && r.Path == ExchangePath)
            {
                body = new { access_token = Fixtures.JwtRaw(System.Text.Json.Nodes.JsonNode.Parse($"{{\"sub\":\"agent-1\",\"exp\":{world.Now + 900},\"cnf\":{{\"jkt\":\"{FakeGateway.Jkt(header.GetProperty("jwk"))}\"}}}}")!), issued_token_type = "urn:ietf:params:oauth:token-type:access_token", token_type = "DPoP", expires_in = 900 };
            }

            var headers = answer.GetProperty("headers").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
            return Reply.Json(answer.GetProperty("status").GetInt32(), body, headers);
        }
    }

    private Reply BoundExchange(Recorded r)
    {
        var (header, _) = FakeGateway.Verify(r.HeaderAll("DPoP")[0]);
        var token = Fixtures.JwtRaw(System.Text.Json.Nodes.JsonNode.Parse($"{{\"sub\":\"agent-1\",\"exp\":{_world.Now + 900},\"cnf\":{{\"jkt\":\"{FakeGateway.Jkt(header.GetProperty("jwk"))}\"}}}}")!);
        return Reply.Json(200, new { access_token = token, token_type = "DPoP", expires_in = 900 });
    }

    [Theory]
    [MemberData(nameof(Dialogues))]
    public async Task Nonce_dialogue(string name)
    {
        var c = SdkCase(name);
        var request = c.GetProperty("request");
        var path = new Uri(request.GetProperty("url").GetString()!).AbsolutePath;
        var method = request.GetProperty("method").GetString()!;
        var script = new Script(c.GetProperty("answers").EnumerateArray().ToArray(), _world);
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = _server.Url });
        var viaExchange = path == ExchangePath;
        if (!viaExchange)
        {
            _server.Route("POST", ExchangePath, BoundExchange);
            await auth.GetTokenAsync();
        }

        foreach (var entry in c.GetProperty("cached_nonces").EnumerateArray())
        {
            if (entry.GetProperty("nonce").ValueKind != JsonValueKind.Null)
            {
                var seedPath = entry.GetProperty("audience").GetString() == "token" ? ExchangePath : "/v1/seed";
                auth.Observe(new Uri(_server.Url + seedPath), 200, [new("DPoP-Nonce", [entry.GetProperty("nonce").GetString()!])]);
            }
        }

        _server.Route(method, path, script.Route);
        async Task<int> Send()
        {
            if (viaExchange)
            {
                await auth.GetTokenAsync();
                return 200;
            }

            using var client = new HttpClient(auth.CreateHandler());
            using var msg = new HttpRequestMessage(new HttpMethod(method), _server.Url + path);
            if (method is not ("GET" or "HEAD"))
            {
                msg.Content = new StringContent("{\"model\": \"m\"}", Encoding.UTF8, "application/json");
            }

            using var response = await client.SendAsync(msg);
            return (int)response.StatusCode;
        }

        var e = c.GetProperty("expect");
        if (e.GetProperty("error").ValueKind == JsonValueKind.Null)
        {
            Assert.Equal(200, await Send());
        }
        else
        {
            var err = await Assert.ThrowsAsync<WorkloadTokenException>(Send);
            var expected = e.GetProperty("error");
            Assert.Equal("WorkloadTokenError", expected.GetProperty("type").GetString()); // WorkloadTokenException here
            Assert.Equal(expected.GetProperty("code").GetString(), err.Error);
            Assert.Equal(expected.GetProperty("reason").GetString(), err.BrutorCode);
            foreach (var proof in script.Proofs)
            {
                Assert.DoesNotContain(proof.Payload.GetRawText(), err.Message, StringComparison.Ordinal);
            }
        }

        Assert.Equal(e.GetProperty("requests").GetInt32(), script.Calls);
        Assert.Equal(
            e.GetProperty("proof_nonces").EnumerateArray().Select(n => n.ValueKind == JsonValueKind.Null ? null : n.GetString()),
            script.Proofs.Select(p => p.Payload.TryGetProperty("nonce", out var n) ? n.GetString() : null));
        if (e.GetProperty("new_jti_on_retry").ValueKind == JsonValueKind.True)
        {
            Assert.NotEqual(script.Proofs[0].Payload.GetProperty("jti").GetString(), script.Proofs[1].Payload.GetProperty("jti").GetString());
            Assert.Equal(script.Proofs[0].Jwk.GetRawText(), script.Proofs[1].Jwk.GetRawText());
            Assert.Equal(script.Proofs[0].Body, script.Proofs[1].Body);
        }

        var prover = auth.ProverForTests!;
        var after = e.GetProperty("cached_nonces_after").EnumerateArray().ToArray();
        Assert.Equal(after[0].GetProperty("nonce").ValueKind == JsonValueKind.Null ? null : after[0].GetProperty("nonce").GetString(), prover.CachedNonce(_server.Url + ExchangePath));
        Assert.Equal(after[1].GetProperty("nonce").ValueKind == JsonValueKind.Null ? null : after[1].GetProperty("nonce").GetString(), prover.CachedNonce(_server.Url + "/v1/seed"));
    }

    [Fact]
    public void The_dialogue_rows_cover_the_three_rules()
    {
        var names = string.Join(" ", Sdk.Where(c => c.GetProperty("kind").GetString() == "nonce_dialogue").Select(c => c.GetProperty("name").GetString()));
        Assert.Contains("400 use_dpop_nonce", names, StringComparison.Ordinal);
        Assert.Contains("401 use_dpop_nonce", names, StringComparison.Ordinal);
        Assert.Contains("second use_dpop_nonce", names, StringComparison.Ordinal);
        Assert.Contains("replaces the cached nonce of its audience only", names, StringComparison.Ordinal);
    }

    // --- construction ------------------------------------------------------------------------------

    [Fact]
    public void Dpop_implies_the_exchange()
    {
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = Public });
        Assert.True(auth.Exchange);
        Assert.True(auth.Dpop);
    }

    [Fact]
    public void Dpop_with_the_exchange_off_is_an_argument_error() =>
        Assert.Contains("Exchange", Assert.Throws<ArgumentException>(() => _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, Exchange = false })).Message, StringComparison.Ordinal);

    [Fact]
    public void Dpop_needs_the_gateway() =>
        Assert.Contains("BRUTOR_GATEWAY_URL", Assert.Throws<WorkloadTokenException>(() => _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true })).Message, StringComparison.Ordinal);

    [Fact]
    public void The_public_url_defaults_to_the_gateway_and_reads_its_variable()
    {
        var file = _world.TokenFile();
        Assert.Equal("http://core:8100", _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, Dpop = true, GatewayUrl = "http://core:8100/" }).PublicUrl);
        _world.Env["BRUTOR_GATEWAY_PUBLIC_URL"] = "https://GW.example.com:443/";
        Assert.Equal("https://gw.example.com", _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, Dpop = true, GatewayUrl = "http://core:8100" }).PublicUrl);
        Assert.Null(_world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file }).PublicUrl);
    }

    [Theory]
    [InlineData("https://gw.example.com/?a=1")]
    [InlineData("https://u:p@gw.example.com")]
    [InlineData("ftp://gw.example.com")]
    [InlineData("gw.example.com")]
    [InlineData("x")]
    public void A_public_url_that_cannot_be_an_htu_base_is_refused(string bad) =>
        Assert.Contains("PublicUrl", Assert.Throws<ArgumentException>(() => _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = Public, PublicUrl = bad })).Message, StringComparison.Ordinal);

    [Fact]
    public void A_public_url_without_dpop_is_an_argument_error() =>
        Assert.Throws<ArgumentException>(() => _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), PublicUrl = Public }));

    // --- the exchange ------------------------------------------------------------------------------

    [Fact]
    public async Task The_exchange_binds_the_token_after_one_nonce_round_trip()
    {
        var auth = DpopAuth();
        var token = await auth.GetTokenAsync();
        Assert.Equal(auth.DpopJkt, Claims(token).GetProperty("cnf").GetProperty("jkt").GetString());
        var sent = _server.To(ExchangePath);
        Assert.Equal(2, sent.Count);
        var first = Fixtures.Decode(sent[0].Header("DPoP")!).Payload;
        var second = Fixtures.Decode(sent[1].Header("DPoP")!).Payload;
        Assert.False(first.TryGetProperty("nonce", out _));
        Assert.Equal("n1.token-0", second.GetProperty("nonce").GetString());
        Assert.NotEqual(first.GetProperty("jti").GetString(), second.GetProperty("jti").GetString());
        Assert.Equal(Public + ExchangePath, second.GetProperty("htu").GetString());
        Assert.Equal("POST", second.GetProperty("htm").GetString());
        Assert.False(second.TryGetProperty("ath", out _));
        Assert.Null(sent[1].Header("Authorization"));
        _world.Advance(450);
        var again = await auth.GetTokenAsync();
        Assert.NotEqual(token, again);
        Assert.Equal(3, _server.To(ExchangePath).Count);
        Assert.Equal(auth.DpopJkt, Claims(again).GetProperty("cnf").GetProperty("jkt").GetString());
    }

    [Fact]
    public async Task An_unbound_answer_is_refused()
    {
        _gateway.TokenType = "Bearer";
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => DpopAuth().GetTokenAsync());
        Assert.Contains("token_type", e.Message, StringComparison.Ordinal);
        Assert.Equal(200, e.Status);
    }

    [Fact]
    public async Task A_token_bound_to_another_key_is_refused()
    {
        _gateway.Bind = false;
        Assert.Contains("cnf.jkt", (await Assert.ThrowsAsync<WorkloadTokenException>(() => DpopAuth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_token_bound_to_a_foreign_key_is_refused()
    {
        using var foreign = DpopKey.Generate();
        _server.Route("POST", ExchangePath, _ => Reply.Json(200, new { access_token = Fixtures.JwtRaw(System.Text.Json.Nodes.JsonNode.Parse($"{{\"exp\":{_world.Now + 900},\"cnf\":{{\"jkt\":\"{foreign.Jkt}\"}}}}")!), token_type = "DPoP" }, new() { ["DPoP-Nonce"] = "n1.x" }));
        Assert.Contains("cnf.jkt is not this key's thumbprint", (await Assert.ThrowsAsync<WorkloadTokenException>(() => DpopAuth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_token_type_is_case_insensitive()
    {
        _gateway.TokenType = "dpop";
        Assert.NotEmpty(await DpopAuth().GetTokenAsync());
    }

    [Fact]
    public async Task A_second_nonce_challenge_at_the_exchange_raises()
    {
        _gateway.RotateEveryAnswer["token"] = true;
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => DpopAuth().GetTokenAsync());
        Assert.Equal("use_dpop_nonce", e.Error);
        Assert.Equal("dpop_nonce_stale", e.BrutorCode);
        Assert.Equal(400, e.Status);
        Assert.Equal(2, _server.To(ExchangePath).Count);
    }

    [Fact]
    public async Task A_nonce_challenge_without_a_nonce_is_not_retried()
    {
        _server.Json("POST", ExchangePath, 400, new { error = "use_dpop_nonce", error_description = "use_dpop_nonce: dpop_nonce_missing: x", brutor_code = "dpop_nonce_missing" });
        Assert.Equal("dpop_nonce_missing", (await Assert.ThrowsAsync<WorkloadTokenException>(() => DpopAuth().GetTokenAsync())).BrutorCode);
        Assert.Single(_server.To(ExchangePath));
    }

    [Fact]
    public async Task An_invalid_proof_answer_is_not_retried()
    {
        _server.Json("POST", ExchangePath, 400, new { error = "invalid_dpop_proof", error_description = "dpop_htu: the proof's htu must be https://x/v1/auth/token", brutor_code = "dpop_htu" }, new() { ["DPoP-Nonce"] = "n1.a" });
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => DpopAuth().GetTokenAsync());
        Assert.Equal(("invalid_dpop_proof", "dpop_htu", (int?)400), (e.Error, e.BrutorCode, e.Status));
        Assert.Contains("https://x/v1/auth/token", e.Message, StringComparison.Ordinal);
        Assert.Single(_server.To(ExchangePath));
    }

    [Fact]
    public async Task An_exchange_answer_without_token_type_is_refused()
    {
        _server.Json("POST", ExchangePath, 200, new { access_token = Fixtures.Jwt(new { exp = _world.Now + 900 }) });
        Assert.Contains("token_type", (await Assert.ThrowsAsync<WorkloadTokenException>(() => DpopAuth().GetTokenAsync())).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_ath_member_is_ever_sent_to_the_exchange()
    {
        await DpopAuth().GetTokenAsync();
        Assert.All(_gateway.Proofs.Where(p => p.Audience == "token"), p => Assert.False(p.Payload.TryGetProperty("ath", out _)));
    }

    // --- resource requests -------------------------------------------------------------------------

    [Fact]
    public async Task Headers_carry_a_dpop_token_and_a_proof()
    {
        var auth = DpopAuth("default", "rg-loans");
        var headers = await auth.GetHeadersAsync(HttpMethod.Post, new Uri(_server.Url + "/v1/chat/completions?stream=false"));
        var token = await auth.GetTokenAsync();
        Assert.Equal(new[] { "Authorization", "DPoP", "X-Resource-Group", "X-Tenant-ID" }, headers.Keys.Order(StringComparer.Ordinal));
        Assert.Equal($"DPoP {token}", headers["Authorization"]);
        var (header, payload) = FakeGateway.Verify(headers["DPoP"]);
        Assert.Equal(auth.DpopJkt, FakeGateway.Jkt(header.GetProperty("jwk")));
        Assert.Equal(Public + "/v1/chat/completions", payload.GetProperty("htu").GetString());
        Assert.Equal("POST", payload.GetProperty("htm").GetString());
        Assert.Equal(FakeGateway.Ath(token), payload.GetProperty("ath").GetString());
        Assert.False(payload.TryGetProperty("nonce", out _));
    }

    [Fact]
    public async Task The_manual_flow_observe_then_retry_once()
    {
        var auth = DpopAuth();
        var uri = new Uri(_server.Url + "/v1/chat/completions");
        using var client = new HttpClient();
        var statuses = new List<int>();
        for (var attempt = 0; attempt < 2; attempt++)
        {
            using var msg = new HttpRequestMessage(HttpMethod.Post, uri) { Content = new StringContent("{}") };
            foreach (var (k, v) in await auth.GetHeadersAsync(HttpMethod.Post, uri))
            {
                msg.Headers.TryAddWithoutValidation(k, v);
            }

            using var response = await client.SendAsync(msg);
            statuses.Add((int)response.StatusCode);
            if (!auth.Observe(uri, (int)response.StatusCode, response.Headers, await response.Content.ReadAsByteArrayAsync()))
            {
                break;
            }
        }

        Assert.Equal(new[] { 401, 200 }, statuses);
        Assert.Equal(_gateway.Nonces["resource"], Fixtures.Decode(await auth.CreateDpopProofAsync(HttpMethod.Get, uri)).Payload.GetProperty("nonce").GetString());
    }

    [Fact]
    public async Task Dpop_headers_need_the_method_and_the_uri()
    {
        var auth = DpopAuth();
        await Assert.ThrowsAsync<ArgumentException>(() => auth.GetHeadersAsync());
        await Assert.ThrowsAsync<ArgumentException>(() => auth.GetHeadersAsync(HttpMethod.Get));
    }

    [Theory]
    [InlineData("https://elsewhere.example.com/v1/x")]
    [InlineData("localhost-instead")]
    public async Task A_uri_off_the_gateway_is_never_signed(string target)
    {
        var auth = DpopAuth();
        var uri = new Uri(target == "localhost-instead" ? _server.Url.Replace("127.0.0.1", "localhost", StringComparison.Ordinal) + "/v1/x" : target);
        Assert.Contains("gateway", (await Assert.ThrowsAsync<ArgumentException>(() => auth.GetHeadersAsync(HttpMethod.Get, uri))).Message, StringComparison.Ordinal);
        Assert.Contains("gateway", (await Assert.ThrowsAsync<ArgumentException>(() => auth.CreateDpopProofAsync(HttpMethod.Get, uri))).Message, StringComparison.Ordinal);
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task The_exchange_is_not_signed_for_callers() =>
        Assert.Contains("exchange", (await Assert.ThrowsAsync<ArgumentException>(() => DpopAuth().GetHeadersAsync(HttpMethod.Post, new Uri(_server.Url + ExchangePath)))).Message, StringComparison.Ordinal);

    [Fact]
    public void A_gateway_behind_a_path_prefix()
    {
        var prover = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = "https://proxy.example.com/brutor/" }).ProverForTests!;
        Assert.Equal("https://proxy.example.com/brutor/v1/models", Fixtures.Decode(prover.Proof("GET", "https://proxy.example.com/brutor/v1/models?x=1", "t")).Payload.GetProperty("htu").GetString());
        Assert.Equal("token", prover.Audience("https://proxy.example.com/brutor/v1/auth/token"));
        Assert.Equal("resource", prover.Audience("https://proxy.example.com/v1/auth/token"));
        Assert.Throws<ArgumentException>(() => prover.Proof("GET", "https://proxy.example.com/other/v1/models", "t"));
    }

    [Fact]
    public void An_empty_path_is_the_root()
    {
        var prover = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = "http://core:8100" }).ProverForTests!;
        Assert.Equal("http://core:8100/", Fixtures.Decode(prover.Proof("GET", "http://core:8100", "t")).Payload.GetProperty("htu").GetString());
    }

    [Fact]
    public async Task CreateDpopProof_signs_resource_requests_with_ath_and_the_exchange_without()
    {
        var auth = DpopAuth();
        var resource = Fixtures.Decode(await auth.CreateDpopProofAsync(HttpMethod.Delete, new Uri(_server.Url + "/v1/x#frag"))).Payload;
        Assert.Equal(FakeGateway.Ath(await auth.GetTokenAsync()), resource.GetProperty("ath").GetString());
        Assert.Equal(Public + "/v1/x", resource.GetProperty("htu").GetString());
        Assert.Equal("DELETE", resource.GetProperty("htm").GetString());
        var exchange = Fixtures.Decode(await auth.CreateDpopProofAsync(HttpMethod.Post, new Uri(_server.Url + ExchangePath))).Payload;
        Assert.False(exchange.TryGetProperty("ath", out _));
        Assert.Equal(_gateway.Nonces["token"], exchange.GetProperty("nonce").GetString());
    }

    // --- nonces ------------------------------------------------------------------------------------

    [Theory]
    [InlineData("n1.\"quoted\"")]
    [InlineData("n1 space")]
    [InlineData("n1\u007f")]
    [InlineData("é")]
    [InlineData("long")]
    public void A_nonce_outside_the_rfc_grammar_is_never_kept(string value)
    {
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = Public });
        auth.Observe(new Uri(Public + "/v1/x"), 200, [new("DPoP-Nonce", [value == "long" ? new string('x', 1025) : value])]);
        Assert.Null(auth.ProverForTests!.CachedNonce(Public + "/v1/x"));
    }

    [Fact]
    public void Nonces_are_kept_per_origin_and_audience()
    {
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = Public });
        var prover = auth.ProverForTests!;
        auth.Observe(new Uri(Public + "/v1/a"), 200, [new("dpop-nonce", ["n1.r"])]);
        auth.Observe(new Uri(Public + ExchangePath), 400, [new("DPoP-Nonce", ["n1.t"])]);
        Assert.Equal("n1.r", prover.CachedNonce("HTTPS://GW.EXAMPLE.COM:443/v1/b"));
        Assert.Equal("n1.t", prover.CachedNonce(Public + ExchangePath));
        Assert.Null(prover.CachedNonce("https://gw.example.com:8443/v1/b"));
    }

    [Theory]
    [InlineData("/v1/x", 401, "DPoP error=\"use_dpop_nonce\", error_description=\"dpop_nonce_stale\"", "", true)]
    [InlineData("/v1/x", 401, "Bearer realm=\"x\", DPoP algs=\"ES256\", error=\"use_dpop_nonce\"", "", true)]
    [InlineData("/v1/x", 401, "DPoP error=\"invalid_dpop_proof\", error_description=\"dpop_htu\"", "", false)]
    [InlineData("/v1/x", 401, "Bearer error=\"use_dpop_nonce\"", "", false)]
    [InlineData("/v1/x", 400, null, "{\"error\": \"use_dpop_nonce\"}", false)]
    [InlineData("/v1/x", 200, "DPoP error=\"use_dpop_nonce\"", "", false)]
    [InlineData(ExchangePath, 400, null, "{\"error\": \"use_dpop_nonce\", \"brutor_code\": \"dpop_nonce_missing\"}", true)]
    [InlineData(ExchangePath, 400, null, "{\"error\": \"invalid_dpop_proof\"}", false)]
    [InlineData(ExchangePath, 400, null, "not json", false)]
    [InlineData(ExchangePath, 400, null, null, false)]
    [InlineData(ExchangePath, 401, "DPoP error=\"use_dpop_nonce\"", "", false)]
    public void What_counts_as_a_nonce_challenge(string path, int status, string? www, string? body, bool expected)
    {
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = Public });
        var headers = www is null ? new List<KeyValuePair<string, IEnumerable<string>>>() : [new("WWW-Authenticate", [www])];
        Assert.Equal(expected, auth.Observe(new Uri(Public + path), status, headers, body is null ? null : Encoding.UTF8.GetBytes(body)));
    }

    [Fact]
    public async Task Observe_and_proofs_without_dpop_are_refused()
    {
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile() });
        Assert.Throws<InvalidOperationException>(() => auth.Observe(new Uri(Public), 200, []));
        await Assert.ThrowsAsync<InvalidOperationException>(() => auth.CreateDpopProofAsync(HttpMethod.Get, new Uri(Public)));
        Assert.Null(auth.DpopJkt);
    }

    [Theory]
    [InlineData("DPoP error=\"use_dpop_nonce\"", "dpop", "error=use_dpop_nonce")]
    [InlineData("DPoP error=use_dpop_nonce, algs=ES256", "dpop", "error=use_dpop_nonce;algs=ES256")]
    [InlineData("DPoP error_description=\"a \\\"quoted\\\" \\\\ value\"", "dpop", "error_description=a \"quoted\" \\ value")]
    [InlineData("Basic abc==, DPoP algs = \"ES256\"", "basic,dpop", "abc==;algs=ES256")]
    [InlineData("error=\"x\"", "", "")]
    [InlineData("Negotiate", "negotiate", "")]
    [InlineData("DPoP error=\"use_dpop_nonce\", error=\"other\"", "dpop", "error=use_dpop_nonce")]
    [InlineData("@@@ DPoP", "dpop", "")]
    [InlineData("DPoP error=\"unterminated", "dpop", "error=unterminated")]
    public void Www_authenticate_challenges(string value, string schemes, string parameters)
    {
        var parsed = Challenges.Parse(value);
        Assert.Equal(schemes, string.Join(",", parsed.Select(p => p.Scheme)));
        Assert.Equal(parameters, string.Join(";", parsed.SelectMany(p => p.Params.Select(kv => $"{kv.Key}={kv.Value}"))));
    }

    // --- the key pair ------------------------------------------------------------------------------

    [Fact]
    public async Task Invalidate_drops_the_token_and_the_key_pair()
    {
        var auth = DpopAuth();
        var token = await auth.GetTokenAsync();
        var key = auth.DpopJkt;
        auth.Invalidate();
        var again = await auth.GetTokenAsync();
        Assert.NotEqual(token, again);
        Assert.NotEqual(key, auth.DpopJkt);
        Assert.Equal(auth.DpopJkt, Claims(again).GetProperty("cnf").GetProperty("jkt").GetString());
    }

    [Fact]
    public async Task One_key_and_one_exchange_under_concurrent_use()
    {
        var auth = DpopAuth();
        var uri = new Uri(_server.Url + "/v1/chat/completions");
        var all = await Task.WhenAll(Enumerable.Range(0, 160).Select(_ => Task.Run(() => auth.GetHeadersAsync(HttpMethod.Post, uri))));
        Assert.Equal(2, _server.To(ExchangePath).Count);
        Assert.Equal(160, all.Select(h => Fixtures.Decode(h["DPoP"]).Payload.GetProperty("jti").GetString()).Distinct().Count());
        Assert.Single(all.Select(h => Fixtures.Decode(h["DPoP"]).Header.GetProperty("jwk").GetRawText()).Distinct());
    }

    [Fact]
    public void The_proof_signature_is_es256_raw_r_s()
    {
        using var key = DpopKey.Generate();
        var proof = key.Proof("GET", "https://gw.example.com/v1/x", 1, null, null);
        Assert.DoesNotContain("=", proof, StringComparison.Ordinal);
        Assert.Equal(64, Fixtures.B64UrlDecode(proof.Split('.')[2]).Length);
        FakeGateway.Verify(proof);
        Assert.Equal($"{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{key.JwkJson}}}", Encoding.UTF8.GetString(Fixtures.B64UrlDecode(proof.Split('.')[0])));
        Assert.Equal($"DpopKey(jkt={key.Jkt})", key.ToString());
        Assert.Throws<HtuException>(() => key.Proof("GET", "https://gw.example.com/v1/x?q", 1, null, null));
    }

    [Fact]
    public void The_prover_is_shown_without_its_key()
    {
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = "https://gw.example.com" });
        Assert.Equal("Prover(public_url=https://gw.example.com, jkt=none)", auth.ProverForTests!.ToString());
        var jkt = auth.DpopJkt;
        Assert.Equal($"Prover(public_url=https://gw.example.com, jkt={jkt})", auth.ProverForTests.ToString());
    }

    // --- the small parts ---------------------------------------------------------------------------

    [Theory]
    [InlineData("https://[::1/x")]
    [InlineData("https://[]/x")]
    [InlineData("https://[zz::1]/x")]
    [InlineData("https://[1.2.3.4]/x")]
    [InlineData("https://[::1]x/x")]
    [InlineData("https://gw.example.com:80a/x")]
    [InlineData("https://gw.example.com:99999/x")]
    [InlineData("https://gw.example.com:٣/x")]
    [InlineData("https://gw example.com/x")]
    [InlineData("https://gw.example.com/a b")]
    [InlineData("https://gw.example.com/a\0")]
    [InlineData("https://gw.example.com/é")]
    public void Urls_that_are_not_an_htu(string url)
    {
        var e = Assert.Throws<HtuException>(() => Urls.NormaliseHtu(url));
        Assert.Equal("unparseable", e.Code);
        Assert.Equal(url, e.Url);
    }

    [Theory]
    [InlineData("mailto:x@example.com")]
    [InlineData("https://")]
    [InlineData("/v1/x")]
    [InlineData("")]
    public void An_origin_needs_an_http_url_with_a_host(string url) =>
        Assert.Contains("host", Assert.Throws<ArgumentException>(() => Urls.Origin(url)).Message, StringComparison.Ordinal);

    [Fact]
    public void The_gateway_knows_its_urls()
    {
        var g = new GatewayUrls("https://GW.example.com:443/base/");
        Assert.Equal("https://gw.example.com", g.Origin);
        Assert.Equal("/", g.RelativePath("https://gw.example.com/base"));
        Assert.Equal("/v1/x", g.RelativePath("https://gw.example.com/base/v1/x?y#z"));
        Assert.True(g.IsExchange("https://gw.example.com/base/v1/auth/token"));
        Assert.False(g.IsExchange("https://gw.example.com/basement/v1/auth/token"));
        Assert.False(g.IsExchange("not a url"));
        Assert.Throws<ArgumentException>(() => g.RelativePath("not a url"));
    }
}
