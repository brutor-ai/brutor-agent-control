// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Threading.Tasks;
using Brutor.AgentAuth.Aws;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>CreateHandler: every request to the gateway signed, the one nonce retry, bodies, redirects.</summary>
public sealed class HandlerTests : IAsyncLifetime
{
    private const string Public = "https://gw.example.com";
    private readonly World _world = new();
    private FakeServer _server = null!;
    private FakeGateway _gateway = null!;
    private WorkloadAuth _auth = null!;
    private HttpClient _client = null!;

    public async ValueTask InitializeAsync()
    {
        _server = await FakeServer.StartAsync();
        _gateway = new FakeGateway(_server, _world);
        _auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = _server.Url, PublicUrl = Public });
        _client = new HttpClient(_auth.CreateHandler());
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        _world.Dispose();
        await _server.DisposeAsync();
    }

    private string Chat => _server.Url + "/v1/chat/completions";

    [Fact]
    public async Task Signs_retries_once_on_use_dpop_nonce_then_reuses_the_nonce()
    {
        using var first = await _client.PostAsync(Chat, new StringContent("{\"model\": \"m\"}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Contains("{\\u0022model\\u0022: \\u0022m\\u0022}", await first.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(2, _server.To("/v1/chat/completions").Count);
        using var second = await _client.PostAsync(Chat, new StringContent("{}"));
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(3, _server.To("/v1/chat/completions").Count);
        var last = _server.To("/v1/chat/completions")[2];
        var proof = Fixtures.Decode(last.Header("DPoP")!).Payload;
        Assert.Equal(FakeGateway.Ath(last.Header("Authorization")!["DPoP ".Length..]), proof.GetProperty("ath").GetString());
        Assert.Equal(Public + "/v1/chat/completions", proof.GetProperty("htu").GetString());
    }

    [Fact]
    public async Task A_second_challenge_raises_and_sends_no_third_request()
    {
        _gateway.RotateEveryAnswer["resource"] = true;
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => _client.PostAsync(Chat, new StringContent("{}")));
        Assert.Equal("use_dpop_nonce", e.Error);
        Assert.Equal("dpop_nonce_stale", e.BrutorCode);
        Assert.Equal(401, e.Status);
        Assert.Contains("twice in a row", e.Message, StringComparison.Ordinal);
        Assert.Equal(2, _server.To("/v1/chat/completions").Count);
    }

    [Fact]
    public async Task Other_refusals_are_returned_not_retried()
    {
        _server.Route("GET", "/v1/proxy/llm/models", _ => Reply.Json(401, new { }, new() { ["WWW-Authenticate"] = "DPoP error=\"invalid_dpop_proof\", error_description=\"dpop_htu\"", ["DPoP-Nonce"] = "n1.kept" }));
        using var response = await _client.GetAsync(_server.Url + "/v1/proxy/llm/models");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(_server.To("/v1/proxy/llm/models"));
    }

    [Fact]
    public async Task A_stream_body_is_not_sent_twice_the_nonce_is_kept_and_the_next_send_succeeds()
    {
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => _client.PostAsync(_server.Url + "/v1/upload", new StreamContent(new NonSeekable("chunk-1,chunk-2"u8.ToArray()))));
        Assert.Contains("is a stream, which cannot be sent twice", e.Message, StringComparison.Ordinal);
        Assert.Single(_server.To("/v1/upload"));
        using var again = await _client.PostAsync(_server.Url + "/v1/upload", new StreamContent(new NonSeekable("chunk-1,chunk-2"u8.ToArray())));
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Contains("chunk-1,chunk-2", await again.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    public static TheoryData<string> Bodies => new("string", "bytes", "form", "json", "multipart");

    [Theory]
    [MemberData(nameof(Bodies))]
    public async Task A_body_in_memory_is_sent_again_byte_for_byte(string kind)
    {
        HttpContent content = kind switch
        {
            "string" => new StringContent("plain text"),
            "bytes" => new ByteArrayContent("bytes"u8.ToArray()),
            "form" => new FormUrlEncodedContent([new("a", "1"), new("b", "two")]),
            "json" => JsonContent.Create(new { model = "m" }),
            _ => new MultipartFormDataContent("boundary") { { new StringContent("value"), "field" } },
        };
        using var response = await _client.PostAsync(_server.Url + "/v1/upload", content);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var sent = _server.To("/v1/upload");
        Assert.Equal(2, sent.Count);
        Assert.Equal(sent[0].Body, sent[1].Body);
        Assert.Equal(sent[0].Header("Content-Type"), sent[1].Header("Content-Type"));
    }

    [Fact]
    public async Task The_caller_cannot_replace_the_credential_headers()
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, Chat) { Content = new StringContent("{}") };
        msg.Headers.TryAddWithoutValidation("Authorization", "Bearer stolen");
        msg.Headers.TryAddWithoutValidation("DPoP", "forged");
        msg.Headers.TryAddWithoutValidation("X-Custom", "1");
        using var response = await _client.SendAsync(msg);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        foreach (var r in _server.To("/v1/chat/completions"))
        {
            Assert.StartsWith("DPoP ", Assert.Single(r.HeaderAll("Authorization")), StringComparison.Ordinal);
            Assert.Single(r.HeaderAll("DPoP"));
            Assert.Equal("1", r.Header("X-Custom"));
        }
    }

    [Fact]
    public async Task Requests_off_the_gateway_and_the_exchange_are_refused_and_nothing_is_sent()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _client.GetAsync("https://elsewhere.example.com/v1/x"));
        await Assert.ThrowsAsync<ArgumentException>(() => _client.GetAsync(_server.Url.Replace("127.0.0.1", "localhost", StringComparison.Ordinal) + "/v1/x"));
        await Assert.ThrowsAsync<ArgumentException>(() => _client.PostAsync(_server.Url + FakeGateway.ExchangePath, null));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task A_redirect_is_returned_never_followed_with_the_credentials()
    {
        await (await _client.PostAsync(Chat, new StringContent("{}"))).Content.ReadAsStringAsync();
        _server.Route("GET", "/v1/proxy/llm/models", _ => new Reply(307, new() { ["Location"] = "https://elsewhere.example.com/steal", ["DPoP-Nonce"] = "n1.r" }));
        using var response = await _client.GetAsync(_server.Url + "/v1/proxy/llm/models");
        Assert.Equal(HttpStatusCode.TemporaryRedirect, response.StatusCode);
        Assert.Equal("https://elsewhere.example.com/steal", response.Headers.Location?.ToString());
    }

    [Fact]
    public async Task A_bearer_handler_sends_the_bearer_token_the_tenant_and_the_group_and_stays_on_the_gateway()
    {
        var file = Path.Combine(_world.Dir, "bearer");
        var token = Fixtures.Jwt(new { sub = "w", exp = _world.Now + 600 });
        File.WriteAllText(file, token);
        _server.Json("GET", "/base/v1/models", 200, new { ok = true });
        var bearer = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, TenantId = "default", ResourceGroup = "rg-loans", GatewayUrl = _server.Url + "/base" });
        using var client = new HttpClient(bearer.CreateHandler());
        using var response = await client.GetAsync(_server.Url + "/base/v1/models");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var sent = _server.To("/base/v1/models")[0];
        Assert.Equal($"Bearer {token}", sent.Header("Authorization"));
        Assert.Equal("default", sent.Header("X-Tenant-ID"));
        Assert.Equal("rg-loans", sent.Header("X-Resource-Group"));
        Assert.Null(sent.Header("DPoP"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetAsync(_server.Url + "/other/v1/models"));
    }

    [Fact]
    public async Task A_disposed_instance_refuses_to_sign()
    {
        _auth.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => _client.GetAsync(Chat));
    }

    private sealed class NonSeekable(byte[] data) : MemoryStream(data)
    {
        public override bool CanSeek => false;

        public override long Seek(long offset, SeekOrigin loc) => throw new NotSupportedException();

        public override long Position
        {
            get => base.Position;
            set => throw new NotSupportedException();
        }

        public override long Length => throw new NotSupportedException();
    }
}

/// <summary>No token, proof, private key or AWS credential ever reaches an event, a ToString or an exception.</summary>
[Collection("aws")]
public sealed class SecrecyTests : IAsyncLifetime
{
    private const string ExchangePath = "/v1/auth/token";
    private const string SubjectMarker = "MARKERSUBJECTq7Zx";
    private const string IssuedMarker = "MARKERISSUEDk3Vw";
    private const string AwsSecretMarker = "marker-aws-signing-value";
    private const string AwsSessionMarker = "marker-aws-session-value";
    private readonly World _world = new();
    private readonly LogCapture _log = new();
    private FakeServer _server = null!;

    public async ValueTask InitializeAsync() => _server = await FakeServer.StartAsync();

    public async ValueTask DisposeAsync()
    {
        AwsRequestSigner.CredentialsOverride = null;
        _log.Dispose();
        _world.Dispose();
        await _server.DisposeAsync();
    }

    private string Everything(params object?[] more) => string.Join("\n", _log.Lines.Select(l => l.Message).Concat(more.Select(m => m?.ToString() ?? string.Empty)));

    private static void AssertClean(string text, params string[] secrets)
    {
        foreach (var marker in new[] { SubjectMarker, IssuedMarker, AwsSecretMarker, AwsSessionMarker })
        {
            Assert.DoesNotContain(marker, text, StringComparison.Ordinal);
        }

        foreach (var secret in secrets)
        {
            Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
            if (secret.Contains('.', StringComparison.Ordinal))
            {
                Assert.DoesNotContain(secret.Split('.')[1], text, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public async Task Success_and_refresh_log_no_token_and_the_instance_shows_none()
    {
        var file = Path.Combine(_world.Dir, "token");
        var subject = Fixtures.Jwt(new { sub = "w", exp = _world.Now + 600, m = SubjectMarker });
        var issued = Fixtures.Jwt(new { sub = "agent-1", exp = _world.Now + 900, m = IssuedMarker });
        File.WriteAllText(file, subject);
        _server.Route("POST", ExchangePath, FakeServer.ExchangeReply(issued));
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, Exchange = true, GatewayUrl = _server.Url });
        Assert.Equal(issued, await auth.GetTokenAsync());
        _world.Advance(500);
        await auth.GetTokenAsync();
        Assert.NotEmpty(_log.Lines);
        AssertClean(Everything(auth), subject, issued);
        Assert.Contains("subject=agent-1", auth.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Failures_log_and_throw_no_token()
    {
        var file = Path.Combine(_world.Dir, "token");
        var subject = Fixtures.Jwt(new { sub = "w", exp = _world.Now + 600, m = SubjectMarker });
        File.WriteAllText(file, subject);
        _server.Json("POST", ExchangePath, 401, new { error = "invalid_grant", error_description = $"subject_token_invalid: {subject}", brutor_code = "subject_token_invalid" });
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, Exchange = true, GatewayUrl = _server.Url });
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync());
        Assert.Null(e.InnerException);
        AssertClean(Everything(e, e.Message, e.StackTrace), subject);
    }

    [Fact]
    public async Task Aws_logs_no_signed_request_or_credential()
    {
        var credentials = new Amazon.Runtime.ImmutableCredentials("AKIDFAKEFORTESTS", AwsSecretMarker, AwsSessionMarker);
        AwsRequestSigner.CredentialsOverride = _ => Task.FromResult(credentials);
        _server.Json("POST", ExchangePath, 403, new { error = "access_denied", error_description = "aws_identity_unknown: no.", brutor_code = "aws_identity_unknown" });
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "aws", GatewayUrl = _server.Url, AwsServerId = "brutor:default:1", AwsRegion = "eu-west-1" });
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync());
        Assert.Equal("aws_identity_unknown", e.BrutorCode);
        var subjectToken = _server.To(ExchangePath)[0].Form()["subject_token"];
        Assert.NotEmpty(subjectToken);
        AssertClean(Everything(e, auth), subjectToken);
    }

    [Fact]
    public async Task A_chain_without_credentials_or_one_that_fails_is_named_without_its_detail()
    {
        // The AWS SDK's chain throws AmazonClientException when it finds no credentials.
        AwsRequestSigner.CredentialsOverride = _ => throw new Amazon.Runtime.AmazonClientException($"Failed to resolve AWS credentials: {AwsSecretMarker}");
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "aws", GatewayUrl = "http://127.0.0.1:9", AwsServerId = "brutor:default:1" });
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync());
        Assert.Equal("no AWS credentials found in the AWS SDK's default credential chain", e.Message);
        AwsRequestSigner.CredentialsOverride = _ => throw new InvalidOperationException(AwsSecretMarker);
        e = await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync());
        Assert.Equal("AWS credentials could not be loaded (InvalidOperationException)", e.Message);
        AssertClean(Everything(e));
    }

    [Fact]
    public async Task Dpop_logs_and_shows_no_key_token_or_proof()
    {
        _ = new FakeGateway(_server, _world);
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Dpop = true, GatewayUrl = _server.Url, PublicUrl = "https://gw.example.com" });
        var token = await auth.GetTokenAsync();
        var headers = await auth.GetHeadersAsync(HttpMethod.Post, new Uri(_server.Url + "/v1/chat/completions"));
        using var client = new HttpClient(auth.CreateHandler());
        using var response = await client.PostAsync(_server.Url + "/v1/chat/completions", new StringContent("{}"));
        AssertClean(Everything(auth, auth.ProverForTests), token, headers["DPoP"]);
    }

    [Fact]
    public void The_exception_carries_its_code_and_never_more()
    {
        var e = new WorkloadTokenException("the token exchange refused the request", "subject_token_invalid", "invalid_grant", 401);
        Assert.Equal(("subject_token_invalid", "invalid_grant", (int?)401), (e.BrutorCode, e.Error, e.Status));
        Assert.Null(e.InnerException);
    }
}
