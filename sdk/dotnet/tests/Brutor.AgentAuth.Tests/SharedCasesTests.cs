// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Amazon.Runtime;
using Brutor.AgentAuth.Aws;
using Brutor.AgentAuth.Internal;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>
/// The gateway's token exchange cases, the parts a client can run. The same file drives the
/// gateway's own tests, so the requests this helper builds and the requests the gateway accepts are
/// held together by one fixture: every AWS case marked sdk_produces is produced exactly; every AWS
/// case's subject_token is the helper's encoding of its request; the exchange form is an accepted form
/// case; every error code reaches the caller; every Brutor token case's expiry is read.
/// </summary>
[Collection("aws")]
public sealed class SharedCasesTests : IAsyncLifetime
{
    private const string ExchangePath = "/v1/auth/token";
    private static readonly JsonElement Cases = Fixtures.Load("token_exchange_cases.json");
    private readonly World _world = new();
    private FakeServer _server = null!;

    public static TheoryData<string> Produced => new(Cases.GetProperty("aws_request_cases").EnumerateArray().Where(c => c.GetProperty("sdk_produces").GetBoolean()).Select(c => c.GetProperty("name").GetString()!));

    // The cases whose request has the four members the helper writes (the others are refusals of
    // requests the helper never makes, such as one with an extra member).
    public static TheoryData<string> WithRequest => new(Cases.GetProperty("aws_request_cases").EnumerateArray()
        .Where(c => c.TryGetProperty("request", out var r) && r.ValueKind == JsonValueKind.Object && r.EnumerateObject().Select(p => p.Name).SequenceEqual(["method", "url", "headers", "body"]))
        .Select(c => c.GetProperty("name").GetString()!));

    public static TheoryData<string> ErrorCodes => new(Cases.GetProperty("error_codes").EnumerateArray().Select(c => c.GetProperty("brutor_code").GetString()!));

    public static TheoryData<string> TokenCases => new(Cases.GetProperty("brutor_token_cases").EnumerateArray().Where(c => c.GetProperty("expect").TryGetProperty("claims", out _)).Select(c => c.GetProperty("name").GetString()!));

    public static TheoryData<string> RefusedTokenCases => new(Cases.GetProperty("brutor_token_cases").EnumerateArray().Where(c => c.GetProperty("expect").TryGetProperty("brutor_code", out _)).Select(c => c.GetProperty("name").GetString()!));

    public async ValueTask InitializeAsync() => _server = await FakeServer.StartAsync();

    public async ValueTask DisposeAsync()
    {
        AwsRequestSigner.CredentialsOverride = null;
        _world.Dispose();
        await _server.DisposeAsync();
    }

    private static JsonElement Case(string section, string name) => Cases.GetProperty(section).EnumerateArray().First(c => c.GetProperty("name").GetString() == name);

    private void Credentials(JsonElement c)
    {
        var creds = c.GetProperty("credentials");
        var immutable = new ImmutableCredentials(creds.GetProperty("access_key_id").GetString(), creds.GetProperty("secret_access_key").GetString(), creds.GetProperty("session_token").GetString());
        AwsRequestSigner.CredentialsOverride = _ => Task.FromResult(immutable);
        _world.SetNow(DateTimeOffset.Parse(c.GetProperty("clock").GetString()!, System.Globalization.CultureInfo.InvariantCulture).ToUnixTimeSeconds());
    }

    private static string? Region(JsonElement c) => c.GetProperty("region").ValueKind == JsonValueKind.Null ? null : c.GetProperty("region").GetString();

    private static string ServerId(JsonElement c) => c.GetProperty("request").GetProperty("headers").GetProperty("X-Brutor-Server-Id").GetString()!;

    private static bool SameJson(JsonElement a, JsonElement b) => JsonNode.DeepEquals(JsonNode.Parse(a.GetRawText()), JsonNode.Parse(b.GetRawText()));

    [Fact]
    public void The_fixture_is_the_schema_this_helper_reads()
    {
        Assert.Equal("brutor/token-exchange-cases/1", Cases.GetProperty("schema").GetString());
        Assert.Equal(3, Produced.Count);
    }

    [Theory]
    [MemberData(nameof(Produced))]
    public async Task The_helper_produces_the_signed_request_exactly(string name)
    {
        var c = Case("aws_request_cases", name);
        Credentials(c);
        var request = await Internal.Aws.SignedGetCallerIdentityAsync(new AwsRequestSigner(), ServerId(c), Region(c), false, _world.Clock.GetUtcNow(), default);
        var encoded = Internal.Aws.EncodeSubjectToken(request);
        var decoded = JsonDocument.Parse(Fixtures.B64UrlDecode(encoded)).RootElement;
        Assert.True(SameJson(c.GetProperty("request"), decoded), decoded.GetRawText());
        // The members and the headers in the order the gateway reads them.
        Assert.Equal(c.GetProperty("request").EnumerateObject().Select(p => p.Name), decoded.EnumerateObject().Select(p => p.Name));
        Assert.Equal(c.GetProperty("request").GetProperty("headers").EnumerateObject().Select(p => p.Name), request.Headers.Select(h => h.Key));
    }

    [Theory]
    [MemberData(nameof(Produced))]
    public async Task The_aws_source_exchanges_the_produced_request(string name)
    {
        var c = Case("aws_request_cases", name);
        Credentials(c);
        var issued = Fixtures.Jwt(new { sub = "agent-1", exp = _world.Now + 900 });
        _server.Route("POST", ExchangePath, FakeServer.ExchangeReply(issued));
        Internal.ProviderLoader.AwsOverride = null;
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "aws", GatewayUrl = _server.Url, TenantId = "default", AwsServerId = ServerId(c), AwsRegion = Region(c) ?? string.Empty });
        Assert.Equal(issued, await auth.GetTokenAsync());
        var form = _server.To(ExchangePath)[0].Form();
        Assert.Equal("urn:brutor:aws-sts-signed-request", form["subject_token_type"]);
        Assert.True(SameJson(c.GetProperty("request"), JsonDocument.Parse(Fixtures.B64UrlDecode(form["subject_token"])).RootElement));
    }

    [Theory]
    [MemberData(nameof(WithRequest))]
    public void The_subject_token_is_the_helpers_encoding_of_the_request(string name)
    {
        var c = Case("aws_request_cases", name);
        var r = c.GetProperty("request");
        var request = new Internal.Aws.SignedRequest(
            r.GetProperty("method").GetString()!,
            r.GetProperty("url").GetString()!,
            r.GetProperty("headers").EnumerateObject().Select(p => new KeyValuePair<string, string>(p.Name, p.Value.GetString()!)).ToList(),
            r.GetProperty("body").GetString()!);
        var encoded = Internal.Aws.EncodeSubjectToken(request);
        Assert.DoesNotContain("=", encoded, StringComparison.Ordinal);
        Assert.True(SameJson(JsonDocument.Parse(Fixtures.B64UrlDecode(encoded)).RootElement, JsonDocument.Parse(Fixtures.B64UrlDecode(c.GetProperty("subject_token").GetString()!)).RootElement));
    }

    [Theory]
    [InlineData("file", "a_jwt_subject")]
    [InlineData("github_actions", "a_jwt_subject")]
    [InlineData("spiffe", "a_jwt_subject")]
    [InlineData("gcp", "an_id_token_subject")]
    [InlineData("entra", "an_access_token_subject")]
    [InlineData("aws", "an_aws_signed_request_subject")]
    public void The_exchange_form_is_an_accepted_form_case(string source, string caseName)
    {
        var accepted = Case("form_cases", caseName);
        Assert.Equal("ok", accepted.GetProperty("expect").GetString());
        var request = accepted.GetProperty("request");
        var subject = source == "aws" ? "e30" : "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.eyJzdWIiOiJ4In0.c2ln";
        Assert.Equal(Internal.Exchange.ContentType, request.GetProperty("content_type").GetString());
        var expected = request.GetProperty("params").EnumerateArray().Select(p => new KeyValuePair<string, string>(p[0].GetString()!, p[1].GetString()!)).ToList();
        Assert.Equal(expected, Internal.Exchange.Form(subject, Internal.Exchange.SubjectTokenType(source)));
    }

    [Fact]
    public async Task The_exchange_sends_no_authorization_and_names_the_group()
    {
        Assert.Equal("request_invalid", Case("form_cases", "an_authorization_header").GetProperty("expect").GetProperty("brutor_code").GetString());
        var group = Case("form_cases", "an_x_resource_group_header").GetProperty("request").GetProperty("headers").GetProperty("X-Resource-Group").GetString();
        _server.Route("POST", ExchangePath, FakeServer.ExchangeReply(Fixtures.Jwt(new { exp = _world.Now + 900 })));
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = _world.TokenFile(), Exchange = true, GatewayUrl = _server.Url, ResourceGroup = group });
        await auth.GetTokenAsync();
        var sent = _server.To(ExchangePath)[0];
        Assert.Null(sent.Header("Authorization"));
        Assert.Equal(group, sent.Header("X-Resource-Group"));
        Assert.Equal("application/x-www-form-urlencoded", sent.Header("Content-Type"));
        Assert.Equal(Internal.Exchange.Form(sent.Form()["subject_token"], Internal.Exchange.JwtType), sent.FormPairs());
    }

    [Theory]
    [MemberData(nameof(ErrorCodes))]
    public async Task Every_exchange_error_reaches_the_caller(string code)
    {
        var row = Cases.GetProperty("error_codes").EnumerateArray().First(r => r.GetProperty("brutor_code").GetString() == code);
        var members = Cases.GetProperty("error_envelope").GetProperty("members").EnumerateArray().Select(m => m.GetString()!).ToArray();
        var values = new[] { row.GetProperty("error").GetString(), $"{code}: the gateway's sentence.", code };
        var envelope = members.Zip(values).ToDictionary(p => p.First, p => p.Second);
        _server.Json("POST", ExchangePath, row.GetProperty("status").GetInt32(), envelope);
        var file = _world.TokenFile();
        var subject = System.IO.File.ReadAllText(file);
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, Exchange = true, GatewayUrl = _server.Url });
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync());
        Assert.Equal(code, e.BrutorCode);
        Assert.Equal(row.GetProperty("status").GetInt32(), e.Status);
        Assert.Equal(row.GetProperty("error").GetString(), e.Error);
        Assert.DoesNotContain(subject, e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Brutor_token_cases_are_read() => Assert.NotEmpty(TokenCases);

    [Theory]
    [MemberData(nameof(TokenCases))]
    public async Task The_helper_reads_the_issued_token_expiry(string name)
    {
        var c = Case("brutor_token_cases", name);
        _world.SetNow(c.GetProperty("now").GetInt64());
        var expect = c.GetProperty("expect");
        var claims = expect.GetProperty("claims");
        var issued = Fixtures.JwtRaw(JsonNode.Parse(claims.GetRawText())!, JsonNode.Parse(expect.GetProperty("header").GetRawText()));
        _server.Route("POST", ExchangePath, FakeServer.ExchangeReply(issued, expect.GetProperty("expires_in").GetInt32()));
        var parentExp = c.GetProperty("parent_exp").ValueKind == JsonValueKind.Null ? c.GetProperty("now").GetInt64() + 3600 : c.GetProperty("parent_exp").GetInt64();
        var file = System.IO.Path.Combine(_world.Dir, "token");
        System.IO.File.WriteAllText(file, Fixtures.Jwt(new { sub = c.GetProperty("parent_subject").GetString(), exp = parentExp }));
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, Exchange = true, GatewayUrl = _server.Url });
        Assert.Equal(issued, await auth.GetTokenAsync());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(claims.GetProperty("exp").GetInt64()), auth.ExpiresAt);
        var lifetime = claims.GetProperty("exp").GetInt64() - c.GetProperty("now").GetInt64();
        Assert.Equal(expect.GetProperty("expires_in").GetInt64(), lifetime);
        // Reused until half the lifetime has passed or 60 s remain, whichever is earlier.
        var refreshIn = Math.Min(lifetime / 2.0, lifetime - 60);
        if (refreshIn > 0)
        {
            _world.Advance(refreshIn - 1);
            await auth.GetTokenAsync();
            Assert.Single(_server.To(ExchangePath));
            _world.Advance(1);
        }

        // A token with 60 s or less to live is due at once: the next call fetches again.
        await auth.GetTokenAsync();
        Assert.Equal(2, _server.To(ExchangePath).Count);
    }

    [Theory]
    [MemberData(nameof(RefusedTokenCases))]
    public async Task A_refused_mint_reaches_the_caller(string name)
    {
        var c = Case("brutor_token_cases", name);
        _world.SetNow(c.GetProperty("now").GetInt64());
        var code = c.GetProperty("expect").GetProperty("brutor_code").GetString()!;
        var row = Cases.GetProperty("error_codes").EnumerateArray().First(r => r.GetProperty("brutor_code").GetString() == code);
        _server.Json("POST", ExchangePath, row.GetProperty("status").GetInt32(), new { error = row.GetProperty("error").GetString(), error_description = $"{code}: refused.", brutor_code = code });
        var parentExp = c.TryGetProperty("parent_exp", out var pe) && pe.ValueKind == JsonValueKind.Number ? pe.GetInt64() : _world.Now + 60;
        var file = System.IO.Path.Combine(_world.Dir, "token");
        System.IO.File.WriteAllText(file, Fixtures.Jwt(new { sub = c.GetProperty("parent_subject").GetString(), exp = parentExp }));
        var auth = _world.Auth(new WorkloadAuthOptions { Source = "file", TokenFile = file, Exchange = true, GatewayUrl = _server.Url });
        var e = await Assert.ThrowsAsync<WorkloadTokenException>(() => auth.GetTokenAsync());
        Assert.Equal(code, e.BrutorCode);
    }
}

[CollectionDefinition("aws", DisableParallelization = true)]
public sealed class AwsCollection
{
}
