// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>
/// The helper's proofs through a running Core Gateway's verifier. Runs only against a live gateway;
/// skips otherwise, and fails instead of skipping where BRUTOR_TEST_LIVE_CORE=required (the
/// integration job). BRUTOR_TEST_LIVE_CORE_URL, _PUBLIC_URL, _TOKEN_FILE (a workload JWT of an
/// identity provider the gateway's tenant trusts, for an agent whose credential_binding admits a
/// DPoP proof), _AUDIENCE (default brutor), _TENANT (default default) and _PATH (a governed route,
/// default /v1/proxy/llm/models; an answer other than 401 means the gateway authenticated it).
/// </summary>
public sealed class LiveCoreTests
{
    private static string? Env(string name) => Environment.GetEnvironmentVariable($"BRUTOR_TEST_LIVE_CORE_{name}") is { Length: > 0 } v ? v : null;

    private static WorkloadAuth? Live(out Uri target)
    {
        var url = Env("URL")?.TrimEnd('/');
        var file = Env("TOKEN_FILE");
        target = new Uri((url ?? "http://unset") + (Env("PATH") ?? "/v1/proxy/llm/models"));
        if (url is null || file is null)
        {
            var message = "no live Core Gateway: set BRUTOR_TEST_LIVE_CORE_URL and BRUTOR_TEST_LIVE_CORE_TOKEN_FILE";
            Assert.False(Environment.GetEnvironmentVariable("BRUTOR_TEST_LIVE_CORE") == "required", message);
            Assert.Skip(message);
        }

        return new WorkloadAuth(new WorkloadAuthOptions
        {
            Audience = Env("AUDIENCE") ?? "brutor",
            Source = "file",
            TokenFile = file,
            Dpop = true,
            GatewayUrl = url,
            PublicUrl = Env("PUBLIC_URL"),
            TenantId = Env("TENANT") ?? "default",
        });
    }

    [Fact]
    public async Task Proofs_through_the_core_and_its_refusals()
    {
        using var auth = Live(out var target)!;
        var token = await auth.GetTokenAsync();
        Assert.Equal(auth.DpopJkt, Fixtures.Decode(token).Payload.GetProperty("cnf").GetProperty("jkt").GetString());
        using var client = new HttpClient(auth.CreateHandler());
        using (var first = await client.GetAsync(target))
        {
            Assert.NotEqual(HttpStatusCode.Unauthorized, first.StatusCode);
        }

        var headers = await auth.GetHeadersAsync(HttpMethod.Get, target);
        using var plain = new HttpClient();
        HttpRequestMessage Request()
        {
            var r = new HttpRequestMessage(HttpMethod.Get, target);
            foreach (var (k, v) in headers)
            {
                r.Headers.TryAddWithoutValidation(k, v);
            }

            return r;
        }

        using (var once = await plain.SendAsync(Request()))
        {
            Assert.NotEqual(HttpStatusCode.Unauthorized, once.StatusCode);
        }

        using var replayed = await plain.SendAsync(Request());
        Assert.Equal(HttpStatusCode.Unauthorized, replayed.StatusCode);
        Assert.Contains("dpop_replayed", string.Join(" ", replayed.Headers.WwwAuthenticate), StringComparison.Ordinal);
    }
}
