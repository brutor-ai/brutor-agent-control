// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Tracing;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Brutor.AgentAuth.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;

namespace Brutor.AgentAuth.Tests;

/// <summary>The shared cases, byte copies of the gateway's, and small JSON and JWT helpers.</summary>
internal static class Fixtures
{
    internal static readonly string Directory = Path.Combine(AppContext.BaseDirectory, "fixtures");

    internal static JsonElement Load(string name) => JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Directory, name))).RootElement;

    internal static string B64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static byte[] B64UrlDecode(string text)
    {
        var s = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s + new string('=', (4 - (s.Length % 4)) % 4));
    }

    /// <summary>A compact JWT with a fake signature: the helper is a client and never verifies one.</summary>
    internal static string Jwt(object claims, object? header = null) =>
        string.Join(".", B64Url(JsonSerializer.SerializeToUtf8Bytes(header ?? new { alg = "ES256", typ = "JWT", kid = "k1" })), B64Url(JsonSerializer.SerializeToUtf8Bytes(claims)), B64Url("fake-signature"u8.ToArray()));

    internal static string JwtRaw(JsonNode claims, JsonNode? header = null) =>
        string.Join(".", B64Url(Encoding.UTF8.GetBytes((header ?? JsonNode.Parse("{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"k1\"}")!).ToJsonString())), B64Url(Encoding.UTF8.GetBytes(claims.ToJsonString())), B64Url("fake-signature"u8.ToArray()));

    internal static (JsonElement Header, JsonElement Payload) Decode(string compact)
    {
        var parts = compact.Split('.');
        return (JsonDocument.Parse(B64UrlDecode(parts[0])).RootElement, JsonDocument.Parse(B64UrlDecode(parts[1])).RootElement);
    }
}

/// <summary>A test's world: its clock, its environment, its temporary directory, and the instances it made.</summary>
internal sealed class World : IDisposable
{
    internal const long Start = 1_795_003_200;

    internal World(long now = Start)
    {
        Clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(now));
        Dir = System.IO.Directory.CreateTempSubdirectory("brutor-auth-").FullName;
    }

    internal FakeTimeProvider Clock { get; }

    internal Dictionary<string, string> Env { get; } = new(StringComparer.Ordinal);

    internal string Dir { get; }

    internal List<WorkloadAuth> Made { get; } = [];

    internal long Now => Clock.GetUtcNow().ToUnixTimeSeconds();

    internal void Advance(double seconds) => Clock.Advance(TimeSpan.FromSeconds(seconds));

    internal void SetNow(long seconds) => Clock.SetUtcNow(DateTimeOffset.FromUnixTimeSeconds(seconds));

    internal WorkloadAuth Auth(WorkloadAuthOptions? options = null)
    {
        var auth = new WorkloadAuth(options ?? new WorkloadAuthOptions(), Clock, new EnvRegistry(n => Env.TryGetValue(n, out var v) ? v : null));
        Made.Add(auth);
        return auth;
    }

    internal string TokenFile(long lifetime = 600, string sub = "system:serviceaccount:agents:screener")
    {
        var path = Path.Combine(Dir, "workload-token");
        File.WriteAllText(path, Fixtures.Jwt(new { sub, exp = Now + lifetime }));
        return path;
    }

    public void Dispose()
    {
        foreach (var a in Made)
        {
            a.Dispose();
        }

        try
        {
            System.IO.Directory.Delete(Dir, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}

/// <summary>One request the fake server received.</summary>
internal sealed record Recorded(string Method, string Path, Dictionary<string, string> Query, List<KeyValuePair<string, string>> Headers, byte[] Body, string Target)
{
    internal string? Header(string name) => Headers.Where(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).FirstOrDefault();

    internal List<string> HeaderAll(string name) => Headers.Where(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).ToList();

    internal Dictionary<string, string> Form() => Encoding.UTF8.GetString(Body).Split('&', StringSplitOptions.RemoveEmptyEntries)
        .Select(p => p.Split('=', 2)).ToDictionary(p => WebUtility.UrlDecode(p[0]), p => WebUtility.UrlDecode(p.Length > 1 ? p[1] : string.Empty));

    internal List<KeyValuePair<string, string>> FormPairs() => Encoding.UTF8.GetString(Body).Split('&', StringSplitOptions.RemoveEmptyEntries)
        .Select(p => p.Split('=', 2)).Select(p => new KeyValuePair<string, string>(WebUtility.UrlDecode(p[0]), WebUtility.UrlDecode(p.Length > 1 ? p[1] : string.Empty))).ToList();
}

internal sealed record Reply(int Status, Dictionary<string, string>? Headers = null, byte[]? Body = null)
{
    internal static Reply Json(int status, object body, Dictionary<string, string>? headers = null) =>
        new(status, new Dictionary<string, string>(headers ?? []) { ["Content-Type"] = "application/json" }, JsonSerializer.SerializeToUtf8Bytes(body));

    internal static Reply Text(int status, string body) => new(status, new() { ["Content-Type"] = "text/plain" }, Encoding.UTF8.GetBytes(body));
}

/// <summary>One local HTTP server (Kestrel); each test adds the routes it plays.</summary>
internal sealed class FakeServer : IAsyncDisposable
{
    private readonly ConcurrentDictionary<string, Func<Recorded, Task<Reply>>> _routes = new(StringComparer.Ordinal);
    private WebApplication? _app;

    internal string Url { get; private set; } = string.Empty;

    internal ConcurrentQueue<Recorded> Requests { get; } = new();

    internal static async Task<FakeServer> StartAsync()
    {
        var server = new FakeServer();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, o => o.Protocols = HttpProtocols.Http1));
        var app = builder.Build();
        app.Run(server.Serve);
        await app.StartAsync();
        server._app = app;
        server.Url = app.Urls.First().Replace("[::1]", "127.0.0.1", StringComparison.Ordinal).TrimEnd('/');
        return server;
    }

    private async Task Serve(HttpContext ctx)
    {
        using var body = new MemoryStream();
        await ctx.Request.Body.CopyToAsync(body);
        var headers = ctx.Request.Headers.SelectMany(h => h.Value.Select(v => new KeyValuePair<string, string>(h.Key, v ?? string.Empty))).ToList();
        var query = ctx.Request.Query.ToDictionary(q => q.Key, q => q.Value.ToString(), StringComparer.Ordinal);
        var rec = new Recorded(ctx.Request.Method, ctx.Request.Path.Value ?? "/", query, headers, body.ToArray(), (ctx.Request.Path.Value ?? "/") + ctx.Request.QueryString.Value);
        Requests.Enqueue(rec);
        Reply reply;
        try
        {
            reply = _routes.TryGetValue($"{rec.Method} {rec.Path}", out var route) ? await route(rec) : Reply.Text(404, "no route");
        }
        catch (Exception e)
        {
            reply = Reply.Text(599, $"the fake route failed: {e.Message}");
        }

        ctx.Response.StatusCode = reply.Status;
        foreach (var (k, v) in reply.Headers ?? [])
        {
            ctx.Response.Headers.Append(k, v);
        }

        if (reply.Body is { Length: > 0 } b)
        {
            await ctx.Response.Body.WriteAsync(b);
        }
    }

    internal void Route(string method, string path, Func<Recorded, Task<Reply>> reply) => _routes[$"{method} {path}"] = reply;

    internal void Route(string method, string path, Func<Recorded, Reply> reply) => _routes[$"{method} {path}"] = r => Task.FromResult(reply(r));

    internal void Json(string method, string path, int status, object body, Dictionary<string, string>? headers = null) =>
        Route(method, path, _ => Reply.Json(status, body, headers));

    internal void Text(string method, string path, int status, string body) => Route(method, path, _ => Reply.Text(status, body));

    internal List<Recorded> To(string path) => Requests.Where(r => r.Path == path).ToList();

    internal static Func<Recorded, Reply> ExchangeReply(string accessToken, int expiresIn = 900) =>
        _ => Reply.Json(200, new { access_token = accessToken, issued_token_type = "urn:ietf:params:oauth:token-type:access_token", token_type = "Bearer", expires_in = expiresIn }, new() { ["Cache-Control"] = "no-store" });

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}

/// <summary>Everything the helper writes to its event source while a test runs.</summary>
internal sealed class LogCapture : EventListener
{
    private readonly ConcurrentQueue<(EventLevel Level, string Message)> _lines = new();

    internal IReadOnlyList<(EventLevel Level, string Message)> Lines => _lines.ToList();

    protected override void OnEventSourceCreated(EventSource eventSource)
    {
        if (eventSource.Name == "Brutor-AgentAuth")
        {
            EnableEvents(eventSource, EventLevel.Verbose);
        }
    }

    protected override void OnEventWritten(EventWrittenEventArgs eventData)
    {
        if (eventData.EventSource.Name == "Brutor-AgentAuth")
        {
            _lines.Enqueue((eventData.Level, string.Join(" ", eventData.Payload?.Select(p => p?.ToString()) ?? [])));
        }
    }
}

internal static class Wait
{
    internal static async Task Until(Func<bool> check, int ms = 5000)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (!check())
        {
            if (DateTime.UtcNow > end)
            {
                throw new TimeoutException("timed out waiting");
            }

            await Task.Delay(20);
        }
    }

    internal static async Task UntilAsync(Func<Task<bool>> check, int ms = 5000)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (!await check())
        {
            if (DateTime.UtcNow > end)
            {
                throw new TimeoutException("timed out waiting");
            }

            await Task.Delay(20);
        }
    }
}
