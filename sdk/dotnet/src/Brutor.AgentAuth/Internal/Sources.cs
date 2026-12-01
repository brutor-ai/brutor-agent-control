// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Brutor.AgentAuth.Internal;

/// <summary>The settings of the source a <see cref="WorkloadAuth"/> uses.</summary>
internal sealed record SourceSettings(
    string Source,
    string Audience,
    TimeSpan Timeout,
    string? TokenFile,
    string? SpiffeSocket,
    string? EntraResource,
    string? AwsServerId,
    string? AwsRegion,
    bool AwsStsFips);

/// <summary>
/// Where a workload token comes from. Each source returns the platform's own credential for the
/// configured audience: a JWT, or for AWS a signed <c>sts:GetCallerIdentity</c> request encoded as
/// the exchange's subject token.
/// </summary>
internal static partial class Sources
{
    // The metadata endpoints; tests point them at a local server.
    internal static string GcpIdentityUrl { get; set; } = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";

    internal static string EntraImdsUrl { get; set; } = "http://169.254.169.254/metadata/identity/oauth2/token";

    [GeneratedRegex(@"\Atcp://(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\]):(\d{1,5})\z", RegexOptions.CultureInvariant)]
    private static partial Regex TcpAddress();

    /// <summary>The source the environment names. Never probes the network: cloud sources are chosen explicitly.</summary>
    internal static string Detect(EnvRegistry env)
    {
        if (env.Read("SPIFFE_ENDPOINT_SOCKET") is not null)
        {
            return WorkloadSources.Spiffe;
        }

        if (env.Read("BRUTOR_WORKLOAD_TOKEN_FILE") is not null)
        {
            return WorkloadSources.File;
        }

        if (env.Read("ACTIONS_ID_TOKEN_REQUEST_URL") is not null && env.Read("ACTIONS_ID_TOKEN_REQUEST_TOKEN") is not null)
        {
            return WorkloadSources.GitHubActions;
        }

        throw new WorkloadTokenException("no workload identity source found; set Source");
    }

    /// <summary>
    /// A Workload API address as the SPIFFE Workload Endpoint specification allows it:
    /// <c>unix:///absolute/path</c> (or <c>unix:/absolute/path</c>) or <c>tcp://IP:port</c>, normalised.
    /// </summary>
    internal static string WorkloadEndpoint(string address)
    {
        if (address.StartsWith("unix:", StringComparison.Ordinal))
        {
            var rest = address["unix:".Length..];
            var path = rest.StartsWith("//", StringComparison.Ordinal) ? rest[2..] : rest;
            if (!path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal) || path.AsSpan().IndexOfAny("?#") >= 0)
            {
                throw BadAddress();
            }

            return "unix://" + path;
        }

        var tcp = TcpAddress().Match(address);
        if (tcp.Success && int.TryParse(tcp.Groups[2].Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var port) && port <= 65535)
        {
            return address;
        }

        throw BadAddress();
    }

    private static WorkloadTokenException BadAddress() =>
        new("the SPIFFE Workload API socket must be unix:///<absolute path> or tcp://<IP>:<port>");

    /// <summary>A query string as Python's <c>urlencode(..., quote_via=quote)</c> writes it: spaces as %20.</summary>
    private static string Query(params (string Key, string Value)[] parameters)
    {
        var parts = new List<string>();
        foreach (var (k, v) in parameters)
        {
            parts.Add($"{Uri.EscapeDataString(k)}={Uri.EscapeDataString(v)}");
        }

        return string.Join("&", parts);
    }

    internal static async Task<string> FetchAsync(SourceSettings s, EnvRegistry env, Http http, Func<DateTimeOffset> now, CancellationToken ct) => s.Source switch
    {
        WorkloadSources.Spiffe => await ProviderLoader.Spiffe("the spiffe source").FetchJwtSvidAsync(s.SpiffeSocket!, s.Audience, s.Timeout, ct).ConfigureAwait(false),
        WorkloadSources.File => await FileAsync(s, ct).ConfigureAwait(false),
        WorkloadSources.GitHubActions => await GitHubActionsAsync(s, env, http, ct).ConfigureAwait(false),
        WorkloadSources.Gcp => await GcpAsync(s, http, ct).ConfigureAwait(false),
        WorkloadSources.Entra => await EntraAsync(s, env, http, ct).ConfigureAwait(false),
        _ => Aws.EncodeSubjectToken(await Aws.SignedGetCallerIdentityAsync(ProviderLoader.Aws(), s.AwsServerId!, s.AwsRegion, s.AwsStsFips, now(), ct).ConfigureAwait(false)),
    };

    private static async Task<string> FileAsync(SourceSettings s, CancellationToken ct)
    {
        string token;
        try
        {
            token = (await File.ReadAllTextAsync(s.TokenFile!, Encoding.UTF8, ct).ConfigureAwait(false)).Trim();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new WorkloadTokenException($"the token file cannot be read ({e.GetType().Name})");
        }

        return token.Length == 0 ? throw new WorkloadTokenException("the token file is empty") : token;
    }

    private static async Task<string> GitHubActionsAsync(SourceSettings s, EnvRegistry env, Http http, CancellationToken ct)
    {
        var url = env.Read("ACTIONS_ID_TOKEN_REQUEST_URL");
        var bearer = env.Read("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
        if (url is null || bearer is null)
        {
            throw new WorkloadTokenException("the github_actions source needs ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN (the job needs permissions: id-token: write)");
        }

        const string What = "GitHub Actions token endpoint";
        var answer = await http.SendAsync(
            HttpMethod.Get,
            $"{url}{(url.Contains('?', StringComparison.Ordinal) ? "&" : "?")}{Query(("audience", s.Audience))}",
            What,
            s.Timeout,
            [new("Authorization", $"bearer {bearer}"), new("Accept", "application/json")],
            cancellationToken: ct).ConfigureAwait(false);
        return JsonMember(answer, "value", What);
    }

    private static async Task<string> GcpAsync(SourceSettings s, Http http, CancellationToken ct)
    {
        const string What = "GCP metadata server";
        var answer = await http.SendAsync(HttpMethod.Get, $"{GcpIdentityUrl}?{Query(("audience", s.Audience), ("format", "full"))}", What, s.Timeout, [new("Metadata-Flavor", "Google")], direct: true, cancellationToken: ct).ConfigureAwait(false);
        Ok(answer, What);
        var token = Encoding.UTF8.GetString(answer.Body).Trim();
        return token.Length == 0 ? throw new WorkloadTokenException("the GCP metadata server gave no identity token") : token;
    }

    private static async Task<string> EntraAsync(SourceSettings s, EnvRegistry env, Http http, CancellationToken ct)
    {
        var endpoint = env.Read("IDENTITY_ENDPOINT");
        var header = env.Read("IDENTITY_HEADER");
        var resource = s.EntraResource!;
        if (endpoint is not null && header is not null)
        {
            const string AppService = "managed identity endpoint";
            var a = await http.SendAsync(HttpMethod.Get, $"{endpoint}?{Query(("resource", resource), ("api-version", "2019-08-01"))}", AppService, s.Timeout, [new("X-IDENTITY-HEADER", header)], cancellationToken: ct).ConfigureAwait(false);
            return JsonMember(a, "access_token", AppService);
        }

        const string Imds = "Azure instance metadata service";
        var answer = await http.SendAsync(HttpMethod.Get, $"{EntraImdsUrl}?{Query(("api-version", "2018-02-01"), ("resource", resource))}", Imds, s.Timeout, [new("Metadata", "true")], direct: true, cancellationToken: ct).ConfigureAwait(false);
        return JsonMember(answer, "access_token", Imds);
    }

    private static void Ok(Answer answer, string what)
    {
        if (answer.Status != 200)
        {
            throw new WorkloadTokenException($"the {what} answered HTTP {answer.Status}", null, null, answer.Status);
        }
    }

    private static string JsonMember(Answer answer, string member, string what)
    {
        Ok(answer, what);
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(answer.Body);
        }
        catch (JsonException)
        {
            throw new WorkloadTokenException($"the {what}'s answer is not JSON");
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(member, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } value)
            {
                return value;
            }
        }

        throw new WorkloadTokenException($"the {what}'s answer has no {member}");
    }
}
