// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Brutor.AgentAuth.Providers;

namespace Brutor.AgentAuth.Internal;

/// <summary>
/// AWS: a SigV4-signed <c>sts:GetCallerIdentity</c> request the gateway sends to STS on the agent's
/// behalf, never sent by the helper. The issuer's server id travels in <c>X-Brutor-Server-Id</c>,
/// inside the signature, so a request signed for one Brutor issuer cannot be replayed at another.
/// </summary>
internal static partial class Aws
{
    internal const string Body = "Action=GetCallerIdentity&Version=2011-06-15";
    internal const string ContentType = "application/x-www-form-urlencoded; charset=utf-8";
    internal const string GlobalSigningRegion = "us-east-1";
    private static readonly string[] HeaderOrder = ["Content-Type", "Host", "X-Brutor-Server-Id", "X-Amz-Date", "X-Amz-Security-Token", "Authorization"];

    // AWS's FIPS STS endpoints: the commercial partition's US regions and GovCloud, whose regional
    // STS endpoints are its FIPS endpoints. Elsewhere, and without a region, there is none.
    [GeneratedRegex(@"\Aus-(east|west)-[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex CommercialUs();

    [GeneratedRegex(@"\Aus-gov-(east|west)-[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex GovCloud();

    /// <summary>
    /// The STS endpoint of the region's partition (China under <c>amazonaws.com.cn</c>), the global
    /// endpoint without a region; with <paramref name="fips"/>, the region's FIPS endpoint, refused where AWS has none.
    /// </summary>
    internal static string StsHost(string? region, bool fips)
    {
        if (fips)
        {
            if (string.IsNullOrEmpty(region))
            {
                throw new WorkloadTokenException("BRUTOR_AWS_STS_FIPS_ENABLED needs AWS_REGION: the global STS endpoint has no FIPS endpoint");
            }

            if (CommercialUs().IsMatch(region))
            {
                return $"sts-fips.{region}.amazonaws.com";
            }

            if (GovCloud().IsMatch(region))
            {
                return $"sts.{region}.amazonaws.com";
            }

            throw new WorkloadTokenException($"BRUTOR_AWS_STS_FIPS_ENABLED: AWS has no FIPS STS endpoint in {region} (only in the US regions of the commercial partition and in GovCloud)");
        }

        if (string.IsNullOrEmpty(region))
        {
            return "sts.amazonaws.com";
        }

        return $"sts.{region}.{(region.StartsWith("cn-", StringComparison.Ordinal) ? "amazonaws.com.cn" : "amazonaws.com")}";
    }

    internal sealed record SignedRequest(string Method, string Url, IReadOnlyList<KeyValuePair<string, string>> Headers, string Body);

    /// <summary>The signed request, at the helper's clock.</summary>
    internal static async Task<SignedRequest> SignedGetCallerIdentityAsync(IAwsRequestSigner signer, string serverId, string? region, bool fips, DateTimeOffset at, CancellationToken ct)
    {
        var host = StsHost(region, fips);
        var signedHeaders = new List<KeyValuePair<string, string>> { new("Content-Type", ContentType), new("Host", host), new("X-Brutor-Server-Id", serverId) };
        var added = await signer.SignAsync(new AwsSigningRequest(host, string.IsNullOrEmpty(region) ? GlobalSigningRegion : region, signedHeaders, Body, at), ct).ConfigureAwait(false);
        var byName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in signedHeaders)
        {
            byName[k] = v;
        }

        foreach (var (k, v) in added)
        {
            byName[k] = v;
        }

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var name in HeaderOrder)
        {
            if (byName.TryGetValue(name, out var value))
            {
                headers.Add(new(name, value));
            }
        }

        return new SignedRequest("POST", $"https://{host}/", headers, Body);
    }

    /// <summary>base64url, without padding, of the request as compact UTF-8 JSON (members in order).</summary>
    internal static string EncodeSubjectToken(SignedRequest request)
    {
        using var buffer = new System.IO.MemoryStream();
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            w.WriteStartObject();
            w.WriteString("method", request.Method);
            w.WriteString("url", request.Url);
            w.WriteStartObject("headers");
            foreach (var (k, v) in request.Headers)
            {
                w.WriteString(k, v);
            }

            w.WriteEndObject();
            w.WriteString("body", request.Body);
            w.WriteEndObject();
        }

        return B64Url.Encode(buffer.ToArray());
    }
}
