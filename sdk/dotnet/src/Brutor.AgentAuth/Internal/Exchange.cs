// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Brutor.AgentAuth.Internal;

/// <summary>The gateway's token exchange (RFC 8693): a workload credential in, a short-lived Brutor token out.</summary>
internal static class Exchange
{
    internal const string Path = "/v1/auth/token";
    internal const string GrantType = "urn:ietf:params:oauth:grant-type:token-exchange";
    internal const string ContentType = "application/x-www-form-urlencoded";
    internal const string JwtType = "urn:ietf:params:oauth:token-type:jwt";
    internal const string IdTokenType = "urn:ietf:params:oauth:token-type:id_token";
    internal const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";
    internal const string AwsSignedRequestType = "urn:brutor:aws-sts-signed-request";

    internal static string SubjectTokenType(string source) => source switch
    {
        WorkloadSources.Gcp => IdTokenType,
        WorkloadSources.Entra => AccessTokenType,
        WorkloadSources.Aws => AwsSignedRequestType,
        _ => JwtType,
    };

    /// <summary>The ordered parameters of the exchange request.</summary>
    internal static List<KeyValuePair<string, string>> Form(string subjectToken, string subjectTokenType) =>
    [
        new("grant_type", GrantType),
        new("subject_token", subjectToken),
        new("subject_token_type", subjectTokenType),
    ];

    /// <summary>application/x-www-form-urlencoded as Python's urlencode writes it (space as +, RFC 3986 unreserved kept).</summary>
    internal static string UrlEncode(IEnumerable<KeyValuePair<string, string>> parameters) =>
        string.Join("&", parameters.Select(p => $"{Enc(p.Key)}={Enc(p.Value)}"));

    private static string Enc(string value)
    {
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            var c = (char)b;
            if (c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_' or '~')
            {
                sb.Append(c);
            }
            else if (c == ' ')
            {
                sb.Append('+');
            }
            else
            {
                sb.Append('%').Append(b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// The issued access token. A refusal throws with the gateway's <c>BrutorCode</c>. With a prover and
    /// its key, the request carries a DPoP proof with the token nonce held for the gateway; a
    /// <c>use_dpop_nonce</c> answer is retried once with that answer's nonce and a new proof; a second
    /// one throws. The issued token must be bound to the key (<c>token_type</c> DPoP, <c>cnf.jkt</c>).
    /// </summary>
    internal static async Task<string> RunAsync(
        Http http,
        string gatewayUrl,
        string subjectToken,
        string subjectTokenType,
        string? tenantId,
        string? resourceGroup,
        TimeSpan timeout,
        HttpMessageInvoker? via,
        Prover? prover,
        DpopKey? key,
        CancellationToken cancellationToken)
    {
        var url = gatewayUrl + Path;
        var body = Encoding.ASCII.GetBytes(UrlEncode(Form(subjectToken, subjectTokenType)));
        var secrets = new List<string> { subjectToken };
        string? nonce = null;
        Answer answer;
        for (var attempt = 1; ; attempt++)
        {
            var headers = new List<KeyValuePair<string, string>> { new("Accept", "application/json") };
            if (tenantId is not null)
            {
                headers.Add(new("X-Tenant-ID", tenantId));
            }

            if (resourceGroup is not null)
            {
                headers.Add(new("X-Resource-Group", resourceGroup));
            }

            if (prover is not null)
            {
                var proof = prover.Proof("POST", url, accessToken: null, key: key, nonce: nonce);
                secrets.Add(proof);
                headers.Add(new("DPoP", proof));
            }

            var content = new ByteArrayContent(body);
            content.Headers.TryAddWithoutValidation("Content-Type", ContentType);
            answer = await http.SendAsync(HttpMethod.Post, url, "token exchange", timeout, headers, content, via: via, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (prover is null)
            {
                break;
            }

            var reason = prover.Observe(url, answer.Status, answer.Headers, answer.Body);
            nonce = Challenges.FreshNonce(answer.Headers);
            if (reason is null || attempt == 2 || nonce is null)
            {
                break;
            }
        }

        using var parsed = ParseObject(answer.Body);
        var root = parsed?.RootElement;
        if (answer.Status != 200)
        {
            throw Refusal(answer.Status, root, secrets);
        }

        if (root is not { } r || !r.TryGetProperty("access_token", out var t) || t.ValueKind != JsonValueKind.String || t.GetString() is not { Length: > 0 } token)
        {
            throw new WorkloadTokenException("the token exchange answered without an access_token", null, null, answer.Status);
        }

        if (prover is not null && key is not null)
        {
            CheckBound(r, token, key.Jkt, answer.Status);
        }

        return token;
    }

    private static void CheckBound(JsonElement body, string token, string jkt, int status)
    {
        if (!body.TryGetProperty("token_type", out var type) || type.ValueKind != JsonValueKind.String || !string.Equals(type.GetString(), "dpop", StringComparison.OrdinalIgnoreCase))
        {
            throw new WorkloadTokenException("the token exchange issued a token that is not bound to the DPoP key (token_type is not DPoP)", null, null, status);
        }

        var claims = Jwt.Claims(token, "issued token");
        if (!claims.TryGetProperty("cnf", out var cnf) || cnf.ValueKind != JsonValueKind.Object || Jwt.StringClaim(cnf, "jkt") != jkt)
        {
            throw new WorkloadTokenException("the token exchange issued a token whose cnf.jkt is not this key's thumbprint", null, null, status);
        }
    }

    private static JsonDocument? ParseObject(byte[] data)
    {
        try
        {
            var doc = JsonDocument.Parse(data);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                return doc;
            }

            doc.Dispose();
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static WorkloadTokenException Refusal(int status, JsonElement? body, List<string> secrets)
    {
        string? Member(string name) => body is { } b && b.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        var code = Member("brutor_code");
        var error = Member("error");
        if (code is null || error is null)
        {
            return new WorkloadTokenException($"the token exchange failed: HTTP {status}", null, null, status);
        }

        var message = $"the token exchange refused the request: HTTP {status} {error}, {code}";
        var description = Member("error_description");
        if (description is not null && description.StartsWith(code + ": ", StringComparison.Ordinal) && description.Length <= 300
            && !secrets.Any(s => description.Contains(s, StringComparison.Ordinal)))
        {
            message += $" ({description[(code.Length + 2)..]})";
        }

        return new WorkloadTokenException(message, code, error, status);
    }
}
