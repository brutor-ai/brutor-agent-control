// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace Brutor.AgentAuth.Internal;

/// <summary>The server side of the DPoP dialogue as a client reads it: headers, nonces, challenges.</summary>
internal static class Challenges
{
    internal const string Token = "token";
    internal const string Resource = "resource";

    // A nonce longer than this is not one the gateway issues; it is never kept.
    internal const int MaxNonceChars = 1024;

    private const string Tchar = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    /// <summary>Every value of a header, case-insensitively.</summary>
    internal static List<string> HeaderValues(IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers, string name) =>
        headers.Where(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).SelectMany(h => h.Value).ToList();

    /// <summary>The nonce when it is one RFC 9449 allows (1*NQCHAR) and of a sane size; else null.</summary>
    internal static string? UsableNonce(string? value)
    {
        if (value is null || value.Length == 0 || value.Length > MaxNonceChars)
        {
            return null;
        }

        foreach (var c in value)
        {
            // NQCHAR = %x21 / %x23-5B / %x5D-7E
            if (!(c == '\x21' || (c >= '\x23' && c <= '\x5b') || (c >= '\x5d' && c <= '\x7e')))
            {
                return null;
            }
        }

        return value;
    }

    /// <summary>The last <c>DPoP-Nonce</c> of an answer, when it is a usable one.</summary>
    internal static string? FreshNonce(IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers)
    {
        var values = HeaderValues(headers, "DPoP-Nonce");
        return values.Count == 0 ? null : UsableNonce(values[^1].Trim());
    }

    /// <summary>The challenges of one <c>WWW-Authenticate</c> value: (scheme lower-cased, auth-params), RFC 9110 11.6.1.</summary>
    internal static List<(string Scheme, Dictionary<string, string> Params)> Parse(string value)
    {
        var output = new List<(string, Dictionary<string, string>)>();
        int i = 0, n = value.Length;
        while (i < n)
        {
            i = Skip(value, i, " \t,");
            var start = i;
            while (i < n && Tchar.Contains(value[i], StringComparison.Ordinal))
            {
                i++;
            }

            var token = value[start..i];
            if (token.Length == 0)
            {
                i++;
                continue;
            }

            var j = Skip(value, i, " \t");
            if (j < n && value[j] == '=')
            {
                (var param, i) = ParamValue(value, Skip(value, j + 1, " \t"));
                if (output.Count > 0)
                {
                    output[^1].Item2.TryAdd(token.ToLowerInvariant(), param);
                }
            }
            else
            {
                output.Add((token.ToLowerInvariant(), new Dictionary<string, string>(StringComparer.Ordinal)));
                i = j;
            }
        }

        return output;
    }

    private static int Skip(string value, int i, string chars)
    {
        while (i < value.Length && chars.Contains(value[i], StringComparison.Ordinal))
        {
            i++;
        }

        return i;
    }

    private static (string Value, int Next) ParamValue(string value, int i)
    {
        var n = value.Length;
        if (i < n && value[i] == '"')
        {
            i++;
            var sb = new StringBuilder();
            while (i < n && value[i] != '"')
            {
                if (value[i] == '\\' && i + 1 < n)
                {
                    i++;
                }

                sb.Append(value[i]);
                i++;
            }

            return (sb.ToString(), i + 1);
        }

        var start = i;
        while (i < n && !" \t,".Contains(value[i], StringComparison.Ordinal))
        {
            i++;
        }

        return (value[start..i], i);
    }

    /// <summary>The parameters of the <c>DPoP</c> challenge among <c>WWW-Authenticate</c> values, if there is one.</summary>
    internal static Dictionary<string, string>? DpopChallenge(IEnumerable<string> values)
    {
        foreach (var value in values)
        {
            foreach (var (scheme, parameters) in Parse(value))
            {
                if (scheme == "dpop")
                {
                    return parameters;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// The reason when the answer is <c>use_dpop_nonce</c> for that audience, else null. At the token
    /// exchange: 400 with a JSON body whose <c>error</c> is <c>use_dpop_nonce</c> (RFC 9449 section 8).
    /// On a governed route: 401 whose <c>WWW-Authenticate</c> holds a DPoP challenge with
    /// <c>error="use_dpop_nonce"</c> (section 9). The reason is the gateway's code (<c>unknown</c> when none).
    /// </summary>
    internal static string? NonceChallenge(string audience, int status, IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers, byte[]? body)
    {
        if (audience == Token)
        {
            return TokenChallenge(status, body);
        }

        if (status != 401)
        {
            return null;
        }

        var parameters = DpopChallenge(HeaderValues(headers, "WWW-Authenticate"));
        if (parameters is null || !parameters.TryGetValue("error", out var error) || error != "use_dpop_nonce")
        {
            return null;
        }

        return parameters.TryGetValue("error_description", out var description) && description.Length > 0 ? description : "unknown";
    }

    private static string? TokenChallenge(int status, byte[]? body)
    {
        if (status != 400 || body is null || body.Length == 0)
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("error", out var e) || e.ValueKind != JsonValueKind.String || e.GetString() != "use_dpop_nonce")
            {
                return null;
            }

            return root.TryGetProperty("brutor_code", out var code) && code.ValueKind == JsonValueKind.String && code.GetString() is { Length: > 0 } c ? c : "unknown";
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
