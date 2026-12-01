// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Brutor.AgentAuth.Internal;

/// <summary>RFC 7638 thumbprints and the <c>ath</c> of a proof.</summary>
internal static class Thumbprints
{
    private static readonly Dictionary<string, string[]> Members = new(StringComparer.Ordinal)
    {
        ["EC"] = ["crv", "kty", "x", "y"],
        ["OKP"] = ["crv", "kty", "x"],
    };

    /// <summary>RFC 7638: the required members of the key, sorted, without white space.</summary>
    internal static string Input(JsonElement jwk)
    {
        string[]? members = null;
        if (jwk.ValueKind != JsonValueKind.Object || !jwk.TryGetProperty("kty", out var kty) || kty.ValueKind != JsonValueKind.String || !Members.TryGetValue(kty.GetString()!, out members)
            || members.Any(m => !jwk.TryGetProperty(m, out var v) || v.ValueKind != JsonValueKind.String))
        {
            throw new ArgumentException("no RFC 7638 thumbprint for this key: an EC or OKP public key is needed", nameof(jwk));
        }

        return "{" + string.Join(",", members.Select(m => $"{Quote(m)}:{Quote(jwk.GetProperty(m).GetString()!)}")) + "}";
    }

    /// <summary>RFC 7638 thumbprint (SHA-256, base64url): the <c>jkt</c> a bound token names in <c>cnf</c>.</summary>
    internal static string Compute(JsonElement jwk) => B64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(Input(jwk))));

    /// <summary>base64url(SHA-256(ASCII of the access token)).</summary>
    internal static string Ath(string accessToken) => B64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));

    // A JSON string as Python's json.dumps writes it by default: quotes, backslashes and control
    // characters escaped, every non-ASCII character as a \u escape.
    private static string Quote(string value)
    {
        var sb = new StringBuilder("\"");
        foreach (var c in value)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                default:
                    if (c < 0x20 || c > 0x7f)
                    {
                        sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(c);
                    }

                    break;
            }
        }

        return sb.Append('"').ToString();
    }
}

/// <summary>An ES256 (P-256) key pair, in memory only. Its string form names its thumbprint alone.</summary>
internal sealed class DpopKey : IDisposable
{
    private readonly ECDsa _key;

    private DpopKey(ECDsa key)
    {
        _key = key;
        var p = key.ExportParameters(includePrivateParameters: false);
        X = B64Url.Encode(p.Q.X);
        Y = B64Url.Encode(p.Q.Y);
        using var doc = JsonDocument.Parse(JwkJson);
        Jkt = Thumbprints.Compute(doc.RootElement);
    }

    internal string X { get; }

    internal string Y { get; }

    internal string Jkt { get; }

    internal string JwkJson => $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{X}\",\"y\":\"{Y}\"}}";

    internal static DpopKey Generate() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    /// <summary>
    /// A compact JWS: <c>typ: dpop+jwt</c>, the public <c>jwk</c>, a new <c>jti</c>, <c>htm</c>, <c>htu</c>,
    /// <c>iat</c>, <c>ath</c> when an access token is presented and <c>nonce</c> when one is held.
    /// </summary>
    internal string Proof(string method, string htu, long iat, string? accessToken, string? nonce)
    {
        if (string.IsNullOrEmpty(method))
        {
            throw new ArgumentException("a DPoP proof needs the request method", nameof(method));
        }

        var header = $"{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{JwkJson}}}";
        var payload = new JsonObject
        {
            ["jti"] = B64Url.Encode(RandomNumberGenerator.GetBytes(24)),
            ["htm"] = method,
            ["htu"] = Urls.NormaliseHtu(htu),
            ["iat"] = iat,
        };
        if (accessToken is not null)
        {
            payload["ath"] = Thumbprints.Ath(accessToken);
        }

        if (nonce is not null)
        {
            payload["nonce"] = nonce;
        }

        var json = payload.ToJsonString(new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        var signingInput = $"{B64Url.Encode(Encoding.UTF8.GetBytes(header))}.{B64Url.Encode(Encoding.UTF8.GetBytes(json))}";
        // IEEE P1363: r || s, 32 bytes each, the JWS ES256 form.
        var signature = _key.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{signingInput}.{B64Url.Encode(signature)}";
    }

    public override string ToString() => $"DpopKey(jkt={Jkt})";

    public void Dispose() => _key.Dispose();
}

/// <summary>The DPoP state of one <see cref="WorkloadAuth"/>: its key pair, its nonces, its <c>htu</c> rule.</summary>
internal sealed class Prover
{
    private readonly Func<long> _clock;
    private readonly ConcurrentDictionary<string, string> _nonces = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    private DpopKey? _key;

    internal Prover(string publicUrl, string gatewayUrl, Func<long> clock)
    {
        PublicUrl = Urls.NormaliseHtu(publicUrl).TrimEnd('/');
        Gateway = new GatewayUrls(gatewayUrl);
        _clock = clock;
    }

    internal string PublicUrl { get; }

    internal GatewayUrls Gateway { get; }

    internal string? CurrentJkt
    {
        get
        {
            lock (_lock)
            {
                return _key?.Jkt;
            }
        }
    }

    internal DpopKey Key()
    {
        lock (_lock)
        {
            return _key ??= DpopKey.Generate();
        }
    }

    internal bool IsCurrent(DpopKey key)
    {
        lock (_lock)
        {
            return ReferenceEquals(_key, key);
        }
    }

    internal void DropKey()
    {
        lock (_lock)
        {
            // The dropped key is not disposed: a proof being signed with it may still use it.
            _key = null;
        }
    }

    /// <summary><c>token</c> for the token exchange, <c>resource</c> for every other request.</summary>
    internal string Audience(string url)
    {
        try
        {
            return Gateway.RelativePath(url) == Urls.ExchangePath ? Challenges.Token : Challenges.Resource;
        }
        catch (ArgumentException)
        {
            return Challenges.Resource;
        }
    }

    /// <summary>The public URL followed by the request path (query and fragment removed), normalised.</summary>
    internal string Htu(string url) => Urls.NormaliseHtu(PublicUrl + Gateway.RelativePath(url));

    private string Slot(string url) => $"{Urls.Origin(url)} {Audience(url)}";

    internal string? CachedNonce(string url) => _nonces.TryGetValue(Slot(url), out var n) ? n : null;

    /// <summary>Keep the answer's <c>DPoP-Nonce</c> for the request's (origin, audience), when it is a valid one.</summary>
    internal void Remember(string url, IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers)
    {
        var nonce = Challenges.FreshNonce(headers);
        if (nonce is not null)
        {
            _nonces[Slot(url)] = nonce;
        }
    }

    /// <summary>Remember the answer's nonce; the reason when the answer is <c>use_dpop_nonce</c>.</summary>
    internal string? Observe(string url, int status, IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers, byte[]? body)
    {
        Remember(url, headers);
        return Challenges.NonceChallenge(Audience(url), status, headers, body);
    }

    /// <summary>A proof for this request: the cached nonce of its audience unless <paramref name="nonce"/> is given.</summary>
    internal string Proof(string method, string url, string? accessToken, DpopKey? key = null, string? nonce = null)
    {
        var htu = Htu(url);
        return (key ?? Key()).Proof(method, htu, _clock(), accessToken, nonce ?? CachedNonce(url));
    }

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"Prover(public_url={PublicUrl}, jkt={CurrentJkt ?? "none"})");
}
