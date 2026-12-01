// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>
/// A gateway that speaks DPoP (RFC 9449) as the real one does, on the fake server. It verifies every
/// proof (the signature with the header's key, typ, alg, htm, htu against the public URL, iat, ath, the
/// key's thumbprint against the token's cnf.jkt, jti reuse) and plays the nonce dialogue: a proof
/// without the current nonce of its audience is answered use_dpop_nonce; every answer carries
/// DPoP-Nonce. Its crypto is written here, independently of the helper's.
/// </summary>
internal sealed class FakeGateway
{
    internal const string ExchangePath = "/v1/auth/token";
    internal static readonly string[] ResourcePaths = ["/v1/chat/completions", "/v1/proxy/llm/models", "/v1/upload"];

    private readonly World _world;
    private readonly HashSet<string> _seenJti = [];
    private readonly object _lock = new();
    private int _counter;

    internal FakeGateway(FakeServer server, World world)
    {
        _world = world;
        server.Route("POST", ExchangePath, r => Exchange(r));
        foreach (var path in ResourcePaths)
        {
            foreach (var method in new[] { "GET", "POST", "PUT", "PATCH", "DELETE" })
            {
                server.Route(method, path, r => Resource(r));
            }
        }
    }

    internal string PublicUrl { get; set; } = "https://gw.example.com";

    internal Dictionary<string, string> Nonces { get; } = new() { ["token"] = "n1.token-0", ["resource"] = "n1.resource-0" };

    internal Dictionary<string, bool> RotateEveryAnswer { get; } = new() { ["token"] = false, ["resource"] = false };

    internal List<(JsonElement Header, JsonElement Payload, string Audience)> Proofs { get; } = [];

    internal List<string> Issued { get; } = [];

    internal string TokenType { get; set; } = "DPoP";

    internal bool Bind { get; set; } = true;

    /// <summary>The header and payload of an ES256 proof whose signature verifies with its own jwk.</summary>
    internal static (JsonElement Header, JsonElement Payload) Verify(string proof)
    {
        var parts = proof.Split('.');
        Assert.Equal(3, parts.Length);
        var (header, payload) = Fixtures.Decode(proof);
        Assert.Equal("dpop+jwt", header.GetProperty("typ").GetString());
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        var jwk = header.GetProperty("jwk");
        Assert.Equal(new[] { "crv", "kty", "x", "y" }, jwk.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        using var key = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = Fixtures.B64UrlDecode(jwk.GetProperty("x").GetString()!), Y = Fixtures.B64UrlDecode(jwk.GetProperty("y").GetString()!) },
        });
        var signature = Fixtures.B64UrlDecode(parts[2]);
        Assert.Equal(64, signature.Length);
        Assert.True(key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), "the proof's signature verifies with its jwk");
        return (header, payload);
    }

    /// <summary>RFC 7638: SHA-256 of the required members, sorted, no white space.</summary>
    internal static string Jkt(JsonElement jwk)
    {
        var required = jwk.GetProperty("kty").GetString() == "EC" ? new[] { "crv", "kty", "x", "y" } : ["crv", "kty", "x"];
        var canonical = "{" + string.Join(",", required.Select(k => $"\"{k}\":\"{jwk.GetProperty(k).GetString()}\"")) + "}";
        return Fixtures.B64Url(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    internal static string Ath(string token) => Fixtures.B64Url(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    internal string Rotate(string audience)
    {
        _counter++;
        Nonces[audience] = $"n1.{audience}-{_counter}";
        return Nonces[audience];
    }

    private string? Check(Recorded r, string audience, string? token)
    {
        lock (_lock)
        {
            if (RotateEveryAnswer[audience])
            {
                Rotate(audience);
            }

            var fields = r.HeaderAll("DPoP");
            if (fields.Count != 1)
            {
                return fields.Count == 0 ? "dpop_proof_missing" : "dpop_proof_multiple";
            }

            var (header, p) = Verify(fields[0]);
            Proofs.Add((header, p, audience));
            string? S(string name) => p.TryGetProperty(name, out var v) ? v.GetString() : null;
            var checks = new List<(bool Failed, string Reason)>
            {
                (S("htm") != r.Method, "dpop_htm"),
                (S("htu") != PublicUrl + r.Path, "dpop_htu"),
                (Math.Abs(_world.Now - p.GetProperty("iat").GetInt64()) > 60, "dpop_iat"),
                (S("nonce") is null, "use_dpop_nonce:dpop_nonce_missing"),
                (S("nonce") != Nonces[audience], "use_dpop_nonce:dpop_nonce_stale"),
            };
            if (token is not null)
            {
                var claims = Fixtures.Decode(token).Payload;
                checks.Add((S("ath") != Ath(token), "dpop_ath"));
                checks.Add((claims.GetProperty("cnf").GetProperty("jkt").GetString() != Jkt(header.GetProperty("jwk")), "dpop_key_mismatch"));
            }
            else if (p.TryGetProperty("ath", out _))
            {
                checks.Add((true, "dpop_ath_at_exchange"));
            }

            checks.Add((_seenJti.Contains(S("jti")!), "dpop_replayed"));
            foreach (var (failed, reason) in checks)
            {
                if (failed)
                {
                    return reason;
                }
            }

            _seenJti.Add(S("jti")!);
            return null;
        }
    }

    private Reply Exchange(Recorded r)
    {
        var reason = Check(r, "token", null);
        var headers = new Dictionary<string, string> { ["Cache-Control"] = "no-store", ["DPoP-Nonce"] = Nonces["token"] };
        if (reason is not null)
        {
            var (error, code) = reason.StartsWith("use_dpop_nonce:", StringComparison.Ordinal) ? ("use_dpop_nonce", reason["use_dpop_nonce:".Length..]) : ("invalid_dpop_proof", reason);
            return Reply.Json(400, new { error, error_description = $"{error}: {code}: refused.", brutor_code = code }, headers);
        }

        var claims = new JsonObject { ["sub"] = "agent-1", ["exp"] = _world.Now + 900, ["jti"] = $"t{Issued.Count}" };
        if (Bind)
        {
            claims["cnf"] = new JsonObject { ["jkt"] = Jkt(Proofs[^1].Header.GetProperty("jwk")) };
        }

        var token = Fixtures.JwtRaw(claims);
        lock (_lock)
        {
            Issued.Add(token);
        }

        return Reply.Json(200, new { access_token = token, issued_token_type = "urn:ietf:params:oauth:token-type:access_token", token_type = TokenType, expires_in = 900 }, headers);
    }

    private Reply Resource(Recorded r)
    {
        var authorization = r.Header("Authorization") ?? string.Empty;
        var space = authorization.IndexOf(' ', StringComparison.Ordinal);
        var scheme = space < 0 ? authorization : authorization[..space];
        var token = space < 0 ? string.Empty : authorization[(space + 1)..];
        bool known;
        lock (_lock)
        {
            known = Issued.Contains(token);
        }

        if (scheme != "DPoP" || !known)
        {
            return Reply.Json(401, new { }, new() { ["WWW-Authenticate"] = "DPoP algs=\"ES256 EdDSA\", error=\"invalid_token\"" });
        }

        var reason = Check(r, "resource", token);
        var headers = new Dictionary<string, string> { ["DPoP-Nonce"] = Nonces["resource"] };
        if (reason is null)
        {
            return Reply.Json(200, new { ok = true, path = r.Path, body = Encoding.UTF8.GetString(r.Body) }, headers);
        }

        if (reason.StartsWith("use_dpop_nonce:", StringComparison.Ordinal))
        {
            var code = reason["use_dpop_nonce:".Length..];
            headers["WWW-Authenticate"] = $"DPoP error=\"use_dpop_nonce\", error_description=\"{code}\", algs=\"ES256 EdDSA\"";
            return Reply.Json(401, new { code = "use_dpop_nonce", reason = code }, headers);
        }

        headers["WWW-Authenticate"] = $"DPoP algs=\"ES256 EdDSA\", error=\"invalid_dpop_proof\", error_description=\"{reason}\"";
        return Reply.Json(401, new { code = "invalid_dpop_proof", reason }, headers);
    }
}
