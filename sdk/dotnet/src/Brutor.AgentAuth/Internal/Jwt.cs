// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Text.Json;

namespace Brutor.AgentAuth.Internal;

/// <summary>Reading a JWT's claims without verifying it: the helper is a client, the gateway verifies.</summary>
internal static class Jwt
{
    /// <summary>The payload of a compact JWT. <paramref name="what"/> names the token in the error, never its value.</summary>
    internal static JsonElement Claims(string token, string what)
    {
        var parts = token.Split('.');
        var body = parts.Length == 3 && parts[1].Length > 0 ? B64Url.Decode(parts[1]) : null;
        if (body is null)
        {
            throw new WorkloadTokenException($"the {what} is not a JWT");
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new WorkloadTokenException($"the {what} is not a JWT");
            }

            return doc.RootElement.Clone();
        }
        catch (Exception e) when (e is JsonException or FormatException)
        {
            throw new WorkloadTokenException($"the {what} is not a JWT");
        }
    }

    /// <summary>The <c>exp</c> claim, in epoch seconds.</summary>
    internal static double Expiry(JsonElement claims, string what)
    {
        if (!claims.TryGetProperty("exp", out var exp) || exp.ValueKind != JsonValueKind.Number || !exp.TryGetDouble(out var value) || !double.IsFinite(value))
        {
            throw new WorkloadTokenException($"the {what} has no exp claim");
        }

        return value;
    }

    internal static string? StringClaim(JsonElement claims, string name) =>
        claims.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
