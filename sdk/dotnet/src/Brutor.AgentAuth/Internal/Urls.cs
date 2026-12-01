// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Brutor.AgentAuth.Internal;

/// <summary>A URL that cannot be an <c>htu</c>. <see cref="Code"/>: query, fragment, userinfo, scheme or unparseable.</summary>
internal sealed class HtuException : ArgumentException
{
    internal HtuException(string code, string url)
        : base($"not a DPoP htu ({code})")
    {
        Code = code;
        Url = url;
    }

    internal string Code { get; }

    internal string Url { get; }
}

/// <summary>URLs as DPoP compares them (RFC 3986 normalisation), and which URLs are the gateway's.</summary>
internal static partial class Urls
{
    internal const string ExchangePath = "/v1/auth/token";

    private const string Unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    private const string SubDelims = "!$&'()*+,;=";

    [GeneratedRegex(@"\A([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?\z", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex UrlParts();

    [GeneratedRegex(@"\A(?:([A-Za-z][A-Za-z0-9+.-]*):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?\z", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex SplitParts();

    [GeneratedRegex(@"\A[0-9A-Fa-f:.]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv6Literal();

    internal readonly record struct SplitUrl(string Scheme, string Netloc, string Path);

    /// <summary>A URL in its parts, without any normalisation (no dot-segment removal, no re-encoding).</summary>
    internal static SplitUrl Split(string url)
    {
        var m = SplitParts().Match(url);
        return m.Success
            ? new SplitUrl(m.Groups[1].Value.ToLowerInvariant(), m.Groups[2].Value, m.Groups[3].Value)
            : new SplitUrl(string.Empty, string.Empty, string.Empty);
    }

    /// <summary>
    /// The URL as RFC 3986 sections 6.2.2 and 6.2.3 normalise it, as the gateway compares an <c>htu</c>:
    /// scheme and host lower-cased, the default port removed, percent-escapes of unreserved characters
    /// decoded and the others' hex upper-cased, an empty path made <c>/</c>. No dot-segment removal, no
    /// case folding of the path. A query, a fragment, userinfo or a scheme other than http and https is refused.
    /// </summary>
    internal static string NormaliseHtu(string url)
    {
        var m = UrlParts().Match(url);
        if (!m.Success)
        {
            throw new HtuException("unparseable", url);
        }

        var scheme = m.Groups[1].Value.ToLowerInvariant();
        int defaultPort = scheme switch
        {
            "http" => 80,
            "https" => 443,
            _ => throw new HtuException("scheme", url),
        };
        if (m.Groups[4].Success)
        {
            throw new HtuException("query", url);
        }

        if (m.Groups[5].Success)
        {
            throw new HtuException("fragment", url);
        }

        var authority = m.Groups[2].Value;
        if (authority.Contains('@', StringComparison.Ordinal))
        {
            throw new HtuException("userinfo", url);
        }

        var (name, port) = SplitAuthority(authority, url);
        var host = port is int p && p != defaultPort ? $"{name}:{p.ToString(CultureInfo.InvariantCulture)}" : name;
        var path = NormalisePath(m.Groups[3].Value, url);
        return $"{scheme}://{host}{(path.Length == 0 ? "/" : path)}";
    }

    private static (string Host, int? Port) SplitAuthority(string authority, string url)
    {
        string host;
        string rest;
        if (authority.StartsWith('['))
        {
            var end = authority.IndexOf(']', StringComparison.Ordinal);
            var literal = end < 0 ? string.Empty : authority[1..end];
            rest = end < 0 ? string.Empty : authority[(end + 1)..];
            if (end < 0 || literal.Length == 0 || !Ipv6Literal().IsMatch(literal) || !literal.Contains(':', StringComparison.Ordinal))
            {
                throw new HtuException("unparseable", url);
            }

            host = $"[{literal.ToLowerInvariant()}]";
        }
        else
        {
            var colon = authority.IndexOf(':', StringComparison.Ordinal);
            host = colon < 0 ? authority : authority[..colon];
            rest = colon < 0 ? string.Empty : authority[colon..];
            if (host.Length == 0 || !AllIn(host, Unreserved + SubDelims))
            {
                throw new HtuException("unparseable", url);
            }

            host = host.ToLowerInvariant();
        }

        if (rest.Length == 0 || rest == ":")
        {
            return (host, null);
        }

        var digits = rest[1..];
        if (!rest.StartsWith(':') || digits.Length == 0 || !AllIn(digits, "0123456789") || digits.Length > 5)
        {
            throw new HtuException("unparseable", url);
        }

        var port = int.Parse(digits, NumberStyles.None, CultureInfo.InvariantCulture);
        if (port > 65535)
        {
            throw new HtuException("unparseable", url);
        }

        return (host, port);
    }

    private static string NormalisePath(string path, string url)
    {
        var allowed = Unreserved + SubDelims + ":@/";
        var sb = new StringBuilder(path.Length);
        for (var i = 0; i < path.Length;)
        {
            var ch = path[i];
            if (ch == '%')
            {
                var hex = path.Substring(i + 1, Math.Min(2, path.Length - i - 1));
                if (hex.Length != 2 || !AllIn(hex, "0123456789abcdefABCDEF"))
                {
                    throw new HtuException("unparseable", url);
                }

                var decoded = (char)int.Parse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                sb.Append(Unreserved.Contains(decoded, StringComparison.Ordinal) ? decoded.ToString() : "%" + hex.ToUpperInvariant());
                i += 3;
                continue;
            }

            if (!allowed.Contains(ch, StringComparison.Ordinal))
            {
                throw new HtuException("unparseable", url);
            }

            sb.Append(ch);
            i += 1;
        }

        return sb.ToString();
    }

    private static bool AllIn(string text, string chars)
    {
        foreach (var c in text)
        {
            if (!chars.Contains(c, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary><c>scheme://host[:port]</c> of an http(s) URL, normalised; ArgumentException for anything else.</summary>
    internal static string Origin(string url)
    {
        var parts = Split(url);
        try
        {
            var normalised = NormaliseHtu($"{parts.Scheme}://{parts.Netloc}");
            return normalised[..^1];
        }
        catch (HtuException)
        {
            throw new ArgumentException("the URL is not an http or https URL with a host", nameof(url));
        }
    }
}

/// <summary>Which URLs are the gateway's: its origin, and below its path when it has one.</summary>
internal sealed class GatewayUrls
{
    internal GatewayUrls(string gatewayUrl)
    {
        Origin = Urls.Origin(gatewayUrl);
        Path = Urls.Split(gatewayUrl).Path.TrimEnd('/');
    }

    internal string Origin { get; }

    internal string Path { get; }

    /// <summary>The request path below the gateway's own path; ArgumentException when the URL is not on the gateway.</summary>
    internal string RelativePath(string url)
    {
        bool same;
        try
        {
            same = Urls.Origin(url) == Origin;
        }
        catch (ArgumentException)
        {
            same = false;
        }

        var path = Urls.Split(url).Path;
        if (path.Length == 0)
        {
            path = "/";
        }

        if (!same || (Path.Length > 0 && path != Path && !path.StartsWith(Path + "/", StringComparison.Ordinal)))
        {
            throw new ArgumentException("the URL is not on the gateway (GatewayUrl): the helper signs requests to the gateway only", nameof(url));
        }

        var relative = path[Path.Length..];
        return relative.Length == 0 ? "/" : relative;
    }

    internal bool IsExchange(string url)
    {
        try
        {
            return RelativePath(url) == Urls.ExchangePath;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
