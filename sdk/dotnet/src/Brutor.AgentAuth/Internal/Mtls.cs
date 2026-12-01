// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Brutor.AgentAuth.Providers;

namespace Brutor.AgentAuth.Internal;

/// <summary>
/// Mutual TLS with the X.509-SVID of the SPIFFE Workload API. The SVID chain, its private key and the
/// trust bundles arrive on the Workload API's stream and are held in memory (an
/// <see cref="X509Certificate2"/> with its key, never a file the SDK writes). On Windows the key also
/// goes into a temporary key container of the user's key store, because SChannel, which makes the TLS
/// handshake outside this process, cannot use a key held only in process memory; the container is
/// deleted when the material is replaced (after the grace of its connections) or disposed. Every message is a rotation: the new
/// material is checked (the key matches the leaf, the bundles load) and replaces the old one, or is
/// refused with a warning while the last good material stays in use. Each material has its own
/// connection pool: after a rotation, new requests open new connections that present the new SVID
/// and trust only the new bundles. The server is verified against the gateway CA file when one is
/// set, otherwise against every bundle the Workload API returns, with standard host name checking;
/// with a pinned SPIFFE ID, the server leaf's URI SAN must be exactly it. TLS 1.3 at least.
/// </summary>
internal sealed partial class Material : IDisposable
{
    // The grace a replaced connection pool keeps for the responses still being read from it.
    private static readonly TimeSpan RetiredGrace = TimeSpan.FromMinutes(10);

    private readonly string _endpoint;
    private readonly TimeSpan _timeout;
    private readonly string? _caFile;
    private readonly string? _spiffeId;
    private readonly object _lock = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly List<(HttpMessageInvoker Invoker, X509Certificate2 Leaf, DateTimeOffset RetiredAt)> _retired = [];
    private Task? _started;
    private Current? _current;
    private bool _closed;

    [GeneratedRegex(@"\Aspiffe://[a-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SpiffeIdGrammar();

    internal Material(string endpoint, TimeSpan timeout, string? caFile, string? spiffeId)
    {
        _endpoint = endpoint;
        _timeout = timeout;
        _caFile = caFile;
        _spiffeId = spiffeId;
    }

    internal static string CheckSpiffeId(string value) =>
        SpiffeIdGrammar().IsMatch(value) ? value : throw new ArgumentException($"GatewaySpiffeId must be a SPIFFE ID (spiffe://<trust domain>/<path>), not \"{value}\"", nameof(value));

    private sealed record Current(X509Certificate2 Leaf, SslStreamCertificateContext Context, X509Certificate2Collection Trust, string Fingerprint, HttpMessageInvoker Invoker, string SpiffeId);

    internal string? SpiffeIdShown
    {
        get
        {
            lock (_lock)
            {
                return _current?.SpiffeId;
            }
        }
    }

    /// <summary>
    /// A copy of the current client certificate with its key, starting the stream on first use. The
    /// caller owns the copy: disposing it leaves the material in use untouched.
    /// </summary>
    internal async Task<X509Certificate2> CertificateAsync(CancellationToken ct)
    {
        await StartAsync(ct).ConfigureAwait(false);
        lock (_lock)
        {
            return new X509Certificate2(CurrentOrThrow().Leaf);
        }
    }

    /// <summary>The connection pool of the current material.</summary>
    internal async Task<HttpMessageInvoker> InvokerAsync(CancellationToken ct)
    {
        await StartAsync(ct).ConfigureAwait(false);
        return CurrentOrThrow().Invoker;
    }

    private Current CurrentOrThrow()
    {
        lock (_lock)
        {
            if (_closed || _current is null)
            {
                throw new WorkloadTokenException("this WorkloadAuth is disposed: its mTLS material was dropped");
            }

            return _current;
        }
    }

    private Task StartAsync(CancellationToken ct)
    {
        lock (_lock)
        {
            if (_closed)
            {
                throw new WorkloadTokenException("this WorkloadAuth is disposed: its mTLS material was dropped");
            }

            if (_started is null || _started.IsFaulted || _started.IsCanceled)
            {
                _started = FirstAsync();
            }

            return ct.CanBeCanceled ? _started.WaitAsync(ct) : _started;
        }
    }

    private async Task FirstAsync()
    {
        var api = ProviderLoader.Spiffe("mtls");
        var first = new TaskCompletionSource<X509SvidUpdate>(TaskCreationOptions.RunContinuationsAsynchronously);
        var watching = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        void OnUpdate(X509SvidUpdate update)
        {
            if (first.TrySetResult(update))
            {
                return;
            }

            try
            {
                Apply(update);
            }
            catch (WorkloadTokenException e)
            {
                Log.Instance.Warn($"Brutor.AgentAuth: an X.509-SVID or trust bundle update was not applied ({e.Message}); the last good material stays in use");
            }
        }

        void OnProblem(string why)
        {
            if (!first.Task.IsCompleted)
            {
                first.TrySetException(new WorkloadTokenException($"the SPIFFE Workload API gave no X.509-SVID ({why})"));
            }
            else
            {
                Log.Instance.Warn($"Brutor.AgentAuth: the SPIFFE Workload API stream stopped ({why}); it is opened again, the last good material stays in use");
            }
        }

        _ = api.WatchX509ContextAsync(_endpoint, OnUpdate, OnProblem, watching.Token);
        try
        {
            var update = await first.Task.WaitAsync(_timeout).ConfigureAwait(false);
            Apply(update);
        }
        catch (TimeoutException)
        {
            await watching.CancelAsync().ConfigureAwait(false);
            throw new WorkloadTokenException("the SPIFFE Workload API gave no X.509-SVID (timeout)");
        }
        catch
        {
            await watching.CancelAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal static X509Certificate2 LoadCertificate(ReadOnlySpan<byte> der) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadCertificate(der);
#else
        new(der);
#endif

    /// <summary>The certificates of a DER concatenation (an X.509-SVID chain or a bundle).</summary>
    internal static List<X509Certificate2> SplitDer(ReadOnlyMemory<byte> data)
    {
        var output = new List<X509Certificate2>();
        var span = data.Span;
        var i = 0;
        while (i < span.Length)
        {
            if (span[i] != 0x30 || i + 2 > span.Length)
            {
                throw new WorkloadTokenException("the SPIFFE Workload API sent a certificate that is not DER");
            }

            int first = span[i + 1];
            int len = first, header = 2;
            if ((first & 0x80) != 0)
            {
                var n = first & 0x7f;
                if (n < 1 || n > 4 || i + 2 + n > span.Length)
                {
                    throw new WorkloadTokenException("the SPIFFE Workload API sent a certificate that is not DER");
                }

                len = 0;
                for (var k = 0; k < n; k++)
                {
                    len = (len << 8) | span[i + 2 + k];
                }

                header = 2 + n;
            }

            if (len < 0 || i + header + len > span.Length)
            {
                throw new WorkloadTokenException("the SPIFFE Workload API sent a truncated certificate");
            }

            try
            {
                output.Add(LoadCertificate(span.Slice(i, header + len)));
            }
            catch (CryptographicException)
            {
                throw new WorkloadTokenException("the SPIFFE Workload API sent a certificate that does not load");
            }

            i += header + len;
        }

        return output;
    }

    private void Apply(X509SvidUpdate update)
    {
        var chain = SplitDer(update.CertificateChain);
        if (chain.Count == 0)
        {
            throw new WorkloadTokenException("the SPIFFE Workload API gave an X.509-SVID without a certificate");
        }

        var trust = _caFile is not null ? CaFromFile(_caFile) : CaFromBundles(update);
        var fingerprint = string.Join(",", chain.Select(c => c.GetCertHashString(HashAlgorithmName.SHA256))) + "|" + string.Join(",", trust.Select(c => c.GetCertHashString(HashAlgorithmName.SHA256)));
        lock (_lock)
        {
            if (_current?.Fingerprint == fingerprint)
            {
                return;
            }
        }

        var leaf = WithKey(chain[0], update.PrivateKey);
        var context = SslStreamCertificateContext.Create(leaf, new X509Certificate2Collection(chain.Skip(1).ToArray()), offline: true);
        var invoker = new HttpMessageInvoker(Handler(context, trust), disposeHandler: true);
        lock (_lock)
        {
            if (_closed)
            {
                invoker.Dispose();
                leaf.Dispose();
                return;
            }

            if (_current is not null)
            {
                _retired.Add((_current.Invoker, _current.Leaf, DateTimeOffset.UtcNow));
            }

            _current = new Current(leaf, context, trust, fingerprint, invoker, update.SpiffeId);
            DisposeExpiredLocked();
        }

        var identity = update.SpiffeId;
        Log.Instance.Debug($"Brutor.AgentAuth: mTLS material loaded for {identity}");
    }

    private void DisposeExpiredLocked()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var r in _retired.Where(r => now - r.RetiredAt > RetiredGrace).ToList())
        {
            r.Invoker.Dispose();
            r.Leaf.Dispose();
            _retired.Remove(r);
        }
    }

    private static X509Certificate2 WithKey(X509Certificate2 leaf, ReadOnlyMemory<byte> pkcs8)
    {
        try
        {
            var algorithm = leaf.GetKeyAlgorithm();
            X509Certificate2 withKey;
            if (algorithm == "1.2.840.10045.2.1")
            {
                using var ec = ECDsa.Create();
                ec.ImportPkcs8PrivateKey(pkcs8.Span, out _);
                withKey = leaf.CopyWithPrivateKey(ec);
            }
            else
            {
                using var rsa = RSA.Create();
                rsa.ImportPkcs8PrivateKey(pkcs8.Span, out _);
                withKey = leaf.CopyWithPrivateKey(rsa);
            }

            return OperatingSystem.IsWindows() ? ForSchannel(withKey) : withKey;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or InvalidOperationException)
        {
            throw new WorkloadTokenException("the X.509-SVID's private key does not load or does not match its certificate");
        }
    }

    /// <summary>
    /// The certificate again, its key in a key container of the user's key store. SChannel makes the
    /// handshake in LSASS, which cannot reach the ephemeral key that <c>CopyWithPrivateKey</c> leaves in
    /// this process ("The credentials supplied to the package were not recognized"); a PKCS#12 import
    /// gives it a key container. Without <see cref="X509KeyStorageFlags.PersistKeySet"/> the container is
    /// deleted when the certificate is disposed, and the key is not exportable from it.
    /// </summary>
    internal static X509Certificate2 ForSchannel(X509Certificate2 withKey)
    {
        using (withKey)
        {
            var pfx = withKey.Export(X509ContentType.Pkcs12);
            try
            {
#if NET9_0_OR_GREATER
                return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.DefaultKeySet);
#else
                return new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.DefaultKeySet);
#endif
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }
    }

    private static X509Certificate2Collection CaFromFile(string file)
    {
        var trust = new X509Certificate2Collection();
        try
        {
            trust.ImportFromPemFile(file);
        }
        catch (Exception e) when (e is System.IO.IOException or UnauthorizedAccessException)
        {
            throw new WorkloadTokenException($"the gateway CA file cannot be read ({e.GetType().Name})");
        }
        catch (CryptographicException)
        {
            throw new WorkloadTokenException("the gateway CA file holds a certificate that does not load");
        }

        return trust.Count == 0 ? throw new WorkloadTokenException("the gateway CA file holds no certificate") : trust;
    }

    private static X509Certificate2Collection CaFromBundles(X509SvidUpdate update)
    {
        var all = new SortedDictionary<string, X509Certificate2>(StringComparer.Ordinal);
        foreach (var bundle in new[] { update.Bundle }.Concat(update.FederatedBundles.Values))
        {
            foreach (var c in SplitDer(bundle))
            {
                all[Convert.ToHexString(c.RawData)] = c;
            }
        }

        return all.Count == 0
            ? throw new WorkloadTokenException("the SPIFFE Workload API returned no trust bundle to verify the gateway")
            : new X509Certificate2Collection(all.Values.ToArray());
    }

    private SocketsHttpHandler Handler(SslStreamCertificateContext context, X509Certificate2Collection trust) => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        SslOptions = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = SslProtocols.Tls13,
            ClientCertificateContext = context,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, certificate, presented, errors) => Verify(certificate, presented, errors, trust),
        },
    };

    /// <summary>The server's certificate: chained to the trust, its host name checked, its SPIFFE ID pinned.</summary>
    internal bool Verify(X509Certificate? certificate, X509Chain? presented, SslPolicyErrors errors, X509Certificate2Collection trust)
    {
        if (certificate is null || (errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0)
        {
            return false;
        }

        using var leaf = LoadCertificate(certificate.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(trust);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        if (presented is not null)
        {
            foreach (var element in presented.ChainElements)
            {
                chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        if (!chain.Build(leaf))
        {
            return false;
        }

        if (_spiffeId is null)
        {
            return true;
        }

        var found = UriSans(leaf);
        if (found.Count == 1 && found[0] == _spiffeId)
        {
            return true;
        }

        var names = found.Count > 0 ? string.Join(", ", found) : "no SPIFFE ID";
        Log.Instance.Warn($"Brutor.AgentAuth: the gateway's certificate names {names}, not the expected SPIFFE ID {_spiffeId}");
        return false;
    }

    internal static List<string> UriSans(X509Certificate2 certificate)
    {
        var output = new List<string>();
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509SubjectAlternativeNameExtension san)
            {
                // The .NET API enumerates DNS names and IP addresses only: read the URIs from the DER.
                var reader = new System.Formats.Asn1.AsnReader(san.RawData, System.Formats.Asn1.AsnEncodingRules.DER);
                var names = reader.ReadSequence();
                var uriTag = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 6);
                while (names.HasData)
                {
                    var tag = names.PeekTag();
                    if (tag == uriTag)
                    {
                        output.Add(names.ReadCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, uriTag));
                    }
                    else
                    {
                        names.ReadEncodedValue();
                    }
                }
            }
        }

        return output;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_closed)
            {
                return;
            }

            _closed = true;
            _stop.Cancel();
            _current?.Invoker.Dispose();
            _current?.Leaf.Dispose();
            _current = null;
            foreach (var r in _retired)
            {
                r.Invoker.Dispose();
                r.Leaf.Dispose();
            }

            _retired.Clear();
        }

        _stop.Dispose();
    }

    public override string ToString() => $"Material(spiffe_id={SpiffeIdShown ?? "none"}, closed={_closed})";
}
