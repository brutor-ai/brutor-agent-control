// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Brutor.AgentAuth.Internal;

namespace Brutor.AgentAuth;

/// <summary>
/// A workload token for the gateway, from the platform the agent runs on, refreshed before it expires.
/// </summary>
/// <remarks>
/// <para>The source is <see cref="WorkloadAuthOptions.Source"/>, else <c>BRUTOR_WORKLOAD_SOURCE</c>, else
/// detected from the environment (SPIFFE, a token file, GitHub Actions; the cloud sources are never
/// guessed). Entra and AWS credentials are always exchanged at the gateway; the other sources with
/// <see cref="WorkloadAuthOptions.Exchange"/>.</para>
/// <para>With <see cref="WorkloadAuthOptions.Dpop"/>, the exchanged token is bound to an ES256 key pair held in
/// memory and every request proves the key (RFC 9449). With <see cref="WorkloadAuthOptions.Mtls"/>, every
/// connection made with <see cref="CreateHandler"/> presents the SPIFFE X.509-SVID (TLS 1.3 at least).</para>
/// <para>A token is reused until half its lifetime has passed or 60 seconds remain; one fetch runs at a
/// time; a failed refresh with 30 seconds or more left returns the current token; an expired token is
/// never returned. No token, proof, key or credential is ever logged or shown by <see cref="ToString"/>.</para>
/// </remarks>
public sealed class WorkloadAuth : IBrutorAuth, IDisposable, IAsyncDisposable
{
    // A token is reused until half its lifetime has passed or this many seconds remain.
    internal const double RefreshBeforeExpirySeconds = 60;

    // A failed refresh keeps the current token while it has at least this long left.
    internal const double KeepOnFailureSeconds = 30;

    private static readonly ConcurrentDictionary<WorkloadAuthOptions, WorkloadAuth> Shared = new();

    private readonly TimeProvider _time;
    private readonly EnvRegistry _env;
    private readonly SourceSettings _settings;
    private readonly GatewayUrls? _gateway;
    private readonly Prover? _prover;
    private readonly Material? _material;
    private readonly Http _http = new();
    private readonly SemaphoreSlim _fetching = new(1, 1);
    private readonly object _lock = new();
    private Cached? _cached;
    private long _generation;
    private bool _disposed;

    private sealed record Cached(string Token, double ExpiresAt, double RefreshAt, string? Subject);

    /// <summary>A workload token source with these options (null: every option from the environment).</summary>
    /// <param name="options">The options; null reads every one from its environment variable.</param>
    public WorkloadAuth(WorkloadAuthOptions? options = null)
        : this(options ?? new WorkloadAuthOptions(), TimeProvider.System, EnvRegistry.Process)
    {
    }

    internal WorkloadAuth(WorkloadAuthOptions options, TimeProvider time, EnvRegistry env)
    {
        ArgumentNullException.ThrowIfNull(options);
        _time = time;
        _env = env;
        if (string.IsNullOrEmpty(options.Audience))
        {
            throw new WorkloadTokenException("Audience must name the issuer's workload audience");
        }

        if (options.Timeout is { } given && given <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Timeout must be positive");
        }

        CheckCombinations(options);
        var exchange = options.Dpop ? true : options.Exchange;
        var chosen = options.Source ?? env.Read("BRUTOR_WORKLOAD_SOURCE") ?? Sources.Detect(env);
        if (!System.Linq.Enumerable.Contains(WorkloadSources.All, chosen))
        {
            throw new WorkloadTokenException($"unknown source \"{chosen}\"; one of {string.Join(", ", WorkloadSources.All)}");
        }

        if (WorkloadSources.ExchangeOnly(chosen))
        {
            if (exchange == false)
            {
                throw new WorkloadTokenException($"the {chosen} source authenticates only through the exchange");
            }

            exchange = true;
        }

        Source = chosen;
        Audience = options.Audience;
        Exchange = exchange == true;
        var gateway = Pick(options.GatewayUrl, "BRUTOR_GATEWAY_URL");
        GatewayUrl = gateway?.TrimEnd('/');
        TenantId = Pick(options.TenantId, "BRUTOR_TENANT_ID");
        ResourceGroup = Pick(options.ResourceGroup, "BRUTOR_RESOURCE_GROUP");
        AwsRegion = Pick(options.AwsRegion, "AWS_REGION");
        AwsStsFips = Flag(options.AwsStsFips, "BRUTOR_AWS_STS_FIPS_ENABLED");
        if (chosen == WorkloadSources.Aws && AwsStsFips)
        {
            Aws.StsHost(AwsRegion, fips: true); // refused here, where AWS has no FIPS endpoint
        }

        Timeout = options.Timeout ?? TimeoutFromEnvironment();
        if (Exchange && GatewayUrl is null)
        {
            throw new WorkloadTokenException("the token exchange needs the gateway: set GatewayUrl or BRUTOR_GATEWAY_URL");
        }

        _gateway = GatewayUrl is null ? null : new GatewayUrls(GatewayUrl);

        Dpop = options.Dpop;
        if (Dpop && GatewayUrl is not null)
        {
            var publicUrl = Pick(options.PublicUrl, "BRUTOR_GATEWAY_PUBLIC_URL") ?? GatewayUrl;
            try
            {
                Urls.NormaliseHtu(publicUrl);
            }
            catch (HtuException e)
            {
                throw new ArgumentException($"PublicUrl must be an http or https URL without query, fragment or userinfo ({e.Code})", nameof(options));
            }

            _prover = new Prover(publicUrl, GatewayUrl, () => _time.GetUtcNow().ToUnixTimeSeconds());
            PublicUrl = _prover.PublicUrl;
        }

        Mtls = options.Mtls;
        GatewayCaFile = Mtls ? Pick(options.GatewayCaFile, "BRUTOR_GATEWAY_CA_FILE") : null;
        var pinned = Mtls ? Pick(options.GatewaySpiffeId, "BRUTOR_GATEWAY_SPIFFE_ID") : null;
        GatewaySpiffeId = pinned is null ? null : Material.CheckSpiffeId(pinned);
        var socket = Pick(options.SpiffeSocket, "SPIFFE_ENDPOINT_SOCKET");
        if (Mtls)
        {
            if (GatewayUrl is not null && !GatewayUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("Mtls needs an https GatewayUrl (the gateway's mTLS listener)", nameof(options));
            }

            if (socket is null)
            {
                throw new WorkloadTokenException("mtls needs the SPIFFE Workload API: SpiffeSocket or SPIFFE_ENDPOINT_SOCKET");
            }

            _material = new Material(Sources.WorkloadEndpoint(socket), Timeout, GatewayCaFile, GatewaySpiffeId);
        }

        _settings = SourceSettingsFor(chosen, options);
    }

    /// <summary>The source in use.</summary>
    public string Source { get; }

    /// <summary>The issuer's workload audience.</summary>
    public string Audience { get; }

    /// <summary>Whether the workload credential is exchanged at the gateway for a Brutor token.</summary>
    public bool Exchange { get; }

    /// <summary>The gateway's base URL, without a trailing slash.</summary>
    public string? GatewayUrl { get; }

    /// <summary>Sent as <c>X-Tenant-ID</c>.</summary>
    public string? TenantId { get; }

    /// <summary>Sent as <c>X-Resource-Group</c>.</summary>
    public string? ResourceGroup { get; }

    /// <summary>The STS region of the <c>aws</c> source.</summary>
    public string? AwsRegion { get; }

    /// <summary>Whether the <c>aws</c> request is signed for the region's FIPS STS endpoint.</summary>
    public bool AwsStsFips { get; }

    /// <summary>Every request the helper makes itself, and the Workload API's first answer.</summary>
    public TimeSpan Timeout { get; }

    /// <summary>Whether tokens are bound to a key pair (DPoP).</summary>
    public bool Dpop { get; }

    /// <summary>With DPoP, the base of every proof's <c>htu</c>, normalised.</summary>
    public string? PublicUrl { get; }

    /// <summary>Whether the X.509-SVID is presented over mutual TLS.</summary>
    public bool Mtls { get; }

    /// <summary>With mTLS, the authorities of the gateway's certificate.</summary>
    public string? GatewayCaFile { get; }

    /// <summary>With mTLS, the SPIFFE ID the gateway's certificate must carry.</summary>
    public string? GatewaySpiffeId { get; }

    /// <summary>When the current token expires; the Unix epoch before the first token.</summary>
    public DateTimeOffset ExpiresAt
    {
        get
        {
            lock (_lock)
            {
                return DateTimeOffset.UnixEpoch.AddSeconds(_cached?.ExpiresAt ?? 0);
            }
        }
    }

    /// <summary>With DPoP, the RFC 7638 thumbprint of the key pair (the <c>cnf.jkt</c> of a bound token); else null.</summary>
    public string? DpopJkt => _prover?.Key().Jkt;

    internal Prover? ProverForTests => _prover;

    private double Now => _time.GetUtcNow().ToUnixTimeMilliseconds() / 1000.0;

    /// <summary>A token valid now, from one <see cref="WorkloadAuth"/> per distinct options for the whole process.</summary>
    /// <param name="options">The options; equal options share one instance and its cached token.</param>
    /// <param name="cancellationToken">Cancels the fetch.</param>
    public static Task<string> GetSharedTokenAsync(WorkloadAuthOptions options, CancellationToken cancellationToken = default) =>
        Shared.GetOrAdd(options, o => new WorkloadAuth(o)).GetTokenAsync(cancellationToken);

    internal static void ResetShared()
    {
        foreach (var auth in Shared.Values)
        {
            auth.Dispose();
        }

        Shared.Clear();
    }

    /// <summary>A token valid now; throws <see cref="WorkloadTokenException"/> rather than return an expired one.</summary>
    /// <param name="cancellationToken">Cancels the wait or the fetch.</param>
    public async Task<string> GetTokenAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        if (Fresh() is { } token)
        {
            return token;
        }

        await _fetching.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Another caller may have fetched while this one waited.
            if (Fresh() is { } fetched)
            {
                return fetched;
            }

            return await RefreshAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _fetching.Release();
        }
    }

    private string? Fresh()
    {
        lock (_lock)
        {
            return _cached is { } c && Now < c.RefreshAt ? c.Token : null;
        }
    }

    private async Task<string> RefreshAsync(CancellationToken ct)
    {
        long generation;
        lock (_lock)
        {
            generation = _generation;
        }

        var at = Now;
        (string Token, string? Subject, double ExpiresAt) fetched;
        try
        {
            fetched = await FetchAsync(at, ct).ConfigureAwait(false);
        }
        catch (WorkloadTokenException e)
        {
            lock (_lock)
            {
                var t = Now;
                if (_cached is { } current && generation == _generation && current.ExpiresAt - t >= KeepOnFailureSeconds)
                {
                    Log.Instance.Warn(string.Create(CultureInfo.InvariantCulture, $"Brutor.AgentAuth: refreshing the {Source} token failed ({e.BrutorCode ?? "no code"}); the current one has {(int)(current.ExpiresAt - t)} s left"));
                    return current.Token;
                }

                if (generation == _generation)
                {
                    _cached = null;
                }
            }

            throw;
        }

        var lifetime = fetched.ExpiresAt - at;
        var entry = new Cached(fetched.Token, fetched.ExpiresAt, Math.Min(at + (lifetime / 2), fetched.ExpiresAt - RefreshBeforeExpirySeconds), fetched.Subject);
        lock (_lock)
        {
            // An invalidate while this fetch ran: its token is not cached (it may be bound to a dropped key).
            if (generation == _generation)
            {
                _cached = entry;
            }
        }

        Log.Instance.Debug(string.Create(CultureInfo.InvariantCulture, $"Brutor.AgentAuth: new {Source} token{(Exchange ? " (exchanged)" : string.Empty)}, expires at {(long)entry.ExpiresAt} (in {(long)lifetime} s)"));
        return entry.Token;
    }

    private async Task<(string Token, string? Subject, double ExpiresAt)> FetchAsync(double at, CancellationToken ct)
    {
        string credential;
        try
        {
            credential = await Sources.FetchAsync(_settings, _env, _http, () => _time.GetUtcNow(), ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not WorkloadTokenException and not OperationCanceledException)
        {
            throw new WorkloadTokenException($"the {Source} source failed ({e.GetType().Name})");
        }

        string token, what;
        if (Exchange)
        {
            var subjectType = Internal.Exchange.SubjectTokenType(Source);
            if (subjectType != Internal.Exchange.AwsSignedRequestType && Jwt.Expiry(Jwt.Claims(credential, "workload token"), "workload token") <= at)
            {
                throw new WorkloadTokenException("the workload token has expired");
            }

            var overMtls = _material is not null && GatewayUrl!.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            token = await Internal.Exchange.RunAsync(
                _http,
                GatewayUrl!,
                credential,
                subjectType,
                TenantId,
                ResourceGroup,
                Timeout,
                overMtls ? await _material!.InvokerAsync(ct).ConfigureAwait(false) : null,
                _prover,
                _prover?.Key(),
                ct).ConfigureAwait(false);
            what = "issued token";
        }
        else
        {
            token = credential;
            what = "workload token";
        }

        var claims = Jwt.Claims(token, what);
        var expiresAt = Jwt.Expiry(claims, what);
        if (expiresAt <= Now)
        {
            throw new WorkloadTokenException($"the {what} has expired");
        }

        return (token, Jwt.StringClaim(claims, "sub"), expiresAt);
    }

    /// <inheritdoc/>
    public Task<IReadOnlyDictionary<string, string>> GetHeadersAsync(HttpMethod? method = null, Uri? uri = null, CancellationToken cancellationToken = default) =>
        RequestHeadersAsync(method?.Method, uri is null ? null : UrlOf(uri), nonce: null, cancellationToken);

    internal static string UrlOf(Uri uri) => uri.IsAbsoluteUri ? uri.AbsoluteUri : throw new ArgumentException("the URI must be absolute", nameof(uri));

    internal async Task<IReadOnlyDictionary<string, string>> RequestHeadersAsync(string? method, string? url, string? nonce, CancellationToken ct)
    {
        ThrowIfDisposed();
        if (url is not null && _gateway is not null)
        {
            _gateway.RelativePath(url); // ArgumentException off the gateway: credentials stay on it
            if (_gateway.IsExchange(url))
            {
                throw new ArgumentException("the token exchange is the helper's own request: it is not signed for callers", nameof(url));
            }
        }

        var output = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (_prover is not null)
        {
            if (string.IsNullOrEmpty(method) || url is null)
            {
                throw new ArgumentException("with Dpop, GetHeadersAsync needs the request's method and URI");
            }

            var (token, key) = await BoundAsync(ct).ConfigureAwait(false);
            output["Authorization"] = $"DPoP {token}";
            output["DPoP"] = _prover.Proof(method, url, token, key, nonce);
        }
        else if (!(Mtls && !Exchange))
        {
            output["Authorization"] = $"Bearer {await GetTokenAsync(ct).ConfigureAwait(false)}";
        }

        if (TenantId is not null)
        {
            output["X-Tenant-ID"] = TenantId;
        }

        if (ResourceGroup is not null)
        {
            output["X-Resource-Group"] = ResourceGroup;
        }

        return output;
    }

    // The token and the key it is bound to, read together (an invalidate cannot come between).
    private async Task<(string Token, DpopKey Key)> BoundAsync(CancellationToken ct)
    {
        while (true)
        {
            long generation;
            lock (_lock)
            {
                generation = _generation;
            }

            var token = await GetTokenAsync(ct).ConfigureAwait(false);
            var key = _prover!.Key();
            lock (_lock)
            {
                if (generation == _generation && _prover.IsCurrent(key))
                {
                    return (token, key);
                }
            }
        }
    }

    /// <summary>
    /// A DPoP proof for one request: <c>htu</c> is the public URL followed by the URI's path (query and
    /// fragment removed), <c>ath</c> binds the current token (none for the token exchange itself), and
    /// <c>nonce</c> is the last <c>DPoP-Nonce</c> the gateway sent for the request's origin and audience.
    /// </summary>
    /// <param name="method">The request's method.</param>
    /// <param name="uri">The request's URI.</param>
    /// <param name="cancellationToken">Cancels a token fetch the proof needs.</param>
    public async Task<string> CreateDpopProofAsync(HttpMethod method, Uri uri, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(uri);
        var prover = _prover ?? throw new InvalidOperationException("CreateDpopProofAsync needs Dpop = true");
        var url = UrlOf(uri);
        if (prover.Audience(url) == Challenges.Token)
        {
            return prover.Proof(method.Method, url, accessToken: null);
        }

        prover.Htu(url); // off the gateway: refused before any token is fetched
        var (token, key) = await BoundAsync(cancellationToken).ConfigureAwait(false);
        return prover.Proof(method.Method, url, token, key);
    }

    /// <inheritdoc/>
    public bool Observe(Uri uri, int statusCode, IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers, byte[]? body = null)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentNullException.ThrowIfNull(headers);
        var prover = _prover ?? throw new InvalidOperationException("Observe needs Dpop = true");
        return prover.Observe(UrlOf(uri), statusCode, headers, body) is not null;
    }

    internal string? ObserveAnswer(string url, int status, IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers) =>
        _prover?.Observe(url, status, headers, null);

    /// <summary>
    /// An <see cref="HttpMessageHandler"/> that signs every request to the gateway (and refuses any other
    /// URI), sends a <c>use_dpop_nonce</c> answer once more with its nonce, and with mTLS makes every
    /// connection with the current X.509-SVID. It never follows a redirect.
    /// </summary>
    public HttpMessageHandler CreateHandler()
    {
        ThrowIfDisposed();
        HttpMessageHandler inner = _material is not null
            ? new MtlsRouter(_material)
            : new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) };
        return new SigningHandler(this, inner);
    }

    /// <summary>
    /// With mTLS: a copy of the current X.509-SVID with its key (for a TLS client the handler does not
    /// serve). The caller owns the copy and may dispose it. Get it again after a rotation: on Windows the
    /// key lives in a temporary key container that is deleted once the replaced SVID's connections are done.
    /// </summary>
    /// <param name="cancellationToken">Cancels the wait for the Workload API's first answer.</param>
    public Task<X509Certificate2> GetClientCertificateAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return (_material ?? throw new InvalidOperationException("GetClientCertificateAsync needs Mtls = true")).CertificateAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public void Invalidate()
    {
        lock (_lock)
        {
            _generation++;
            _cached = null;
            _prover?.DropKey();
        }
    }

    /// <summary>Stops the Workload API stream and drops the mTLS material, the token and the key pair.</summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        Invalidate();
        _disposed = true;
        _material?.Dispose();
        _http.Dispose();
    }

    /// <inheritdoc cref="Dispose"/>
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    /// <summary>The source, the token's subject when known, its expiry, and whether DPoP and mTLS are on.</summary>
    public override string ToString()
    {
        Cached? cached;
        lock (_lock)
        {
            cached = _cached;
        }

        return string.Create(CultureInfo.InvariantCulture, $"WorkloadAuth(source={Source}, subject={cached?.Subject ?? "none"}, expires_at={(long)(cached?.ExpiresAt ?? 0)}, dpop={Dpop}, mtls={Mtls})");
    }

    internal void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    private string? Pick(string? value, string variable) => value is not null ? (value.Length == 0 ? null : value) : _env.Read(variable);

    /// <summary><c>BRUTOR_WORKLOAD_TIMEOUT_SECS</c> as a time; unset: ten seconds; anything but a positive, finite number of seconds is refused.</summary>
    private TimeSpan TimeoutFromEnvironment()
    {
        const string Variable = "BRUTOR_WORKLOAD_TIMEOUT_SECS";
        var text = _env.Read(Variable);
        if (text is null)
        {
            return TimeSpan.FromSeconds(10);
        }

        if (!double.TryParse(text, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var seconds)
            || !double.IsFinite(seconds) || seconds <= 0 || seconds > TimeSpan.MaxValue.TotalSeconds)
        {
            throw new WorkloadTokenException($"{Variable} must be a positive, finite number of seconds");
        }

        return TimeSpan.FromSeconds(seconds);
    }

    private bool Flag(bool? value, string variable)
    {
        if (value is { } v)
        {
            return v;
        }

        return _env.Read(variable) switch
        {
            null or "false" => false,
            "true" => true,
            _ => throw new WorkloadTokenException($"{variable} must be true or false"),
        };
    }

    private static void CheckCombinations(WorkloadAuthOptions o)
    {
        if (o.Dpop && o.Exchange == false)
        {
            throw new ArgumentException("Dpop = true proves the key at the token exchange: it cannot be used with Exchange = false", nameof(o));
        }

        if (o.PublicUrl is not null && !o.Dpop)
        {
            throw new ArgumentException("PublicUrl is the base of DPoP proofs: it applies with Dpop = true", nameof(o));
        }

        if ((o.GatewayCaFile is not null || o.GatewaySpiffeId is not null) && !o.Mtls)
        {
            throw new ArgumentException("GatewayCaFile and GatewaySpiffeId verify the gateway over mTLS: they apply with Mtls = true", nameof(o));
        }
    }

    private SourceSettings SourceSettingsFor(string chosen, WorkloadAuthOptions o)
    {
        string? Need(string? argument, string variable, string field)
        {
            var value = Pick(argument, variable);
            return value ?? throw new WorkloadTokenException($"the {chosen} source needs {field} or {variable}");
        }

        return new SourceSettings(
            chosen,
            Audience,
            Timeout,
            chosen == WorkloadSources.File ? Need(o.TokenFile, "BRUTOR_WORKLOAD_TOKEN_FILE", "TokenFile") : null,
            chosen == WorkloadSources.Spiffe ? Sources.WorkloadEndpoint(Need(o.SpiffeSocket, "SPIFFE_ENDPOINT_SOCKET", "SpiffeSocket")!) : null,
            chosen == WorkloadSources.Entra ? Need(o.EntraResource, "BRUTOR_ENTRA_RESOURCE", "EntraResource") : null,
            chosen == WorkloadSources.Aws ? Need(o.AwsServerId, "BRUTOR_AWS_SERVER_ID", "AwsServerId") : null,
            AwsRegion,
            AwsStsFips);
    }
}
