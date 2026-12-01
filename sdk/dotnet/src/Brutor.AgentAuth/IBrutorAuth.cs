// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Brutor.AgentAuth;

/// <summary>What a client of the gateway needs from its credentials: headers per request, the answers back, a reset.</summary>
public interface IBrutorAuth
{
    /// <summary>
    /// The credential headers of one request (with DPoP, a proof for this method and URI: both are
    /// required), plus <c>X-Tenant-ID</c> and <c>X-Resource-Group</c> when set.
    /// </summary>
    Task<IReadOnlyDictionary<string, string>> GetHeadersAsync(HttpMethod? method = null, Uri? uri = null, CancellationToken cancellationToken = default);

    /// <summary>Keep the answer's <c>DPoP-Nonce</c>; true when the answer is <c>use_dpop_nonce</c> (send once more).</summary>
    bool Observe(Uri uri, int statusCode, IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers, byte[]? body = null);

    /// <summary>Drop the cached token (and the DPoP key pair): the next request gets new ones.</summary>
    void Invalidate();
}
