// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Tracing;

namespace Brutor.AgentAuth.Internal;

/// <summary>
/// The helper's only output: an <see cref="EventSource"/> named <c>Brutor-AgentAuth</c> (dotnet-trace,
/// an <see cref="EventListener"/>, OpenTelemetry). No event ever carries a token, a proof, a key or a
/// credential: callers pass literal text and non-secret values only.
/// </summary>
[EventSource(Name = "Brutor-AgentAuth")]
internal sealed class Log : EventSource
{
    internal static readonly Log Instance = new();

    private Log()
    {
    }

    [Event(1, Level = EventLevel.Verbose, Message = "{0}")]
    internal void Debug(string message)
    {
        if (IsEnabled(EventLevel.Verbose, EventKeywords.All))
        {
            WriteEvent(1, message);
        }
    }

    [Event(2, Level = EventLevel.Warning, Message = "{0}")]
    internal void Warn(string message)
    {
        if (IsEnabled(EventLevel.Warning, EventKeywords.All))
        {
            WriteEvent(2, message);
        }
    }
}
