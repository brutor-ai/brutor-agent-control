// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Diagnostics.CodeAnalysis;
using Brutor.AgentAuth.Providers;

namespace Brutor.AgentAuth.Internal;

/// <summary>The optional packages, found when a source needs them, with the install line when absent.</summary>
internal static class ProviderLoader
{
    private const string SpiffeType = "Brutor.AgentAuth.Spiffe.SpiffeWorkloadApi, Brutor.AgentAuth.Spiffe";
    private const string AwsType = "Brutor.AgentAuth.Aws.AwsRequestSigner, Brutor.AgentAuth.Aws";

    // Tests replace them; null finds the installed package.
    internal static ISpiffeWorkloadApi? SpiffeOverride { get; set; }

    internal static IAwsRequestSigner? AwsOverride { get; set; }

    [DynamicDependency(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor, "Brutor.AgentAuth.Spiffe.SpiffeWorkloadApi", "Brutor.AgentAuth.Spiffe")]
    [UnconditionalSuppressMessage("Trimming", "IL2057", Justification = "The type is kept by the DynamicDependency above when its package is referenced.")]
    internal static ISpiffeWorkloadApi Spiffe(string what) =>
        SpiffeOverride ?? Load<ISpiffeWorkloadApi>(SpiffeType, $"{what} needs the Brutor.AgentAuth.Spiffe package: dotnet add package Brutor.AgentAuth.Spiffe");

    [DynamicDependency(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor, "Brutor.AgentAuth.Aws.AwsRequestSigner", "Brutor.AgentAuth.Aws")]
    [UnconditionalSuppressMessage("Trimming", "IL2057", Justification = "The type is kept by the DynamicDependency above when its package is referenced.")]
    internal static IAwsRequestSigner Aws() =>
        AwsOverride ?? Load<IAwsRequestSigner>(AwsType, "the aws source needs the Brutor.AgentAuth.Aws package: dotnet add package Brutor.AgentAuth.Aws");

    [UnconditionalSuppressMessage("Trimming", "IL2057", Justification = "Kept by the callers' DynamicDependency.")]
    [UnconditionalSuppressMessage("Trimming", "IL2072", Justification = "Kept by the callers' DynamicDependency.")]
    internal static T Load<T>(string typeName, string missing)
        where T : class
    {
        Type? type;
        try
        {
            type = Type.GetType(typeName, throwOnError: false);
        }
        catch (Exception e) when (e is System.IO.FileLoadException or BadImageFormatException)
        {
            type = null;
        }

        if (type is null || Activator.CreateInstance(type) is not T provider)
        {
            throw new WorkloadTokenException(missing);
        }

        return provider;
    }
}
