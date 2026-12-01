// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Brutor.AgentAuth.Internal;
using Xunit;

namespace Brutor.AgentAuth.Tests;

/// <summary>
/// The packages as a whole: the environment registry, the shared fixtures as byte copies of the
/// gateway's, the vendored Workload API definition, the public API listings, and the guards that keep
/// secrets out of the helper's output.
/// </summary>
public sealed class PackageTests
{
    private static readonly string Root = FindRoot();
    private static readonly string Repo = Path.GetFullPath(Path.Combine(Root, "..", ".."));

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Brutor.AgentAuth.slnx")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("the solution directory is not above the test output");
    }

    private static string[] Sources(string sub = "src") =>
        Directory.GetFiles(Path.Combine(Root, sub), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal) && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .ToArray();

    [Fact]
    public void Env_registry_json_is_generated_from_the_registry() =>
        Assert.Equal(EnvRegistry.RegistryJson(), File.ReadAllText(Path.Combine(Root, "env_registry.json")));

    [Fact]
    public void The_registry_names_the_python_helpers_variables_in_order()
    {
        var python = JsonDocument.Parse(File.ReadAllText(Path.Combine(Repo, "sdk", "python", "brutor-agent-auth", "env_registry.json"))).RootElement;
        Assert.Equal(python.GetProperty("variables").EnumerateArray().Select(v => v.GetProperty("name").GetString()), EnvRegistry.Variables.Select(v => v.Key));
    }

    [Fact]
    public void The_registry_is_closed_and_an_empty_value_is_unset()
    {
        var env = new EnvRegistry(n => n == "BRUTOR_TENANT_ID" ? string.Empty : "x");
        Assert.Null(env.Read("BRUTOR_TENANT_ID"));
        Assert.Throws<ArgumentException>(() => env.Read("HOME"));
    }

    [Fact]
    public void Every_environment_read_goes_through_the_registry()
    {
        foreach (var file in Sources().Where(f => !f.EndsWith("EnvRegistry.cs", StringComparison.Ordinal)))
        {
            Assert.DoesNotContain("GetEnvironmentVariable", File.ReadAllText(file), StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("token_exchange_cases.json")]
    [InlineData("dpop_proof_cases.json")]
    public void The_shared_cases_are_byte_copies_of_the_gateways(string name)
    {
        var gateway = Path.Combine(Repo, "core-gateway", "tests", "fixtures", name);
        Assert.True(File.Exists(gateway), $"{gateway} is missing");
        Assert.Equal(File.ReadAllBytes(gateway), File.ReadAllBytes(Path.Combine(Root, "tests", "fixtures", name)));
    }

    [Fact]
    public void The_vendored_proto_is_the_recorded_upstream_file()
    {
        var protos = Path.Combine(Root, "src", "Brutor.AgentAuth.Spiffe", "Protos");
        var digest = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(protos, "workload.proto")))).ToLowerInvariant();
        Assert.Contains(digest, File.ReadAllText(Path.Combine(protos, "VENDORED.md")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Brutor.AgentAuth")]
    [InlineData("Brutor.AgentAuth.Spiffe")]
    [InlineData("Brutor.AgentAuth.Aws")]
    public void The_public_api_is_listed_and_shipped(string project)
    {
        var dir = Path.Combine(Root, "src", project);
        Assert.True(File.ReadAllLines(Path.Combine(dir, "PublicAPI.Shipped.txt")).Length > 2);
        Assert.Equal(new[] { "#nullable enable" }, File.ReadAllLines(Path.Combine(dir, "PublicAPI.Unshipped.txt")).Where(l => l.Length > 0));
    }

    [Fact]
    public void The_helper_depends_on_the_bcl_only()
    {
        var csproj = File.ReadAllText(Path.Combine(Root, "src", "Brutor.AgentAuth", "Brutor.AgentAuth.csproj"));
        var references = Regex.Matches(csproj, "<PackageReference Include=\"([^\"]+)\"([^>]*)>").Select(m => (m.Groups[1].Value, m.Groups[2].Value)).ToList();
        Assert.All(references, r => Assert.Contains("PrivateAssets=\"all\"", r.Item2, StringComparison.Ordinal));
    }

    [Fact]
    public void Every_source_file_carries_the_apache_header()
    {
        foreach (var file in Sources().Concat(Sources("tests")))
        {
            var lines = File.ReadLines(file).Take(2).ToArray();
            Assert.Equal(new[] { "// Copyright 2026 Brutor AI Ltd.", "// SPDX-License-Identifier: Apache-2.0" }, lines);
        }
    }

    [Fact]
    public void No_source_writes_anything_but_through_the_event_source()
    {
        foreach (var file in Sources())
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotMatch(new Regex(@"Console\.|Debug\.Write|Trace\.Write|ILogger"), text);
        }
    }

    [Fact]
    public void No_log_call_names_a_token_a_proof_a_key_or_a_header()
    {
        var call = new Regex(@"Log\.Instance\.(Debug|Warn)\((.*?)\);\s*$", RegexOptions.Multiline);
        foreach (var file in Sources())
        {
            foreach (Match m in call.Matches(File.ReadAllText(file)))
            {
                foreach (Match v in Regex.Matches(m.Groups[2].Value, @"\{([^{}]*)\}"))
                {
                    Assert.DoesNotMatch(new Regex("token|proof|key|header|credential|secret|svid|jwt", RegexOptions.IgnoreCase), v.Groups[1].Value.Replace("BrutorCode", string.Empty, StringComparison.Ordinal));
                }
            }
        }
    }
}
