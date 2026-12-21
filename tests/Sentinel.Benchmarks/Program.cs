using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Toolchains.InProcess.Emit;

namespace Sentinel.Benchmarks;

public static class Program
{
    /// <summary>
    ///     Runs the benchmarks in-process. BenchmarkDotNet 0.15.8 cannot generate an out-of-process
    ///     project for net11.0 ("GetRuntimeVersion not implemented"), so the default job uses the
    ///     in-process emit toolchain. Example: <c>dotnet run -c Release -- --filter '*' --job short</c>.
    /// </summary>
    public static void Main(string[] args)
    {
        var config = ManualConfig.Create(DefaultConfig.Instance)
            .AddJob(Job.Default.WithToolchain(InProcessEmitToolchain.Instance).AsDefault())
            .WithOptions(ConfigOptions.DisableOptimizationsValidator);

        _ = BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args, config);
    }
}
