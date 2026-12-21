# Performance

These numbers come from `tests/Sentinel.Benchmarks` (BenchmarkDotNet, in-process toolchain, default job). They measure CPU work inside one process. They do not include network time, the Redis round trip for replay and nonce checks, token issuance or TLS. Measure end-to-end latency on your own infrastructure before you set an SLO; the [local latency sample](nuget-adoption.md#local-latency-sample) and the [load testing runbook](SRE_LOAD_TESTING_RUNBOOK.md) cover that.

## Results

Measured on 2026-12-21 with BenchmarkDotNet 0.15.8, .NET 11.0.1 (SDK 11.0.101), Linux Ubuntu 24.04, Intel Xeon 2.10 GHz, 4 cores.

### DPoP proof validation (ES256)

| Benchmark | Mean | StdDev | Allocated | Ratio |
| --- | ---: | ---: | ---: | ---: |
| Signature only (`JsonWebTokenHandler.ValidateTokenAsync`) | 95.4 µs | 3.8 µs | 4.75 KB | 1.00 |
| `Microsoft.IdentityModel.Dpop` 8.25.0 `DpopProofValidator.ValidateAsync` | 264.6 µs | 25.5 µs | 9.07 KB | 2.78 |
| Sentinel `DpopProofValidator.ValidateAsync` | 265.9 µs | 30.3 µs | 15.42 KB | 2.79 |

The baseline is the least a hand-written check can do: parse the proof and verify its signature with the embedded key. Sentinel additionally enforces the algorithm allow-list, `typ`, private-member rejection in `jwk`, `htm`/`htu` matching, the `iat` window, the `jti` replay reservation, nonce handling and the RFC 7638 thumbprint for key binding. Both validators get the same proof, access token and time window, and check `ath` and `cnf.jkt`. Their times are equal within the noise of this machine. The replay store accepts every `jti`, so its own cost is excluded; in production that is one Redis call.

At about 0.27 ms of CPU per request, one core validates roughly 3,700 proofs per second before any other work.

### Whole request through ASP.NET Core

One authorized GET through `TestServer`: no sockets, no TLS, and in-process stores in place of Redis.

| Benchmark | Mean | StdDev | Allocated |
| --- | ---: | ---: | ---: |
| `JwtBearer`, no DPoP | 286 µs | 17 µs | 24.2 KB |
| Client only: sign one proof | 135 µs | 19 µs | 9.8 KB |
| `JwtBearer` + `Microsoft.IdentityModel.Dpop`, [hand-built](../tests/Sentinel.Benchmarks/HandBuiltDpop.cs) | 1,045 µs | 21 µs | 49.5 KB |
| Sentinel | 1,151 µs | 44 µs | 72.3 KB |

The DPoP rows include the client's work of signing a proof. Requiring DPoP adds under 1 ms of CPU to a request, with either implementation. Sentinel costs about 10% more than the hand-built host and allocates more, because it also issues and consumes a server nonce, checks session and user revocation and enforces the default policy. The hand-built host does none of that.

### SD-JWT presentation verification

| Disclosures | Mean | StdDev | Allocated |
| ---: | ---: | ---: | ---: |
| 1 | 223.2 µs | 1.00 µs | 14.39 KB |
| 10 | 225.9 µs | 1.58 µs | 17.36 KB |
| 50 | 230.8 µs | 3.75 µs | 31.22 KB |

The cost is dominated by signature verification; each additional disclosure adds about 0.15 µs and 0.4 KB.

### Privacy-preserving IP hashing

| Benchmark | Mean | StdDev | Allocated |
| --- | ---: | ---: | ---: |
| Hash IPv4 address | 1.831 µs | 0.003 µs | 152 B |
| Hash IPv6 address | 1.850 µs | 0.010 µs | 152 B |

The 152 bytes are the returned hash string.

## Run the benchmarks

```sh
dotnet build tests/Sentinel.Benchmarks -c Release -p:SkipGetBuildVersion=true -p:NBGV_Disable=true
dotnet tests/Sentinel.Benchmarks/bin/Release/net11.0/Sentinel.Benchmarks.dll --filter '*'
```

Add `--job short` for a quick check. The program runs in-process because BenchmarkDotNet 0.15.8 cannot build an out-of-process project for `net11.0`. Compare runs only on the same machine and runtime.
