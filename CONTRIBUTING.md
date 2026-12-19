# Contributing to Sentinel

Thanks for helping. Sentinel is a security library, so a small, well-tested change is easier to accept than a large one.

- **Found a vulnerability?** Do not open an issue or pull request. Follow the [security policy](SECURITY.md).
- **Have a question?** See [SUPPORT.md](SUPPORT.md).
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

Open an issue and agree on the approach before you work on:

- a new feature, package or dependency
- a change to the public API, default settings or the OpenAPI contract
- anything that affects token validation, proof validation, replay protection, sessions or cryptography

Typos, documentation fixes and small bug fixes can go straight to a pull request.

## Set up

You need Git and the exact [.NET SDK version in `global.json`](global.json). Docker is required only for the suites marked below.

```sh
git clone https://github.com/NikaNats/Sentinel.git
cd Sentinel
dotnet restore Sentinel.slnx --locked-mode
dotnet build Sentinel.slnx -c Release --no-restore -p:SkipGetBuildVersion=true -p:NBGV_Disable=true
```

Build in Release. It treats warnings as errors, as CI does.

## Test

Build first, then run the compiled suite with `dotnet vstest`:

```sh
dotnet vstest tests/Sentinel.Tests.Unit/bin/Release/net10.0/Sentinel.Tests.Unit.dll
```

To run one class, add `--TestCaseFilter:"FullyQualifiedName~ClassName"`.

Do not rely on plain `dotnet test`: some invocations run zero tests and exit with code 5. Check that the summary shows a total above zero.

| Suite | Needs Docker |
| --- | --- |
| `Unit`, `DPoP`, `Session`, `SSF`, `Concurrency` | No |
| `Security` | Only the chaos and Redis tests |
| `Integration`, `Acceptance`, `Sentinel.Contracts` | Yes |

Run the suites that cover your change. CI runs all of them. Setup for the Docker suites, including certificates, is in [AGENTS.md](AGENTS.md#test--read-this-first).

## Make the change

1. Fork the repository and branch from `main`.
2. Keep one topic per pull request.
3. Add a test that fails without your change. For security checks, also test that invalid input is rejected.
4. Format the files you changed: `dotnet format Sentinel.slnx --no-restore --include path/to/File.cs`. Leave unrelated files alone.
5. Update the files that depend on your change:

| If you change | Also update |
| --- | --- |
| Behavior that package users can see | `CHANGELOG.md` and the relevant guide in `docs/` |
| `docs/OPENAPI_3_1.yaml` | The baseline, with `python scripts/generate_openapi_baseline.py` (needs PyYAML) |
| A package version | `Directory.Packages.props` only, then run `dotnet restore Sentinel.slnx` and commit the lock files |
| A type that is serialized to JSON | The module's `*JsonContext.cs`, because reflection-based serialization is off |
| An acceptance scenario | The `.feature` file, not the generated `.feature.cs` |

### Security rules

- Fail closed. If a check cannot complete, reject the request.
- Do not weaken a default, an algorithm allow-list or a test to make a change pass.
- Never commit secrets, private keys or real tokens, including in tests and logs.
- Do not put tokens, proofs or personal data in log messages or error responses.

## Open the pull request

Fill in the template and explain why the change is needed. Commit subjects are short and imperative, for example `Reject proofs with a future iat`.

Every required check must pass before a merge. Changes that touch only documentation skip the heavy test jobs. A maintainer may ask for changes or decline a change that does not fit the project's scope.

## AI-assisted contributions

You may use AI tools. You are responsible for everything you submit:

- Say in the pull request which tool you used and for what. Spelling and autocomplete do not need disclosure.
- Read, understand and test the change yourself, and be ready to explain it in review.
- Do not submit issues, pull requests or vulnerability reports that no person has checked. They may be closed without review.
- Do not paste private vulnerability details or secrets into an AI tool.

## License

Sentinel uses the [Apache License 2.0](LICENSE). Under section 5 of the license, contributions you submit are covered by the same terms. Submit only work that you have the right to contribute.
