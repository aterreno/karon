# Agent Rules (`internal/agent`)

- **Never hang on version probes**: All external binary invocations (`java -version`, `node --version`, `syft`, `rpm`) must use `exec.CommandContext` with a short timeout and cache results per `(exe, arg)`.
- **Keep `RuntimeVersion` concise**: Store a clean semver/version token in `ProcessInfo.RuntimeVersion` and put full banners or JVM+Kotlin details in `ProcessInfo.RuntimeDetail`.
- **Resolve true served folders**: Walk up to project manifests (`package.json`, `pyproject.toml`, `requirements.txt`, `pom.xml`) or JAR directories rather than blindly relying on `cwd`.
- **PURL correctness**: Scoped npm packages must percent-encode `@` as `%40` (e.g. `pkg:npm/%40nestjs/core@10.3.1`).
- **Unit tests**: Every new runtime detector or SBOM extractor requires offline unit tests in `internal/agent/agent_test.go` using `t.TempDir()` fixtures.
