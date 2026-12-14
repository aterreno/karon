---
name: add-runtime-detector
description: >-
  Step-by-step guide to add a new runtime, framework detector, or native SBOM
  extractor to karon-agent (e.g., Rust, Elixir/BEAM, Scala, .NET NuGet, Ruby
  Bundler, PHP Composer) with full unit and E2E test coverage.
---

# Adding a Runtime Detector & SBOM Extractor

Follow these steps whenever extending `karon-agent` to recognize a new runtime, framework, or dependency lockfile.

## 1. Process & Runtime Classification (`internal/agent/proc_crawler.go`)
1. Add a match case in `ProcessCrawler.classifyProcess` checking both `exeBase` and `baseName`.
2. Implement `inspect<Runtime>(pi *model.ProcessInfo, args []string)`:
   - Populate `pi.Runtime` (lowercase identifier, e.g. `rust`, `elixir`, `php`).
   - Extract exact version via `c.execVersion(pi.Exe, "<version-flag>")` (never shell out without a timeout/cache).
   - Resolve `pi.ServedDir` by inspecting entrypoint arguments and walking up via `findUpwards(...)` to the project manifest (`Cargo.toml`, `mix.exs`, `composer.json`, `Gemfile`, etc.).
   - Populate `pi.Entrypoint` and `pi.Framework` when detectable.

## 2. Native SBOM Extractor (`internal/agent/sbom.go`)
1. Add a fallback lockfile/manifest parser in `extractNativeDirDeps(dir)` (e.g. `Cargo.lock`, `Gemfile.lock`, `composer.lock`).
2. Emit valid CycloneDX 1.5 components with:
   - Spec-compliant `PURL` (e.g. `pkg:cargo/...`, `pkg:gem/...`, `pkg:composer/...`).
   - Properties `karon:source_dir`, `karon:ecosystem`, and `karon:scanner`.
3. Add the runtime PURL mapping in `runtimePURL` and ecosystem mapping in `ecosystemFromPURL`.

## 3. UI Badge Styling (`web/src/components/Badges.tsx`)
- Optionally add a distinct color style for the new runtime prefix in `RuntimeBadge`.

## 4. Verification
1. Add unit tests in `internal/agent/agent_test.go` using `t.TempDir()` fixtures for both process classification and SBOM PURL extraction.
2. Run `go test -v -race ./...` and `npm --prefix web test && npm --prefix web run build`.
3. Optionally add a sample workload under `testenv/apps/` and assert it in `scripts/e2e-local.sh`.
