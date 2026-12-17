package agent

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestTop10LanguagesProcessAndSBOM(t *testing.T) {
	crawler := NewProcessCrawler(DefaultConfig())

	t.Run("Rust binary + Axum framework + Cargo.lock PURLs", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"payments-engine\"\n[dependencies]\naxum = \"0.7\"\ntokio = \"1\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cargoLock := `version = 3

[[package]]
name = "hyper"
version = "0.14.27"

[[package]]
name = "openssl"
version = "0.10.55"
`
		if err := os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(cargoLock), 0o644); err != nil {
			t.Fatal(err)
		}
		binDir := filepath.Join(dir, "target", "release")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		fakeBin := filepath.Join(binDir, "payments-engine")
		if err := os.WriteFile(fakeBin, []byte("ELF...rustc version 1.82.0 (f6e511eec)...rust_begin_unwind..."), 0o755); err != nil {
			t.Fatal(err)
		}

		pi := crawler.classifyProcess(101, "payments-engine", fakeBin, []string{fakeBin}, fakeBin, dir)
		if pi == nil || pi.Runtime != "rust" {
			t.Fatalf("expected rust runtime, got %+v", pi)
		}
		if pi.RuntimeVersion != "1.82.0" {
			t.Fatalf("expected rustc 1.82.0, got %q", pi.RuntimeVersion)
		}
		if pi.Framework != "Axum" {
			t.Fatalf("expected Axum framework, got %q", pi.Framework)
		}
		if pi.ServedDir != dir {
			t.Fatalf("expected served_dir %q, got %q", dir, pi.ServedDir)
		}

		comps := extractNativeDirDeps(dir, dir)
		assertHasPURL(t, comps, "pkg:cargo/hyper@0.14.27", "crates.io")
		assertHasPURL(t, comps, "pkg:cargo/openssl@0.10.55", "crates.io")
	})

	t.Run("C and C++ project + Conan lock + vcpkg manifest", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "CMakeLists.txt"), []byte("cmake_minimum_required(VERSION 3.20)\nproject(order_matcher)\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		conanLock := `{
  "version": "0.5",
  "requires": [
    "openssl/3.0.12#abcdef123456",
    "zlib/1.3.1#987654fedcba"
  ]
}`
		if err := os.WriteFile(filepath.Join(dir, "conan.lock"), []byte(conanLock), 0o644); err != nil {
			t.Fatal(err)
		}
		vcpkg := `{
  "name": "order-matcher",
  "overrides": [{"name": "curl", "version": "8.6.0"}]
}`
		if err := os.WriteFile(filepath.Join(dir, "vcpkg.json"), []byte(vcpkg), 0o644); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(dir, "order-matcher")
		if err := os.WriteFile(bin, []byte("native-binary"), 0o755); err != nil {
			t.Fatal(err)
		}

		pi := crawler.classifyProcess(102, "order-matcher", bin, []string{bin}, bin, dir)
		if pi == nil || (pi.Runtime != "c" && pi.Runtime != "cpp") {
			t.Fatalf("expected c/cpp runtime, got %+v", pi)
		}
		if pi.Framework != "Conan" {
			t.Fatalf("expected Conan framework, got %q", pi.Framework)
		}

		comps := extractNativeDirDeps(dir, dir)
		assertHasPURL(t, comps, "pkg:conan/openssl@3.0.12", "Conan")
		assertHasPURL(t, comps, "pkg:conan/zlib@1.3.1", "Conan")
		assertHasPURL(t, comps, "pkg:generic/curl@8.6.0", "vcpkg")
	})

	t.Run("PHP Laravel framework + composer.lock PURLs", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "composer.json"), []byte(`{"require":{"laravel/framework":"^10.0"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		composerLock := `{"packages":[{"name":"laravel/framework","version":"v10.48.0"},{"name":"symfony/http-kernel","version":"v6.4.4"}]}`
		if err := os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(composerLock), 0o644); err != nil {
			t.Fatal(err)
		}

		pi := crawler.classifyProcess(103, "php-fpm", "/usr/sbin/php-fpm", []string{"php-fpm"}, "php-fpm: pool www", dir)
		if pi == nil || pi.Runtime != "php" || pi.Framework != "Laravel" {
			t.Fatalf("expected php + Laravel, got %+v", pi)
		}
		comps := extractNativeDirDeps(dir, dir)
		assertHasPURL(t, comps, "pkg:composer/laravel/framework@10.48.0", "Packagist")
		assertHasPURL(t, comps, "pkg:composer/symfony/http-kernel@6.4.4", "Packagist")
	})

	t.Run("Ruby Sidekiq/Rails + Gemfile.lock PURLs", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Gemfile"), []byte("source 'https://rubygems.org'\ngem 'rails'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		gemLock := `GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.2)
      racc (~> 1.4)
    rails (7.1.3)
      actionpack (= 7.1.3)

PLATFORMS
  ruby
`
		if err := os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte(gemLock), 0o644); err != nil {
			t.Fatal(err)
		}

		pi := crawler.classifyProcess(104, "ruby", "/usr/bin/ruby", []string{"ruby", "bin/sidekiq"}, "ruby bin/sidekiq", dir)
		if pi == nil || pi.Runtime != "ruby" || pi.Framework != "Sidekiq" {
			t.Fatalf("expected ruby + Sidekiq, got %+v", pi)
		}
		comps := extractNativeDirDeps(dir, dir)
		assertHasPURL(t, comps, "pkg:gem/rails@7.1.3", "RubyGems")
		assertHasPURL(t, comps, "pkg:gem/nokogiri@1.16.2", "RubyGems")
	})

	t.Run("Python Poetry, uv, and Pipfile lockfiles", func(t *testing.T) {
		dirPoetry := t.TempDir()
		poetryLock := "[[package]]\nname = \"FastAPI\"\nversion = \"0.110.0\"\n"
		_ = os.WriteFile(filepath.Join(dirPoetry, "poetry.lock"), []byte(poetryLock), 0o644)
		assertHasPURL(t, extractNativeDirDeps(dirPoetry, dirPoetry), "pkg:pypi/fastapi@0.110.0", "PyPI")

		dirUV := t.TempDir()
		uvLock := "[[package]]\nname = \"cryptography\"\nversion = \"42.0.5\"\n"
		_ = os.WriteFile(filepath.Join(dirUV, "uv.lock"), []byte(uvLock), 0o644)
		assertHasPURL(t, extractNativeDirDeps(dirUV, dirUV), "pkg:pypi/cryptography@42.0.5", "PyPI")

		dirPipenv := t.TempDir()
		pipenvLock := `{"default":{"Django":{"version":"==4.2.10"}}}`
		_ = os.WriteFile(filepath.Join(dirPipenv, "Pipfile.lock"), []byte(pipenvLock), 0o644)
		assertHasPURL(t, extractNativeDirDeps(dirPipenv, dirPipenv), "pkg:pypi/django@4.2.10", "PyPI")
	})

	t.Run("Scala JVM JAR detection + Gradle lockfile", func(t *testing.T) {
		dir := t.TempDir()
		jarPath := filepath.Join(dir, "trading-engine.jar")
		f, err := os.Create(jarPath)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		_, _ = zw.Create("lib/scala3-library_3-3.3.1.jar")
		_, _ = zw.Create("lib/akka-actor_3-2.8.5.jar")
		_ = zw.Close()
		_ = f.Close()

		pi := crawler.classifyProcess(105, "java", "/usr/bin/java", []string{"java", "-jar", jarPath}, "java -jar "+jarPath, dir)
		if pi == nil || pi.Runtime != "scala" {
			t.Fatalf("expected scala runtime, got %+v", pi)
		}
		if pi.Framework != "Akka / Pekko" {
			t.Fatalf("expected Akka / Pekko framework, got %q", pi.Framework)
		}

		gradleLock := "# Gradle lockfile\norg.springframework.boot:spring-boot-starter:3.2.5=compileClasspath,runtimeClasspath\nempty=\n"
		_ = os.WriteFile(filepath.Join(dir, "gradle.lockfile"), []byte(gradleLock), 0o644)
		assertHasPURL(t, extractNativeDirDeps(dir, dir), "pkg:maven/org.springframework.boot/spring-boot-starter@3.2.5", "Maven")
		// Also verify classpath pointing into /lib still resolves ../gradle.lockfile
		libDir := filepath.Join(dir, "lib")
		_ = os.MkdirAll(libDir, 0o755)
		assertHasPURL(t, extractNativeDirDeps(libDir, libDir), "pkg:maven/org.springframework.boot/spring-boot-starter@3.2.5", "Maven")
	})

	t.Run("TypeScript annotation on Node/tsx", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"fastify":"^4.26.0"}}`), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "tsconfig.json"), []byte(`{"compilerOptions":{"strict":true}}`), 0o644)
		pi := crawler.classifyProcess(106, "tsx", "/usr/local/bin/tsx", []string{"tsx", "src/server.ts"}, "tsx src/server.ts", dir)
		if pi == nil || pi.Runtime != "nodejs" || pi.Framework != "Fastify" {
			t.Fatalf("expected nodejs + Fastify, got %+v", pi)
		}
		if !strings.Contains(pi.RuntimeDetail, "TypeScript") {
			t.Fatalf("expected TypeScript detail annotation, got %q", pi.RuntimeDetail)
		}
	})

	t.Run("Swift Package.swift Vapor + Package.resolved", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "Package.swift"), []byte(`// swift-tools-version:5.9
dependencies: [.package(url: "https://github.com/vapor/vapor.git", from: "4.92.0")]`), 0o644)
		pkgRes := `{"pins":[{"identity":"vapor","location":"https://github.com/vapor/vapor.git","state":{"version":"4.92.0"}}]}`
		_ = os.WriteFile(filepath.Join(dir, "Package.resolved"), []byte(pkgRes), 0o644)
		bin := filepath.Join(dir, ".build", "release", "App")
		_ = os.MkdirAll(filepath.Dir(bin), 0o755)
		_ = os.WriteFile(bin, []byte("swift-app"), 0o755)

		pi := crawler.classifyProcess(107, "App", bin, []string{bin}, bin, dir)
		if pi == nil || pi.Runtime != "swift" || pi.Framework != "Vapor" {
			t.Fatalf("expected swift + Vapor, got %+v", pi)
		}
		assertHasPURL(t, extractNativeDirDeps(dir, dir), "pkg:swift/github.com/vapor/vapor@4.92.0", "SwiftURL")
	})

	t.Run("Elixir Phoenix BEAM + mix.lock", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "mix.exs"), []byte("defp deps, do: [{:phoenix, \"~> 1.7\"}]\n"), 0o644)
		mixLock := "%{\n  \"phoenix\": {:hex, :phoenix, \"1.7.11\", \"sha\", [:mix], [], \"hexpm\", \"sha2\"},\n}\n"
		_ = os.WriteFile(filepath.Join(dir, "mix.lock"), []byte(mixLock), 0o644)

		pi := crawler.classifyProcess(108, "beam.smp", "/usr/lib/erlang/erts/bin/beam.smp", []string{"beam.smp", "-S", "elixir", "mix", "phx.server"}, "beam.smp elixir mix phx.server", dir)
		if pi == nil || pi.Runtime != "elixir" || pi.Framework != "Phoenix" {
			t.Fatalf("expected elixir + Phoenix, got %+v", pi)
		}
		assertHasPURL(t, extractNativeDirDeps(dir, dir), "pkg:hex/phoenix@1.7.11", "Hex")
	})

	t.Run("System OS binaries are not falsely classified as C/C++ user apps", func(t *testing.T) {
		if isAppBinaryPath("/usr/bin/ls") || isAppBinaryPath("/System/Library/CoreServices/Finder") || isAppBinaryPath("/Applications/Safari.app/Contents/MacOS/Safari") {
			t.Fatalf("expected OS/desktop paths to be excluded from generic C/C++ detection")
		}
	})
}

func assertHasPURL(t *testing.T, comps []model.CycloneDXComponent, wantPURL, wantEco string) {
	t.Helper()
	for _, c := range comps {
		if c.PURL == wantPURL {
			if wantEco != "" && c.GetProperty("karon:ecosystem") != wantEco {
				t.Fatalf("for %s expected ecosystem %q, got %q", wantPURL, wantEco, c.GetProperty("karon:ecosystem"))
			}
			return
		}
	}
	t.Fatalf("expected component PURL %q not found in %+v", wantPURL, comps)
}
