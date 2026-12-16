package agent

import (
	"archive/zip"
	"debug/buildinfo"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestProvenanceExtractionAndCredentialScrubbing(t *testing.T) {
	t.Run("Go buildinfo vcs.revision and module repo", func(t *testing.T) {
		pi := &model.ProcessInfo{Runtime: "go"}
		bi := &buildinfo.BuildInfo{
			Main: debug.Module{Path: "github.com/acme/checkout-svc"},
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "abcdef1234567890fedcba"},
			},
		}
		DetectProcessProvenance(pi, bi, nil)
		if pi.GitRepo != "https://github.com/acme/checkout-svc" {
			t.Fatalf("expected repo URL, got %q", pi.GitRepo)
		}
		if pi.GitCommit != "abcdef123456" {
			t.Fatalf("expected short commit sha, got %q", pi.GitCommit)
		}
	})

	t.Run("JVM JAR git.properties with credentials scrubbed", func(t *testing.T) {
		dir := t.TempDir()
		jarPath := filepath.Join(dir, "billing.jar")
		f, err := os.Create(jarPath)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		w, _ := zw.Create("BOOT-INF/classes/git.properties")
		_, _ = w.Write([]byte("git.remote.origin.url=https://ci-bot:ghp_topsecret123@github.com/acme/billing-api.git\ngit.commit.id.abbrev=9a8b7c6\n"))
		_ = zw.Close()
		_ = f.Close()

		pi := &model.ProcessInfo{Runtime: "java", ServedDir: dir, Entrypoint: "billing.jar"}
		DetectProcessProvenance(pi, nil, nil)
		if pi.GitRepo != "https://github.com/acme/billing-api" {
			t.Fatalf("expected sanitized repo without token, got %q", pi.GitRepo)
		}
		if pi.GitCommit != "9a8b7c6" {
			t.Fatalf("expected commit 9a8b7c6, got %q", pi.GitCommit)
		}
	})

	t.Run(".git/HEAD and .git/config scrubbing + container env OCI image", func(t *testing.T) {
		dir := t.TempDir()
		gitDir := filepath.Join(dir, ".git")
		_ = os.MkdirAll(filepath.Join(gitDir, "refs", "heads"), 0o755)
		_ = os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
		_ = os.WriteFile(filepath.Join(gitDir, "refs", "heads", "main"), []byte("11223344556677889900aabbcc\n"), 0o644)
		_ = os.WriteFile(filepath.Join(gitDir, "config"), []byte("[remote \"origin\"]\n\turl = git@github.com:acme/legacy-portal.git\n"), 0o644)

		pi := &model.ProcessInfo{Runtime: "nodejs", ServedDir: dir}
		DetectProcessProvenance(pi, nil, []string{"OCI_IMAGE=ghcr.io/acme/legacy-portal:2.1.0"})
		if pi.GitRepo != "https://github.com/acme/legacy-portal" {
			t.Fatalf("expected https repo from ssh remote, got %q", pi.GitRepo)
		}
		if pi.GitCommit != "112233445566" {
			t.Fatalf("expected commit 112233445566, got %q", pi.GitCommit)
		}
		if pi.ImageRef != "ghcr.io/acme/legacy-portal:2.1.0" {
			t.Fatalf("expected OCI image ref, got %q", pi.ImageRef)
		}
	})
}

func TestLicenseExtractionAcrossEcosystemsAndSyft(t *testing.T) {
	t.Run("package-lock.json & composer.lock SPDX licenses", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
			"lockfileVersion": 3,
			"packages": {
				"": { "name": "demo", "version": "1.0.0" },
				"node_modules/pdf-agpl": { "version": "2.0.1", "license": "AGPL-3.0" },
				"node_modules/lodash": { "version": "4.17.21", "license": "MIT" }
			}
		}`), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(`{
			"packages": [
				{ "name": "vendor/erp-core", "version": "v1.4.0", "license": ["GPL-3.0"] }
			]
		}`), 0o644)

		comps := extractNativeDirDeps(dir, dir)
		found := map[string]string{}
		for _, c := range comps {
			found[c.Name] = c.PrimaryLicense()
		}
		if found["pdf-agpl"] != "AGPL-3.0" {
			t.Fatalf("expected AGPL-3.0 on pdf-agpl, got %q", found["pdf-agpl"])
		}
		if found["lodash"] != "MIT" {
			t.Fatalf("expected MIT on lodash, got %q", found["lodash"])
		}
		if found["vendor/erp-core"] != "GPL-3.0" {
			t.Fatalf("expected GPL-3.0 on composer package, got %q", found["vendor/erp-core"])
		}
	})

	t.Run("Syft CycloneDX licenses[] preserved cleanly", func(t *testing.T) {
		raw := `{
			"bomFormat": "CycloneDX",
			"specVersion": "1.5",
			"components": [
				{
					"type": "library",
					"name": "itext7",
					"version": "7.2.5",
					"purl": "pkg:maven/com.itextpdf/itext7-core@7.2.5",
					"licenses": [{"license": {"id": "AGPL-3.0-only"}}]
				},
				{
					"type": "library",
					"name": "serde",
					"version": "1.0.197",
					"purl": "pkg:cargo/serde@1.0.197",
					"licenses": [{"expression": "MIT OR Apache-2.0"}]
				}
			]
		}`
		comps := parseSyftCycloneDX([]byte(raw), "/opt/app")
		if len(comps) != 2 {
			t.Fatalf("expected 2 components, got %d", len(comps))
		}
		if comps[0].PrimaryLicense() != "AGPL-3.0-only" {
			t.Fatalf("expected AGPL-3.0-only, got %q", comps[0].PrimaryLicense())
		}
		if comps[1].PrimaryLicense() != "MIT OR Apache-2.0" {
			t.Fatalf("expected MIT OR Apache-2.0, got %q", comps[1].PrimaryLicense())
		}
	})
}
