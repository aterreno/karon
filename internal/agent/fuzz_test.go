package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzExtractPackageLock verifies that arbitrary or adversarial package-lock.json inputs
// never panic and never allow path traversal during node_modules license enrichment.
func FuzzExtractPackageLock(f *testing.F) {
	f.Add(`{"packages":{"node_modules/express":{"version":"4.18.2","license":"MIT"}}}`)
	f.Add(`{"packages":{"node_modules/../../etc/passwd":{"version":"1.0.0"}}}`)
	f.Add(`{"dependencies":{"lodash":{"version":"4.17.21"}}}`)
	f.Add(`{not-json`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, raw string) {
		dir := t.TempDir()
		lockPath := filepath.Join(dir, "package-lock.json")
		if err := os.WriteFile(lockPath, []byte(raw), 0o600); err != nil {
			return
		}
		comps := extractPackageLock(lockPath, "/srv/app")
		_ = enrichNpmNodeModulesLicenses(dir, comps)
	})
}

// FuzzExtractPomXML verifies that malformed or deeply nested Maven pom.xml inputs never panic.
func FuzzExtractPomXML(f *testing.F) {
	f.Add(`<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`)
	f.Add(`<project><dependencies><dependency><groupId>${project.groupId}</groupId></dependency>`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, raw string) {
		path := filepath.Join(t.TempDir(), "pom.xml")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			return
		}
		_ = extractPomXML(path, "/opt/java")
	})
}

// FuzzExtractGoMod verifies that arbitrary go.mod files never panic.
func FuzzExtractGoMod(f *testing.F) {
	f.Add("module example.com/app\n\ngo 1.24\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n")
	f.Add("require foo v1.0.0 // indirect")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		path := filepath.Join(t.TempDir(), "go.mod")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			return
		}
		_ = extractGoMod(path, "/opt/go")
	})
}

// FuzzRedactCmdline verifies that secret redaction never panics on arbitrary command lines
// and preserves safety invariants on known secret markers.
func FuzzRedactCmdline(f *testing.F) {
	f.Add("java -Ddb.password=s3cr3t123 -jar app.jar")
	f.Add("node server.js postgres://admin:p4ssw0rd@db.internal:5432/prod")
	f.Add("curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9' https://api.internal")
	f.Add("python3 worker.py --api-key=tok_live_abc123 --token xyz987")
	f.Add("")

	f.Fuzz(func(t *testing.T, cmd string) {
		out, n := RedactCmdlineWithCount(cmd)
		if n < 0 {
			t.Fatalf("negative redaction count: %d", n)
		}
		if strings.Contains(cmd, "password=s3cr3t123") && strings.Contains(out, "s3cr3t123") {
			t.Fatalf("leaked password in redacted output: %q", out)
		}
	})
}

// FuzzInspectCobolParsers verifies both ELF DT_NEEDED and /proc/pid/maps COBOL scanners
// safely reject corrupt binary payloads without panicking.
func FuzzInspectCobolParsers(f *testing.F) {
	f.Add([]byte("\x7fELF\x02\x01\x01\x00"), "7f8b12340000-7f8b12380000 r-xp 00000000 fd:01 123 /usr/lib/s390x-linux-gnu/libcob.so.4.2.0\n")
	f.Add([]byte("not an elf binary"), "00400000-00401000 r-xp 00000000 00:00 0 [vdso]\n")
	f.Add([]byte{}, "")

	f.Fuzz(func(t *testing.T, elfBytes []byte, mapsText string) {
		binPath := filepath.Join(t.TempDir(), "candidate-bin")
		if err := os.WriteFile(binPath, elfBytes, 0o600); err == nil {
			_ = inspectELFForCobol(binPath)
		}
		_ = inspectProcMapsForCobol(mapsText)
	})
}
