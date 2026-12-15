package agent

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

func TestLoadConfigAndAppMappings(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	yamlContent := `
agent_id: "vm-fx-01"
server_url: "https://karon.internal:8443/"
interval: 30s
app:
  name: "default-host-app"
  environment: "prod"
  team: "markets"
  owner: "ops@bank.io"
  business_unit: "Global Markets"
  criticality: "tier-1"
app_mappings:
  - path_prefix: "/opt/payments"
    app_name: "payments-api"
  - cmd_contains: "fraud-worker"
    app_name: "fraud-worker"
scan:
  scan_os_packages: true
  scan_served_dirs: true
  use_syft: false
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("KARON_API_KEY", "secret-123")
	t.Setenv("KARON_TEAM", "core-payments")

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ServerURL != "https://karon.internal:8443" {
		t.Fatalf("expected trimmed ServerURL, got %q", cfg.ServerURL)
	}
	if cfg.APIKey != "secret-123" {
		t.Fatalf("expected env override APIKey, got %q", cfg.APIKey)
	}
	if cfg.App.Team != "core-payments" {
		t.Fatalf("expected env override Team, got %q", cfg.App.Team)
	}
	if cfg.Interval != 30*time.Second {
		t.Fatalf("expected 30s interval, got %v", cfg.Interval)
	}

	// Verify path & cmdline app mappings
	if got := cfg.ResolveAppName("/opt/payments/v2", "java -jar app.jar"); got != "payments-api" {
		t.Fatalf("expected payments-api, got %q", got)
	}
	if got := cfg.ResolveAppName("/var/tmp", "python -m fraud-worker"); got != "fraud-worker" {
		t.Fatalf("expected fraud-worker, got %q", got)
	}
	if got := cfg.ResolveAppName("/other/dir", "node server.js"); got != "default-host-app" {
		t.Fatalf("expected default-host-app, got %q", got)
	}
}

func TestInspectJVMKotlinSpringBootAndTomcat(t *testing.T) {
	dir := t.TempDir()
	jarDir := filepath.Join(dir, "srv", "payments")
	if err := os.MkdirAll(jarDir, 0o755); err != nil {
		t.Fatal(err)
	}
	jarPath := filepath.Join(jarDir, "payments-service.jar")

	// Create a realistic Spring Boot + Kotlin fat JAR
	createSyntheticJar(t, jarPath, []string{
		"META-INF/MANIFEST.MF",
		"BOOT-INF/lib/kotlin-stdlib-1.9.22.jar",
		"BOOT-INF/lib/spring-boot-3.2.1.jar",
		"BOOT-INF/lib/log4j-core-2.14.1.jar",
		"BOOT-INF/lib/jackson-databind-2.15.2.jar",
	})

	crawler := NewProcessCrawler(DefaultConfig())
	crawler.versionCache["/opt/jdk/bin/java|-version"] = versionResult{
		version: "17.0.9",
		detail:  `openjdk version "17.0.9" 2023-10-17`,
	}

	pi := crawler.classifyProcess(
		101, "java", "/opt/jdk/bin/java",
		[]string{"/opt/jdk/bin/java", "-Xmx2g", "-jar", jarPath},
		"/opt/jdk/bin/java -Xmx2g -jar "+jarPath,
		dir,
	)
	if pi == nil {
		t.Fatal("expected JVM process to be classified")
	}
	if pi.Runtime != "kotlin" {
		t.Fatalf("expected kotlin runtime from JAR inspection, got %q", pi.Runtime)
	}
	if pi.RuntimeVersion != "17.0.9" {
		t.Fatalf("expected JVM version 17.0.9, got %q", pi.RuntimeVersion)
	}
	if !strings.Contains(pi.RuntimeDetail, "Kotlin 1.9.22") {
		t.Fatalf("expected Kotlin 1.9.22 in RuntimeDetail, got %q", pi.RuntimeDetail)
	}
	if pi.Framework != "Spring Boot 3.2.1" {
		t.Fatalf("expected Spring Boot 3.2.1 framework, got %q", pi.Framework)
	}
	if pi.ServedDir != jarDir {
		t.Fatalf("expected served dir %q, got %q", jarDir, pi.ServedDir)
	}
	if pi.Entrypoint != "payments-service.jar" {
		t.Fatalf("expected entrypoint payments-service.jar, got %q", pi.Entrypoint)
	}

	// Verify JAR dependency extraction
	jarDeps := extractJarDeps(jarPath, jarDir)
	if len(jarDeps) != 4 {
		t.Fatalf("expected 4 JAR deps, got %d", len(jarDeps))
	}

	// Test Apache Tomcat catalina.base detection
	tomcatDir := filepath.Join(dir, "opt", "tomcat")
	webappsDir := filepath.Join(tomcatDir, "webapps")
	_ = os.MkdirAll(webappsDir, 0o755)
	piTomcat := crawler.classifyProcess(
		102, "java", "/opt/jdk/bin/java",
		[]string{"/opt/jdk/bin/java", "-Dcatalina.base=" + tomcatDir, "org.apache.catalina.startup.Bootstrap", "start"},
		"java -Dcatalina.base="+tomcatDir+" org.apache.catalina.startup.Bootstrap start",
		tomcatDir,
	)
	if piTomcat.Framework != "Apache Tomcat" || piTomcat.ServedDir != webappsDir {
		t.Fatalf("expected Tomcat with webapps servedDir, got framework=%q dir=%q", piTomcat.Framework, piTomcat.ServedDir)
	}
}

func TestInspectNodeAndPythonServedDirs(t *testing.T) {
	dir := t.TempDir()

	// Node.js nested script -> should walk up to package.json root!
	nodeApp := filepath.Join(dir, "portal-web")
	distDir := filepath.Join(nodeApp, "dist", "server")
	_ = os.MkdirAll(distDir, 0o755)
	_ = os.WriteFile(filepath.Join(nodeApp, "package.json"), []byte(`{
		"name": "portal-web",
		"dependencies": { "next": "14.2.0", "axios": "^1.5.1" }
	}`), 0o600)
	_ = os.WriteFile(filepath.Join(distDir, "index.js"), []byte(`console.log("hi")`), 0o600)

	crawler := NewProcessCrawler(DefaultConfig())
	crawler.versionCache["/usr/local/bin/node|--version"] = versionResult{version: "v20.12.2", detail: "v20.12.2"}
	crawler.versionCache["/opt/venv/bin/python3|--version"] = versionResult{version: "3.11.8", detail: "Python 3.11.8"}

	piNode := crawler.classifyProcess(
		201, "node", "/usr/local/bin/node",
		[]string{"node", "--max-old-space-size=1024", filepath.Join(distDir, "index.js")},
		"node --max-old-space-size=1024 "+filepath.Join(distDir, "index.js"),
		dir,
	)
	if piNode == nil || piNode.Runtime != "nodejs" || piNode.RuntimeVersion != "20.12.2" {
		t.Fatalf("unexpected Node process: %+v", piNode)
	}
	if piNode.ServedDir != nodeApp {
		t.Fatalf("expected walked-up served_dir %q, got %q", nodeApp, piNode.ServedDir)
	}
	if piNode.Framework != "Next.js" {
		t.Fatalf("expected Next.js framework, got %q", piNode.Framework)
	}

	// Python FastAPI/Uvicorn app
	pyApp := filepath.Join(dir, "fraud-api")
	_ = os.MkdirAll(filepath.Join(pyApp, "app"), 0o755)
	_ = os.WriteFile(filepath.Join(pyApp, "requirements.txt"), []byte("fastapi==0.104.1\ncryptography==41.0.4\n"), 0o600)

	piPy := crawler.classifyProcess(
		202, "python3", "/opt/venv/bin/python3",
		[]string{"/opt/venv/bin/python3", "-m", "uvicorn", "app.main:app"},
		"/opt/venv/bin/python3 -m uvicorn app.main:app",
		filepath.Join(pyApp, "app"),
	)
	if piPy == nil || piPy.Runtime != "python" || piPy.RuntimeVersion != "3.11.8" {
		t.Fatalf("unexpected Python process: %+v", piPy)
	}
	if piPy.Framework != "Uvicorn/FastAPI" || piPy.ServedDir != pyApp {
		t.Fatalf("expected Uvicorn/FastAPI in %q, got framework=%q dir=%q", pyApp, piPy.Framework, piPy.ServedDir)
	}
}

func TestNativeSBOMExtractorsAndCycloneDX(t *testing.T) {
	dir := t.TempDir()

	// 1. package-lock.json (v3 format with scoped & unscoped packages)
	nodeDir := filepath.Join(dir, "node-svc")
	_ = os.MkdirAll(nodeDir, 0o755)
	_ = os.WriteFile(filepath.Join(nodeDir, "package-lock.json"), []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": { "name": "node-svc", "version": "1.0.0" },
			"node_modules/lodash": { "version": "4.17.20" },
			"node_modules/@nestjs/core": { "version": "10.3.1" }
		}
	}`), 0o600)

	// 2. requirements.txt
	pyDir := filepath.Join(dir, "py-svc")
	_ = os.MkdirAll(pyDir, 0o755)
	_ = os.WriteFile(filepath.Join(pyDir, "requirements.txt"), []byte("# comment\nDjango==4.2.7\nrequests==2.31.0\n"), 0o600)

	// 3. pom.xml
	javaDir := filepath.Join(dir, "java-svc")
	_ = os.MkdirAll(javaDir, 0o755)
	_ = os.WriteFile(filepath.Join(javaDir, "pom.xml"), []byte(`
		<project><dependencies>
			<dependency>
				<groupId>org.apache.logging.log4j</groupId>
				<artifactId>log4j-core</artifactId>
				<version>2.14.1</version>
			</dependency>
		</dependencies></project>
	`), 0o600)

	// 4. go.mod
	goDir := filepath.Join(dir, "go-svc")
	_ = os.MkdirAll(goDir, 0o755)
	_ = os.WriteFile(filepath.Join(goDir, "go.mod"), []byte(`
module example.com/go-svc

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/net v0.17.0 // indirect
)
`), 0o600)

	cfg := DefaultConfig()
	cfg.Scan.UseSyft = false
	cfg.Scan.ScanOSPackages = false
	collector := NewSBOMCollector(cfg)

	host := model.HostInfo{OSName: "Ubuntu", OSVersion: "22.04", OSDistro: "ubuntu", KernelVersion: "6.5.0"}
	procs := []model.ProcessInfo{
		{PID: 1, Runtime: "nodejs", RuntimeVersion: "20.11.0", ServedDir: nodeDir},
		{PID: 2, Runtime: "python", RuntimeVersion: "3.11.7", ServedDir: pyDir},
		{PID: 3, Runtime: "java", RuntimeVersion: "17.0.9", ServedDir: javaDir},
		{PID: 4, Runtime: "go", RuntimeVersion: "1.22.1", ServedDir: goDir},
	}

	bom, info := collector.Collect(host, procs)
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("unexpected BOM header: %s %s", bom.BOMFormat, bom.SpecVersion)
	}
	if len(info.ScannedPaths) != 4 {
		t.Fatalf("expected 4 scanned dirs, got %d", len(info.ScannedPaths))
	}

	purls := map[string]bool{}
	for _, c := range bom.Components {
		if c.PURL != "" {
			purls[c.PURL] = true
		}
	}

	expectedPURLs := []string{
		"pkg:npm/lodash@4.17.20",
		"pkg:npm/%40nestjs/core@10.3.1",
		"pkg:pypi/django@4.2.7",
		"pkg:pypi/requests@2.31.0",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		"pkg:golang/github.com/gin-gonic/gin@v1.9.1",
		"pkg:golang/golang.org/x/net@v0.17.0",
	}
	for _, want := range expectedPURLs {
		if !purls[want] {
			t.Errorf("missing expected PURL %q in SBOM (got %v)", want, purls)
		}
	}
}

func TestLinuxOSReleaseAndPackageParsers(t *testing.T) {
	dir := t.TempDir()

	// /etc/os-release parsing
	osRelPath := filepath.Join(dir, "os-release")
	_ = os.WriteFile(osRelPath, []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n"), 0o600)
	var hi model.HostInfo
	if !parseLinuxOSReleaseFile(osRelPath, &hi) {
		t.Fatal("expected parseLinuxOSReleaseFile to succeed")
	}
	if hi.OSDistro != "ubuntu" || hi.OSVersion != "22.04" || hi.OSName != "Ubuntu 22.04.4 LTS" {
		t.Fatalf("unexpected parsed OS info: %+v", hi)
	}

	// Debian dpkg status
	dpkgPath := filepath.Join(dir, "dpkg-status")
	_ = os.WriteFile(dpkgPath, []byte(`Package: openssl
Status: install ok installed
Version: 3.0.2-0ubuntu1.12

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0.0
`), 0o600)
	dpkgComps := parseDpkgStatus(dpkgPath, "ubuntu")
	if len(dpkgComps) != 1 || dpkgComps[0].Name != "openssl" {
		t.Fatalf("unexpected dpkg components: %+v", dpkgComps)
	}

	// Alpine apk installed
	apkPath := filepath.Join(dir, "apk-installed")
	_ = os.WriteFile(apkPath, []byte("P:musl\nV:1.2.4-r2\n\nP:openssl\nV:3.1.4-r5\n\n"), 0o600)
	apkComps := parseApkInstalled(apkPath)
	if len(apkComps) != 2 || apkComps[1].PURL != "pkg:apk/alpine/openssl@3.1.4-r5" {
		t.Fatalf("unexpected apk components: %+v", apkComps)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientSubmitGzipAndAuth(t *testing.T) {
	var capturedAuth, capturedEncoding string
	var decodedSnap model.Snapshot

	client := NewClient("http://karon.test", "my-secret-token")
	client.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			capturedAuth = r.Header.Get("Authorization")
			capturedEncoding = r.Header.Get("Content-Encoding")
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Fatalf("gzip reader: %v", err)
			}
			defer gz.Close()
			if err := json.NewDecoder(gz).Decode(&decodedSnap); err != nil {
				t.Fatalf("decode snapshot: %v", err)
			}
			return &http.Response{
				StatusCode: http.StatusAccepted,
				Body:       io.NopCloser(bytes.NewBufferString(`{"status":"accepted"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	err := client.Submit(context.Background(), &model.Snapshot{
		AgentID: "agent-1",
		App:     model.AppMeta{Name: "billing", Environment: "prod"},
	})
	if err != nil {
		t.Fatalf("Submit failed: %v", err)
	}
	if capturedAuth != "Bearer my-secret-token" || capturedEncoding != "gzip" {
		t.Fatalf("unexpected headers auth=%q encoding=%q", capturedAuth, capturedEncoding)
	}
	if decodedSnap.App.Name != "billing" {
		t.Fatalf("decoded snapshot mismatch: %+v", decodedSnap)
	}
}

func createSyntheticJar(t *testing.T, jarPath string, entries []string) {
	t.Helper()
	f, err := os.Create(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, name := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("placeholder"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReadFileCappedAndCacheReset(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small.json")
	big := filepath.Join(dir, "big.json")
	_ = os.WriteFile(small, []byte(`{"ok":true}`), 0o600)
	_ = os.WriteFile(big, bytes.Repeat([]byte("a"), 2048), 0o600)

	if data, err := readFileCapped(small, 1024); err != nil || len(data) == 0 {
		t.Fatalf("expected small file read to succeed, got err=%v", err)
	}
	if _, err := readFileCapped(big, 1024); err == nil {
		t.Fatal("expected oversized file read to be rejected by safety cap")
	}

	c := NewProcessCrawler(DefaultConfig())
	c.versionCache["test"] = versionResult{version: "1.0.0"}
	c.ResetCaches()
	if len(c.versionCache) != 0 || len(c.goInfoCache) != 0 {
		t.Fatal("expected ResetCaches to empty caches")
	}
}

func TestParseSyftCycloneDX16(t *testing.T) {
	// Real Syft v1.18.1 CycloneDX 1.6 JSON (note metadata.tools is an object, not an array)
	sample := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"metadata": {
			"tools": { "components": [{ "name": "syft", "version": "1.18.1" }] }
		},
		"components": [
			{ "type": "library", "name": "axios", "version": "1.5.1", "purl": "pkg:npm/axios@1.5.1" },
			{ "type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20" }
		]
	}`
	comps := parseSyftCycloneDX([]byte(sample), "/srv/demo-node-api")
	if len(comps) != 2 {
		t.Fatalf("expected 2 Syft CycloneDX 1.6 components, got %d", len(comps))
	}
	if comps[0].GetProperty("karon:scanner") != "syft" || comps[0].GetProperty("karon:source_dir") != "/srv/demo-node-api" {
		t.Fatalf("missing karon properties on parsed Syft component: %+v", comps[0])
	}
}

func TestExpandBracedEnv(t *testing.T) {
	t.Setenv("KARON_TEST_TOKEN", "s3cr3t-token")
	if got := expandBracedEnv("${KARON_TEST_TOKEN}"); got != "s3cr3t-token" {
		t.Fatalf("expected expanded token, got %q", got)
	}
	if got := expandBracedEnv("p@ss$word"); got != "p@ss$word" {
		t.Fatalf("expected literal $ to stay intact, got %q", got)
	}
	if got := expandBracedEnv("${KARON_UNSET_VAR_XYZ}"); got != "" {
		t.Fatalf("expected empty string for unset braced var, got %q", got)
	}
}
