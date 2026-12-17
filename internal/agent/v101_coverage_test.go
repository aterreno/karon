package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestOSInfoParsingAndPlatformDetection(t *testing.T) {
	tmp := t.TempDir()
	osRel := filepath.Join(tmp, "os-release")
	_ = os.WriteFile(osRel, []byte("ID=\"rocky\"\nPRETTY_NAME=\"Rocky Linux 8.10 (Green Obsidian)\"\nVERSION_ID=\"8.10\"\n"), 0o600)

	var info model.HostInfo
	if !parseLinuxOSReleaseFile(osRel, &info) {
		t.Fatal("expected parseLinuxOSReleaseFile to succeed")
	}
	if info.OSDistro != "rocky" || info.OSVersion != "8.10" {
		t.Fatalf("unexpected parsed os-release: %+v", info)
	}

	// Test explicit KARON_PLATFORM override & K8s env detection
	t.Setenv("KARON_PLATFORM", "vmware")
	info2 := model.HostInfo{}
	detectPlatform(&info2)
	if info2.Platform != "vmware" {
		t.Fatalf("expected KARON_PLATFORM=vmware, got %q", info2.Platform)
	}

	t.Setenv("KARON_PLATFORM", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("POD_NAMESPACE", "commerce")
	t.Setenv("POD_NAME", "checkout-01")
	t.Setenv("NODE_NAME", "eks-node-01")
	info3 := model.HostInfo{}
	detectPlatform(&info3)
	if info3.Platform != "kubernetes" || info3.K8sNamespace != "commerce" || info3.K8sNode != "eks-node-01" {
		t.Fatalf("unexpected k8s host info: %+v", info3)
	}

	live := CollectHostInfo()
	if live.Hostname != "eks-node-01" || live.MachineID != "k8s-node/eks-node-01" || live.OS == "" || live.Arch == "" {
		t.Fatalf("CollectHostInfo returned unexpected k8s host info: %+v", live)
	}
}

func TestSBOMMultiPodSameServedDirAttribution(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
		"name": "checkout-svc",
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "checkout-svc", "version": "1.0.0"},
			"node_modules/lodash": {"version": "4.17.15"}
		}
	}`), 0o600)

	cfg := DefaultConfig()
	cfg.Scan.UseSyft = false
	cfg.Scan.ScanOSPackages = false
	cfg.Scan.ScanServedDirs = true
	sc := NewSBOMCollector(cfg)

	procs := []model.ProcessInfo{
		{PID: 1001, AppName: "gke-pricing-py", Runtime: "python", RuntimeVersion: "3.11.18", ServedDir: dir},
		{PID: 1002, AppName: "gke-checkout-node", Runtime: "nodejs", RuntimeVersion: "20.20.2", ServedDir: dir},
	}
	bom, _ := sc.Collect(model.HostInfo{Hostname: "gke-node-1"}, procs)

	var gotPricingLodash, gotCheckoutLodash, gotCheckoutNode bool
	for _, c := range bom.Components {
		appProp := c.GetProperty("karon:app")
		if c.Name == "lodash" && appProp == "gke-pricing-py" {
			gotPricingLodash = true
		}
		if c.Name == "lodash" && appProp == "gke-checkout-node" {
			gotCheckoutLodash = true
		}
		if c.Name == "nodejs" && appProp == "gke-checkout-node" {
			gotCheckoutNode = true
		}
	}
	if !gotPricingLodash || !gotCheckoutLodash || !gotCheckoutNode {
		t.Fatalf("expected both pods sharing ServedDir=%s to receive app-tagged components, got pricingLodash=%v checkoutLodash=%v checkoutNode=%v comps=%+v",
			dir, gotPricingLodash, gotCheckoutLodash, gotCheckoutNode, bom.Components)
	}
}

func TestK8sMapperRefreshAndClassifyProcesses(t *testing.T) {
	cid := "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01"
	podHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sa-token" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"billing-7b9f8c6d5-x9z2k","namespace":"finops"},"status":{"containerStatuses":[{"name":"app","containerID":"containerd://` + cid + `","image":"ghcr.io/acme/billing:1.0.0"}]}}]}`))
	})
	mapper := &K8sPodMapper{
		apiBaseURL: "https://k8s.mock.local",
		nodeName:   "node-1",
		token:      "sa-token",
		httpClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				podHandler.ServeHTTP(rec, req)
				return rec.Result(), nil
			}),
		},
		byCID: map[string]K8sPodMeta{},
	}
	if err := mapper.Refresh(context.Background()); err != nil {
		t.Fatalf("K8sPodMapper.Refresh: %v", err)
	}
	if meta, ok := mapper.byCID[cid]; !ok || meta.AppName != "billing" || meta.Team != "finops" {
		t.Fatalf("unexpected refreshed K8s pod meta: ok=%v meta=%+v", ok, meta)
	}
	// Cached second Refresh returns nil immediately
	if err := mapper.Refresh(context.Background()); err != nil {
		t.Fatalf("cached Refresh: %v", err)
	}

	// Test ProcessCrawler classifyProcess across diverse enterprise runtimes & datastores
	cfg := DefaultConfig()
	cfg.Scan.ExcludePaths = []string{"/excluded/path"}
	crawler := NewProcessCrawler(cfg)
	if !crawler.isExcluded("/excluded/path/bin", "", "") {
		t.Fatal("expected isExcluded=true")
	}

	cases := []struct {
		name    string
		exe     string
		args    []string
		wantRT  string
	}{
		{"postgres", "/usr/lib/postgresql/bin/postgres", []string{"postgres", "-D", "/var/lib/pg"}, "postgres"},
		{"redis-server", "/usr/bin/redis-server", []string{"redis-server", "*:6379"}, "redis"},
		{"mysqld", "/usr/sbin/mysqld", []string{"mysqld"}, "mysql"},
		{"mongod", "/usr/bin/mongod", []string{"mongod"}, "mongodb"},
		{"nginx", "/usr/sbin/nginx", []string{"nginx", "-g", "daemon off;"}, "nginx"},
		{"bun", "/usr/local/bin/bun", []string{"bun", "run", "server.ts"}, "bun"},
		{"deno", "/usr/local/bin/deno", []string{"deno", "run", "main.ts"}, "deno"},
		{"beam.smp", "/usr/lib/erlang/bin/beam.smp", []string{"beam.smp", "--", "-pa", "/usr/lib/elixir/ebin", "-extra", "phx.server"}, "elixir"},
	}
	for _, tc := range cases {
		pi := crawler.classifyProcess(100, tc.name, tc.exe, tc.args, strings.Join(tc.args, " "), "/tmp")
		if pi == nil || pi.Runtime != tc.wantRT {
			t.Errorf("classifyProcess(%s) = %+v, want runtime %q", tc.name, pi, tc.wantRT)
		}
	}
	crawler.ResetCaches()
}

func TestSBOMNativeExtractorsCoverage(t *testing.T) {
	tmp := t.TempDir()
	// 1. package-lock.json v3
	_ = os.WriteFile(filepath.Join(tmp, "package-lock.json"), []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/express": {"version": "4.18.2", "license": "MIT"},
			"node_modules/@scope/pkg": {"version": "2.1.0", "license": "Apache-2.0"}
		}
	}`), 0o600)
	// 2. requirements.txt
	_ = os.WriteFile(filepath.Join(tmp, "requirements.txt"), []byte("# comment\nFlask==2.3.3\nrequests>=2.31.0\n"), 0o600)
	// 3. go.mod
	_ = os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/svc\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n)\n"), 0o600)
	// 4. pom.xml
	_ = os.WriteFile(filepath.Join(tmp, "pom.xml"), []byte(`<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`), 0o600)

	cfg := DefaultConfig()
	cfg.Scan.UseSyft = false
	cfg.Scan.ScanOSPackages = false
	collector := NewSBOMCollector(cfg)
	bom, info := collector.Collect(model.HostInfo{OS: "linux"}, []model.ProcessInfo{
		{PID: 10, Name: "node", Runtime: "nodejs", ServedDir: tmp},
	})
	if len(bom.Components) < 5 {
		t.Fatalf("expected >=5 native SBOM components across npm/pypi/go/maven, got %d: %+v", len(bom.Components), bom.Components)
	}
	if len(info.ScannedPaths) == 0 {
		t.Fatal("expected non-empty ScannedPaths")
	}
}

func BenchmarkAgentRedactAndClassify(b *testing.B) {
	crawler := NewProcessCrawler(DefaultConfig())
	cmdline := "java -Xmx1g -Ddb.password=superSecret123 -jar /opt/app/service.jar --api-key=tok_live_98765"
	args := []string{"java", "-Xmx1g", "-Ddb.password=superSecret123", "-jar", "/opt/app/service.jar"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = crawler.classifyProcess(42, "java", "/usr/bin/java", args, cmdline, "/opt/app")
	}
}
