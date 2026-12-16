package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestAuditProcessPostureAndCapEff(t *testing.T) {
	if !HasPrivilegedLinuxCaps("0000003fffffffff") {
		t.Fatal("expected full CapEff mask to flag privileged container")
	}
	if HasPrivilegedLinuxCaps("0000000000000000") || HasPrivilegedLinuxCaps("0000000000000400") {
		t.Fatal("non-privileged CapEff must not trigger alert")
	}

	redacted, cnt := RedactCmdlineWithCount("java -Ddb.password=SuperSecret123 -jar app.jar --api-key=tok_live_999")
	if cnt != 2 || redacted == "" {
		t.Fatalf("expected 2 redacted secrets, got cnt=%d redacted=%q", cnt, redacted)
	}

	host := model.HostInfo{OS: "linux", Platform: "vmware"}
	procs := []model.ProcessInfo{
		{
			PID:             101,
			User:            "root",
			Name:            "java",
			Runtime:         "java",
			ServedDir:       "/opt/erp",
			Cmdline:         "java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005 -jar erp.jar",
			ListeningPorts:  []uint32{80, 5005},
			Exposure:        "network",
			RedactedSecrets: 2,
		},
		{
			PID:            202,
			User:           "redis",
			Name:           "redis-server",
			Runtime:        "redis",
			ServedDir:      "/var/lib/redis",
			ListeningPorts: []uint32{6379},
			Exposure:       "internet",
		},
	}

	findings := AuditProcessPosture(host, procs)
	got := map[string]bool{}
	for _, f := range findings {
		got[f.CheckID] = true
	}
	for _, want := range []string{"root-process", "debug-port-exposed", "secret-in-cmdline", "plaintext-http", "unencrypted-datastore"} {
		if !got[want] {
			t.Errorf("expected posture check %q in findings: %+v", want, findings)
		}
	}
}

func TestInferServiceProtocolAndScanLocalDirImage(t *testing.T) {
	if InferServiceProtocol(5432) != "postgres" || InferServiceProtocol(1521) != "oracle" || InferServiceProtocol(446) != "db2" {
		t.Fatal("unexpected protocol mapping")
	}

	dir := t.TempDir()
	lockJSON := `{
		"name": "ci-demo-app",
		"lockfileVersion": 3,
		"packages": {
			"node_modules/itext-pdf-wrapper": {"version": "1.2.3", "license": "AGPL-3.0-only"}
		}
	}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Scan.UseSyft = false
	snap, err := ScanContainerImage(context.Background(), "dir:"+dir, cfg, "0.7.0")
	if err != nil {
		t.Fatalf("ScanContainerImage(dir): %v", err)
	}
	if snap.Host.Platform != "container-image" || len(snap.SBOM.Components) == 0 {
		t.Fatalf("unexpected image scan snapshot: platform=%s comps=%d", snap.Host.Platform, len(snap.SBOM.Components))
	}
	foundAGPL := false
	for _, c := range snap.SBOM.Components {
		if c.Name == "itext-pdf-wrapper" && c.PrimaryLicense() == "AGPL-3.0-only" {
			foundAGPL = true
		}
	}
	if !foundAGPL {
		t.Fatalf("expected AGPL-3.0-only component from dir scan, got %+v", snap.SBOM.Components)
	}
}
