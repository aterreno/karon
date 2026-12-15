package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestParseAIXOSLevelAndLslpp(t *testing.T) {
	cases := []struct {
		raw     string
		wantVer string
	}{
		{"7200-05-07-2346\n", "7.2"},
		{"7100-05-10-2220", "7.1"},
		{"7300-02-01-2346", "7.3"},
		{"7.2.0.0", "7.2"},
	}
	for _, tc := range cases {
		ver, _ := parseAIXOSLevel(tc.raw)
		if ver != tc.wantVer {
			t.Errorf("parseAIXOSLevel(%q) = %q, want %q", tc.raw, ver, tc.wantVer)
		}
	}

	lslppSample := `#Package Name:Fileset:Level:State:PTF Id:Fix State:Type:Description:Destination Dir.:Uninstaller:Message Catalog:Message Set:Message Number:Parent:Automatic:EFIX Locked:Install Path:Build Date
bos.rte:bos.rte.libc:7.2.5.202: : :C:F:libc Library: : : : : : :0:0:/:2342
Java8_64.sdk:Java8_64.sdk:8.0.0.815: : :C:F:Java SDK 64-bit: : : : : : :0:0:/:2340
openssl.base:openssl.base:3.0.10.1001: : :C:F:Open Secure Socket Layer: : : : : : :0:0:/:2341
`
	comps := parseAIXLslpp(lslppSample)
	if len(comps) != 3 {
		t.Fatalf("expected 3 AIX LPP components, got %d", len(comps))
	}
	if comps[2].Name != "openssl.base" || comps[2].Version != "3.0.10.1001" {
		t.Errorf("unexpected component: %+v", comps[2])
	}
	if comps[2].PURL != "pkg:generic/aix/openssl.base@3.0.10.1001" {
		t.Errorf("unexpected PURL: %q", comps[2].PURL)
	}
}

func TestCollectVCenterModernAndLegacy(t *testing.T) {
	// 1. Modern vSphere 7/8 `/api/*`
	modernHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			_ = json.NewEncoder(w).Encode("sess-modern-123")
		case r.Method == http.MethodDelete && r.URL.Path == "/api/session":
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/appliance/system/version":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": "7.0.3.01700",
				"build":   "22357613",
				"product": "VMware vCenter Server",
			})
		case r.URL.Path == "/api/vcenter/host":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"host":             "host-10",
					"name":             "esxi-dc1-01.corp.internal",
					"connection_state": "CONNECTED",
					"power_state":      "POWERED_ON",
					"version":          "8.0.3",
					"build":            "24022510",
					"cpu_count":        64,
					"memory_size_MiB":  524288,
				},
				{
					"host":             "host-11",
					"name":             "esxi-dc1-02.corp.internal",
					"connection_state": "CONNECTED",
					"power_state":      "POWERED_ON",
					"version":          "7.0.3",
					"build":            "21930508",
				},
			})
		case r.URL.Path == "/api/vcenter/vm":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"vm": "vm-1", "name": "app-01", "power_state": "POWERED_ON", "host": "host-10"},
				{"vm": "vm-2", "name": "app-02", "power_state": "POWERED_ON", "host": "host-10"},
			})
		default:
			http.NotFound(w, r)
		}
	})

	modernClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			modernHandler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	snaps, err := collectVCenterWithClient(context.Background(), VCenterTarget{
		Name:     "vcenter-dc1",
		URL:      "https://vcenter-dc1.corp.internal",
		Username: "karon-ro@vsphere.local",
		Password: "secret",
	}, "0.2.0", modernClient)
	if err != nil {
		t.Fatalf("collectVCenterWithClient(modern) failed: %v", err)
	}
	if len(snaps) != 3 {
		t.Fatalf("expected 3 snapshots (1 vCenter + 2 ESXi), got %d", len(snaps))
	}
	if snaps[0].Host.Platform != "vcenter" || snaps[0].Host.OSVersion != "7.0.3.01700" || snaps[0].Host.Hostname != "vcenter-dc1" {
		t.Errorf("unexpected vCenter host (should preserve explicit target.Name): %+v", snaps[0].Host)
	}
	if snaps[1].Host.Platform != "vmware-esxi" || snaps[1].Host.OSVersion != "8.0.3" {
		t.Errorf("unexpected ESXi host 1: %+v", snaps[1].Host)
	}
	if snaps[2].Host.Platform != "vmware-esxi" || snaps[2].Host.OSVersion != "7.0.3" {
		t.Errorf("unexpected ESXi host 2: %+v", snaps[2].Host)
	}

	// 2. Legacy vSphere 6.7 `/rest/*` with `{"value": ...}` envelope
	legacyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/com/vmware/cis/session":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": "sess-legacy-67"})
		case r.Method == http.MethodDelete && r.URL.Path == "/rest/com/vmware/cis/session":
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/rest/appliance/system/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": map[string]any{"version": "6.7.0.55000", "build": "22509723"}})
		case r.URL.Path == "/rest/vcenter/host":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{
				{"host": "host-67", "name": "esxi-legacy-01.corp.internal", "connection_state": "CONNECTED", "power_state": "POWERED_ON", "version": "6.5.0"},
			}})
		case r.URL.Path == "/rest/vcenter/vm":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
		default:
			http.NotFound(w, r)
		}
	})

	legacyClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			legacyHandler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	legacySnaps, err := collectVCenterWithClient(context.Background(), VCenterTarget{
		Name: "vcenter-legacy",
		URL:  "https://vcenter-67.corp.internal",
	}, "0.2.0", legacyClient)
	if err != nil {
		t.Fatalf("collectVCenterWithClient(legacy 6.7) failed: %v", err)
	}
	if len(legacySnaps) != 2 {
		t.Fatalf("expected 2 snapshots from legacy vCenter 6.7, got %d", len(legacySnaps))
	}
	if legacySnaps[0].Host.OSVersion != "6.7.0.55000" || legacySnaps[1].Host.OSVersion != "6.5.0" {
		t.Errorf("unexpected legacy versions: vc=%s esxi=%s", legacySnaps[0].Host.OSVersion, legacySnaps[1].Host.OSVersion)
	}
}

func TestScanBinaryServiceVersion(t *testing.T) {
	tmpDir := t.TempDir()
	crawler := NewProcessCrawler(&Config{})
	cases := []struct {
		name    string
		rt      string
		content []byte
		want    string
	}{
		{"nginx", "nginx", []byte("\x00\x01ELF...nginx/1.24.0\x00Server: nginx\x00"), "1.24.0"},
		{"apache", "apache", []byte("\x00Apache/2.4.58 (Unix)\x00"), "2.4.58"},
		{"haproxy", "haproxy", []byte("\x00HAProxy version 2.8.3-86e043a\x00"), "2.8.3"},
	}
	for _, tc := range cases {
		p := filepath.Join(tmpDir, tc.name)
		if err := os.WriteFile(p, tc.content, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := crawler.scanBinaryServiceVersion(p, tc.rt); got.version != tc.want {
			t.Errorf("scanBinaryServiceVersion(%s, %s) = %q, want %q", tc.name, tc.rt, got.version, tc.want)
		}
	}
}
