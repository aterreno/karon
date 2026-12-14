package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseS390xSysinfo(t *testing.T) {
	zvmSample := `Manufacturer:         IBM
Type:                 8561
Model:                701              T01
LPAR Number:          3
LPAR Name:            LNXPROD1
VM00 Name:            LNXGUEST
VM00 Control Program: z/VM    7.3.0
`
	if got := parseS390xSysinfo(zvmSample); got != "ibm-zvm" {
		t.Fatalf("parseS390xSysinfo(z/VM) = %q, want ibm-zvm", got)
	}

	lparSample := `Manufacturer:         IBM
Type:                 3931
LPAR Number:          1
LPAR Name:            LINUXONE1
`
	if got := parseS390xSysinfo(lparSample); got != "ibm-z" {
		t.Fatalf("parseS390xSysinfo(LPAR) = %q, want ibm-z", got)
	}
}

func TestCollectZOSMF(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CSRF-ZOSMF-HEADER") != "true" {
			t.Errorf("missing X-CSRF-ZOSMF-HEADER on %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/zosmf/info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zos_version":        "04.28.00",
				"zos_hostname":       "LPAR-TEST-Z15.internal",
				"zosmf_full_version": "2.4.0",
				"lpar_name":          "LPAR-TEST-Z15",
				"cpus":               8,
				"memory_mb":          65536,
			})
		case "/zosmf/restjobs/jobs":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"jobname":     "CICSP1",
					"jobid":       "STC01234",
					"owner":       "CICSUSER",
					"type":        "STC",
					"status":      "ACTIVE",
					"subsystem":   "JES2",
					"exec-system": "SYS1",
				},
				{
					"jobname":     "DSN1MSTR",
					"jobid":       "STC01235",
					"owner":       "DB2USR",
					"type":        "STC",
					"status":      "ACTIVE",
					"subsystem":   "JES2",
					"exec-system": "SYS1",
				},
				{
					"jobname":     "COBLEDGR",
					"jobid":       "JOB04500",
					"owner":       "BATCHUSR",
					"type":        "JOB",
					"status":      "ACTIVE",
					"subsystem":   "JES2",
					"exec-system": "SYS1",
				},
				{
					"jobname":     "BBGZSRV1",
					"jobid":       "STC01240",
					"owner":       "WLPUSER",
					"type":        "STC",
					"status":      "ACTIVE",
					"subsystem":   "JES2",
					"exec-system": "SYS1",
				},
			})
		case "/zosmf/swmgmt/swi":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"swilist": []map[string]any{
					{
						"name":   "ZOS24-GLOBAL",
						"system": "SYS1",
						"products": []map[string]any{
							{
								"prodname":  "IBM CICS Transaction Server",
								"prodid":    "5655-Y04",
								"version":   "5.5.0",
								"purl":      "pkg:generic/ibm/cics-ts@5.5.0",
								"ecosystem": "IBM-SMP/E",
							},
							{
								"prodname":   "io.netty:netty-codec-http2",
								"version":    "4.1.97.Final",
								"purl":       "pkg:maven/io.netty/netty-codec-http2@4.1.97.Final",
								"ecosystem":  "Maven",
								"source_dir": "/u/liberty/servers/core",
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	mockClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	snap, err := collectZOSMFWithClient(context.Background(), ZOSMFTarget{
		Name: "mainframe-test",
		URL:  "https://zosmf.test.internal:10443",
	}, "0.2.0", mockClient)
	if err != nil {
		t.Fatalf("CollectZOSMF failed: %v", err)
	}

	if snap.Host.Platform != "ibm-zos" {
		t.Errorf("platform = %q, want ibm-zos", snap.Host.Platform)
	}
	if snap.Host.OSVersion != "2.4" {
		t.Errorf("os_version = %q, want 2.4 (mapped from 04.28.00)", snap.Host.OSVersion)
	}
	if snap.Host.Arch != "s390x" {
		t.Errorf("arch = %q, want s390x", snap.Host.Arch)
	}
	if len(snap.Processes) != 4 {
		t.Fatalf("expected 4 classified mainframe processes, got %d", len(snap.Processes))
	}

	seenRT := map[string]bool{}
	for _, p := range snap.Processes {
		seenRT[p.Runtime] = true
	}
	for _, want := range []string{"cics", "db2", "cobol", "java"} {
		if !seenRT[want] {
			t.Errorf("expected runtime %q in z/OS processes, got %v", want, seenRT)
		}
	}

	if len(snap.SBOM.Components) < 3 {
		t.Errorf("expected at least 3 CycloneDX components (z/OS + CICS + Netty), got %d", len(snap.SBOM.Components))
	}
}
