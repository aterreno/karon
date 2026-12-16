package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestParseContainerIDFromCgroupAndBuildPodIndex(t *testing.T) {
	cid1 := "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01"
	cid2 := "ffeeddccbbaa99887766554433221100a1b2c3d4e5f60718293a4b5c6d7e8f90"

	cases := []struct {
		name   string
		cgroup string
		want   string
	}{
		{"cgroupv2-containerd", "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.slice/cri-containerd-" + cid1 + ".scope\n", cid1},
		{"cgroupv1-docker", "12:memory:/docker/" + cid2 + "\n", cid2},
		{"cgroupv2-crio", "0::/kubepods.slice/crio-" + cid1 + ".scope\n", cid1},
		{"host-process", "0::/system.slice/sshd.service\n", ""},
	}
	for _, tc := range cases {
		if got := ParseContainerIDFromCgroup(tc.cgroup); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	podListJSON := `{
		"items": [
			{
				"metadata": {
					"name": "checkout-api-7c9f5b8d9-xk2p4",
					"namespace": "commerce-prod",
					"labels": {
						"app.kubernetes.io/name": "checkout-api",
						"karon.io/team": "commerce-platform"
					}
				},
				"status": {
					"containerStatuses": [{
						"name": "api",
						"containerID": "containerd://` + cid1 + `",
						"image": "ghcr.io/acme/checkout-api:2.4.1",
						"imageID": "ghcr.io/acme/checkout-api@sha256:deadbeef123456"
					}]
				}
			},
			{
				"metadata": {
					"name": "order-worker-5d8f9c6b4-mn9q2",
					"namespace": "fulfilment"
				},
				"status": {
					"containerStatuses": [{
						"name": "worker",
						"containerID": "cri-o://` + cid2 + `",
						"image": "ghcr.io/acme/order-worker:1.0.0"
					}]
				}
			}
		]
	}`

	idx, err := BuildPodIndexFromJSON([]byte(podListJSON))
	if err != nil {
		t.Fatalf("BuildPodIndexFromJSON: %v", err)
	}
	m1, ok := idx[cid1]
	if !ok || m1.AppName != "checkout-api" || m1.Team != "commerce-platform" || m1.Namespace != "commerce-prod" || m1.ImageRef != "ghcr.io/acme/checkout-api@sha256:deadbeef123456" {
		t.Fatalf("unexpected cid1 pod metadata: ok=%v meta=%+v", ok, m1)
	}
	m2, ok := idx[cid2]
	if !ok || m2.AppName != "order-worker" || m2.Team != "fulfilment" || m2.ImageRef != "ghcr.io/acme/order-worker:1.0.0" {
		t.Fatalf("unexpected cid2 pod metadata: ok=%v meta=%+v", ok, m2)
	}
}

func TestClientSpoolResilienceAndFlushOnRecovery(t *testing.T) {
	var healthy atomic.Bool
	var received atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy.Load() {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		received.Add(1)
		w.WriteHeader(http.StatusAccepted)
	})

	spoolDir := t.TempDir()
	client := NewClient("https://karon.mock.local", "")
	client.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
	client.maxAttempts = 2
	client.retryBaseDur = 5 * time.Millisecond
	client.SetSpoolDir(spoolDir)

	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "agent-spool-test",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "spool-app", Environment: "prod"},
		Host:          model.HostInfo{Hostname: "host-01"},
	}

	// 1. Server down -> Submit returns error AND spools gzipped snapshot to disk
	if err := client.Submit(context.Background(), snap); err == nil {
		t.Fatal("expected error when server returns 503")
	}
	entries, err := os.ReadDir(spoolDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 spooled file on outage, got err=%v count=%d", err, len(entries))
	}

	// 2. Server recovers -> next Submit delivers BOTH current snapshot AND flushes spooled snapshot
	healthy.Store(true)
	if err := client.Submit(context.Background(), snap); err != nil {
		t.Fatalf("expected Submit success on recovery, got %v", err)
	}
	if got := received.Load(); got != 2 {
		t.Fatalf("expected 2 snapshots received (current + flushed spool), got %d", got)
	}
	entriesAfter, _ := os.ReadDir(spoolDir)
	if len(entriesAfter) != 0 {
		t.Fatalf("expected spool dir drained to 0 files, got %d", len(entriesAfter))
	}
}
