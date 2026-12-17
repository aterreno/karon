package agent

import (
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestContainerImageSupplyChainDetection(t *testing.T) {
	cases := []struct {
		name           string
		specRef        string
		resolvedRef    string
		wantLatest     bool
		wantUnpinned   bool
	}{
		{"latest tag", "nginx:latest", "docker.io/library/nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true, true},
		{"untagged defaults to latest", "redis", "", true, true},
		{"registry port untagged", "localhost:5000/payments/api", "", true, true},
		{"mutable semver tag without digest", "node:20-alpine", "docker.io/library/node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false, true},
		{"immutable digest pinned", "ghcr.io/karon-sh/karon-agent:1.2.1@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "", false, false},
		{"digest only pinned", "ghcr.io/karon-sh/karon-agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotLatest, gotUnpinned := InspectContainerImageRef(tc.specRef, tc.resolvedRef)
			if gotLatest != tc.wantLatest || gotUnpinned != tc.wantUnpinned {
				t.Fatalf("InspectContainerImageRef(%q, %q) = (%v, %v), want (%v, %v)",
					tc.specRef, tc.resolvedRef, gotLatest, gotUnpinned, tc.wantLatest, tc.wantUnpinned)
			}
		})
	}

	// Verify K8s PodList parser preserves spec.containers[].image separately from resolved imageID
	// and inspects Cosign/SLSA signature verification annotations.
	cidA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cidB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	rawPodList := []byte(`{
		"items": [
			{
				"metadata": {"name": "checkout-7b9f8c6d5-x9z2k", "namespace": "retail"},
				"spec": {"containers": [{"name": "api", "image": "node:latest"}]},
				"status": {"containerStatuses": [{"name": "api", "containerID": "containerd://` + cidA + `", "image": "node:latest", "imageID": "docker.io/library/node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]}
			},
			{
				"metadata": {
					"name": "payments-7b9f8c6d5-abcde",
					"namespace": "payments",
					"annotations": {"cosign.sigstore.dev/signature": "verified"}
				},
				"spec": {"containers": [{"name": "svc", "image": "ghcr.io/acme/payments:1.4.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]},
				"status": {"containerStatuses": [{"name": "svc", "containerID": "containerd://` + cidB + `", "image": "ghcr.io/acme/payments:1.4.2", "imageID": "ghcr.io/acme/payments@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]}
			}
		]
	}`)
	idx, err := BuildPodIndexFromJSON(rawPodList)
	if err != nil {
		t.Fatalf("BuildPodIndexFromJSON: %v", err)
	}
	metaA := idx[cidA]
	if metaA.ImageSpec != "node:latest" || metaA.ImageSigned == nil || *metaA.ImageSigned {
		t.Fatalf("expected mutable unsigned pod metaA, got %+v", metaA)
	}
	metaB := idx[cidB]
	if metaB.ImageSigned == nil || !*metaB.ImageSigned {
		t.Fatalf("expected Cosign-verified pod metaB, got %+v", metaB)
	}

	// Verify AuditProcessPosture flags mutable :latest, unpinned tags, and unsigned containers,
	// while passing digest-pinned + Cosign-verified workloads cleanly.
	unsigned := false
	signed := true
	findings := AuditProcessPosture(model.HostInfo{Hostname: "gke-node-1", Platform: "kubernetes"}, []model.ProcessInfo{
		{PID: 101, User: "app", Name: "node", Runtime: "nodejs", AppName: "checkout", ImageSpec: "node:latest", ImageRef: "docker.io/library/node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", ImageSigned: &unsigned},
		{PID: 102, User: "app", Name: "python3", Runtime: "python", AppName: "pricing", ImageSpec: "python:3.11-slim", ImageSigned: &signed},
		{PID: 103, User: "app", Name: "java", Runtime: "java", AppName: "payments", ImageSpec: metaB.ImageSpec, ImageRef: metaB.ImageRef, ImageSigned: &signed},
	})
	gotChecks := map[string]bool{}
	for _, f := range findings {
		gotChecks[f.AppName+":"+f.CheckID] = true
	}
	if !gotChecks["checkout:mutable-image-tag"] || !gotChecks["checkout:unsigned-container-image"] {
		t.Fatalf("expected checkout mutable-image-tag + unsigned-container-image, got %+v", findings)
	}
	if !gotChecks["pricing:unpinned-image-digest"] {
		t.Fatalf("expected pricing unpinned-image-digest, got %+v", findings)
	}
	if gotChecks["payments:mutable-image-tag"] || gotChecks["payments:unpinned-image-digest"] || gotChecks["payments:unsigned-container-image"] {
		t.Fatalf("expected signed digest-pinned payments container to produce zero image findings, got %+v", findings)
	}
}
