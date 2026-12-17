package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// K8sPodMeta holds pod-level ownership and container image metadata resolved from the local Kubernetes API.
type K8sPodMeta struct {
	Namespace     string
	PodName       string
	ContainerName string
	AppName       string
	Team          string
	ImageRef      string
	ImageSpec     string
	ImageSigned   *bool
}

// K8sPodMapper maps Linux process PIDs on a Kubernetes DaemonSet node to their owning Pod, App label,
// Team label, and exact container image digest by joining /proc/<pid>/cgroup container IDs against
// read-only node-scoped Pod metadata from the Kubernetes API.
type K8sPodMapper struct {
	apiBaseURL string
	nodeName   string
	token      string
	httpClient *http.Client

	mu        sync.RWMutex
	lastFetch time.Time
	byCID     map[string]K8sPodMeta
}

var (
	// Matches container IDs across cgroup v1 & v2:
	//   - cri-containerd-<64hex>.scope
	//   - docker-<64hex>.scope
	//   - crio-<64hex>.scope
	//   - kubepods/.../<64hex>
	reCgroupContainerID = regexp.MustCompile(`(?:cri-containerd-|docker-|crio-|/docker/|/containerd/|/crio/|/kubepods[^/\n]*/(?:pod[^/\n]*/)?|/)([0-9a-fA-F]{64})(?:\.scope)?(?:$|\s|/)`)
	// Matches trailing Kubernetes Deployment/ReplicaSet hash suffixes (e.g. "-7c9f5b8d9-xk2p4" or "-5d8f9c6b4-abcde")
	reK8sPodHashSuffix = regexp.MustCompile(`-[0-9a-f]{7,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$`)
	reK8sStatefulIdx   = regexp.MustCompile(`-\d+$`)
)

// NewInClusterK8sPodMapper initializes a read-only node-scoped Kubernetes pod mapper when running inside
// a Kubernetes DaemonSet pod (KUBERNETES_SERVICE_HOST + NODE_NAME + mounted ServiceAccount token).
// Returns nil cleanly when not running in Kubernetes.
func NewInClusterK8sPodMapper() *K8sPodMapper {
	if runtime.GOOS != "linux" {
		return nil
	}
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	nodeName := strings.TrimSpace(os.Getenv("NODE_NAME"))
	if host == "" || nodeName == "" {
		return nil
	}
	if port == "" {
		port = "443"
	}
	tokenBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil || len(bytesTrimSpace(tokenBytes)) == 0 {
		return nil
	}
	caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil
	}
	return &K8sPodMapper{
		apiBaseURL: "https://" + net.JoinHostPort(host, port),
		nodeName:   nodeName,
		token:      strings.TrimSpace(string(tokenBytes)),
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			},
		},
		byCID: map[string]K8sPodMeta{},
	}
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

// Refresh fetches node-local Pods from the Kubernetes API (cached 30s, completely read-only and non-fatal).
// Re-reads the projected ServiceAccount token from disk on each refresh so hourly K8s 1.21+ token rotations never 401.
func (m *K8sPodMapper) Refresh(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	fresh := !m.lastFetch.IsZero() && time.Since(m.lastFetch) < 30*time.Second
	m.mu.RUnlock()
	if fresh {
		return nil
	}

	endpoint := fmt.Sprintf("%s/api/v1/pods?fieldSelector=%s",
		strings.TrimRight(m.apiBaseURL, "/"),
		url.QueryEscape("spec.nodeName="+m.nodeName),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	token := m.token
	if freshBytes, rerr := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token"); rerr == nil {
		if trimmed := strings.TrimSpace(string(freshBytes)); trimmed != "" {
			token = trimmed
		}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("k8s pod API returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	idx, err := BuildPodIndexFromJSON(raw)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.byCID = idx
	m.lastFetch = time.Now()
	m.mu.Unlock()
	return nil
}

// LookupPID resolves a Linux process PID to its Kubernetes Pod metadata via /proc/<pid>/cgroup.
func (m *K8sPodMapper) LookupPID(pid int32) (K8sPodMeta, bool) {
	if m == nil || pid <= 0 {
		return K8sPodMeta{}, false
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return K8sPodMeta{}, false
	}
	cid := ParseContainerIDFromCgroup(string(raw))
	if cid == "" {
		return K8sPodMeta{}, false
	}
	m.mu.RLock()
	meta, ok := m.byCID[cid]
	if !ok && len(cid) >= 12 {
		meta, ok = m.byCID[cid[:12]]
	}
	m.mu.RUnlock()
	return meta, ok
}

// ParseContainerIDFromCgroup extracts a 64-char hex container ID from Linux /proc/<pid>/cgroup content.
func ParseContainerIDFromCgroup(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if m := reCgroupContainerID.FindStringSubmatch(line); len(m) == 2 {
			return strings.ToLower(m[1])
		}
	}
	return ""
}

// BuildPodIndexFromJSON parses a Kubernetes v1 PodList JSON response into a containerID -> K8sPodMeta lookup map.
func BuildPodIndexFromJSON(raw []byte) (map[string]K8sPodMeta, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Namespace   string            `json:"namespace"`
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				ContainerStatuses []struct {
					Name        string `json:"name"`
					ContainerID string `json:"containerID"`
					Image       string `json:"image"`
					ImageID     string `json:"imageID"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}

	idx := make(map[string]K8sPodMeta, len(list.Items))
	for _, pod := range list.Items {
		appName := inferK8sAppName(pod.Metadata.Name, pod.Metadata.Labels, pod.Metadata.Annotations)
		team := inferK8sTeam(pod.Metadata.Namespace, pod.Metadata.Labels, pod.Metadata.Annotations)
		specImages := make(map[string]string, len(pod.Spec.Containers))
		for _, c := range pod.Spec.Containers {
			if c.Name != "" && strings.TrimSpace(c.Image) != "" {
				specImages[c.Name] = strings.TrimSpace(c.Image)
			}
		}
		signed := detectK8sImageSignatureAnnotation(pod.Metadata.Annotations)
		isSystemNS := pod.Metadata.Namespace == "kube-system" || pod.Metadata.Namespace == "kube-public" || pod.Metadata.Namespace == "kube-node-lease"
		for _, cs := range pod.Status.ContainerStatuses {
			cid := stripContainerRuntimeScheme(cs.ContainerID)
			if cid == "" {
				continue
			}
			imgSpec := specImages[cs.Name]
			if imgSpec == "" {
				imgSpec = strings.TrimSpace(cs.Image)
			}
			img := strings.TrimSpace(cs.Image)
			if strings.Contains(cs.ImageID, "@sha256:") {
				// Prefer immutable digest reference when containerd/CRI-O provides it
				img = strings.TrimPrefix(strings.TrimPrefix(cs.ImageID, "docker-pullable://"), "containerd://")
			}
			var imgSigned *bool
			if signed {
				v := true
				imgSigned = &v
			} else if !isSystemNS {
				v := false
				imgSigned = &v
			}
			meta := K8sPodMeta{
				Namespace:     pod.Metadata.Namespace,
				PodName:       pod.Metadata.Name,
				ContainerName: cs.Name,
				AppName:       appName,
				Team:          team,
				ImageRef:      img,
				ImageSpec:     imgSpec,
				ImageSigned:   imgSigned,
			}
			idx[cid] = meta
			if len(cid) >= 12 {
				idx[cid[:12]] = meta
			}
		}
	}
	return idx, nil
}

// detectK8sImageSignatureAnnotation checks standard Cosign / Sigstore / SLSA / Kyverno pod annotations
// indicating cryptographic container image signature or provenance attestation verification.
func detectK8sImageSignatureAnnotation(annotations map[string]string) bool {
	if len(annotations) == 0 {
		return false
	}
	for k, v := range annotations {
		kl := strings.ToLower(strings.TrimSpace(k))
		vl := strings.ToLower(strings.TrimSpace(v))
		if vl == "" || vl == "false" || vl == "failed" || vl == "unverified" {
			continue
		}
		if strings.Contains(kl, "cosign.sigstore.dev") ||
			strings.Contains(kl, "policy.sigstore.dev") ||
			strings.Contains(kl, "slsa.dev/provenance") ||
			strings.Contains(kl, "kyverno.io/verify-images") ||
			kl == "karon.io/image-verified" ||
			kl == "karon.io/cosign-verified" {
			return true
		}
	}
	return false
}

func stripContainerRuntimeScheme(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func inferK8sAppName(podName string, labels, annotations map[string]string) string {
	for _, k := range []string{"karon.io/app", "app.kubernetes.io/name", "app.kubernetes.io/part-of", "app", "k8s-app"} {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return v
		}
		if v := strings.TrimSpace(annotations[k]); v != "" {
			return v
		}
	}
	clean := reK8sPodHashSuffix.ReplaceAllString(podName, "")
	clean = reK8sStatefulIdx.ReplaceAllString(clean, "")
	return strings.TrimSpace(clean)
}

func inferK8sTeam(namespace string, labels, annotations map[string]string) string {
	for _, k := range []string{"karon.io/team", "team", "owner", "squad"} {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return v
		}
		if v := strings.TrimSpace(annotations[k]); v != "" {
			return v
		}
	}
	return strings.TrimSpace(namespace)
}
