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

// K8sServiceTarget maps a Kubernetes ClusterIP or backing PodIP to its resolved Service & App identity.
type K8sServiceTarget struct {
	Namespace    string
	ServiceName  string
	ClusterIP    string
	AppName      string
	IngressHosts []string
}

// K8sPodMapper maps Linux process PIDs on a Kubernetes DaemonSet node to their owning Pod, App label,
// Team label, and exact container image digest by joining /proc/<pid>/cgroup container IDs against
// read-only node-scoped Pod metadata from the Kubernetes API, and resolves Kubernetes Service ClusterIPs,
// Endpoints, and Ingress backends to target application names for Org Topology enrichment.
type K8sPodMapper struct {
	apiBaseURL string
	nodeName   string
	token      string
	httpClient *http.Client

	mu            sync.RWMutex
	lastFetch     time.Time
	byCID         map[string]K8sPodMeta
	byServiceIP   map[string]K8sServiceTarget
	byPodIP       map[string]string
	serverVersion string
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
		byCID:       map[string]K8sPodMeta{},
		byServiceIP: map[string]K8sServiceTarget{},
		byPodIP:     map[string]string{},
	}
}

func (m *K8sPodMapper) fetchK8sPath(ctx context.Context, path, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(m.apiBaseURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("k8s API %s returned HTTP %d", path, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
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

	token := m.token
	if freshBytes, rerr := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token"); rerr == nil {
		if trimmed := strings.TrimSpace(string(freshBytes)); trimmed != "" {
			token = trimmed
		}
	}

	raw, err := m.fetchK8sPath(ctx, "/api/v1/pods?fieldSelector="+url.QueryEscape("spec.nodeName="+m.nodeName), token)
	if err != nil {
		return err
	}
	idx, err := BuildPodIndexFromJSON(raw)
	if err != nil {
		return err
	}

	// Best-effort read-only Service / Endpoints / Ingress topology lookup + cluster /version for K8s EOL radar.
	svcRaw, _ := m.fetchK8sPath(ctx, "/api/v1/services", token)
	epRaw, _ := m.fetchK8sPath(ctx, "/api/v1/endpoints", token)
	ingRaw, _ := m.fetchK8sPath(ctx, "/apis/networking.k8s.io/v1/ingresses", token)
	verRaw, _ := m.fetchK8sPath(ctx, "/version", token)
	svcIdx, podIPIdx := BuildK8sTopologyIndex(raw, svcRaw, epRaw, ingRaw)
	k8sVer := ParseK8sVersionJSON(verRaw)

	m.mu.Lock()
	m.byCID = idx
	if len(svcIdx) > 0 {
		m.byServiceIP = svcIdx
	}
	if len(podIPIdx) > 0 {
		m.byPodIP = podIPIdx
	}
	if k8sVer != "" {
		m.serverVersion = k8sVer
	}
	m.lastFetch = time.Now()
	m.mu.Unlock()
	return nil
}

// ServerVersion returns the Kubernetes API server control-plane version (e.g. "1.29.4") discovered from /version.
func (m *K8sPodMapper) ServerVersion() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.serverVersion
}

// ParseK8sVersionJSON extracts a clean semver string from Kubernetes API `/version` JSON (`gitVersion`, `major`/`minor`).
func ParseK8sVersionJSON(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var v struct {
		GitVersion string `json:"gitVersion"`
		Major      string `json:"major"`
		Minor      string `json:"minor"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	if gv := strings.TrimSpace(v.GitVersion); gv != "" {
		gv = strings.TrimPrefix(gv, "v")
		// Strip distro suffixes like +k3s1, -gke.1200, -eks-a5565ad
		if idx := strings.IndexAny(gv, "+-"); idx > 0 {
			gv = gv[:idx]
		}
		return strings.TrimSpace(gv)
	}
	if v.Major != "" && v.Minor != "" {
		minor := strings.TrimRight(strings.TrimSpace(v.Minor), "+")
		return strings.TrimSpace(v.Major) + "." + minor
	}
	return ""
}

// ResolveTargetIP maps a Kubernetes Service ClusterIP or backing PodIP to a canonical service/app target hostname
// for enriching outbound TCP edges in Org Topology Map.
func (m *K8sPodMapper) ResolveTargetIP(ip string) (string, bool) {
	if m == nil {
		return "", false
	}
	cleanIP := strings.TrimSpace(ip)
	if cleanIP == "" {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if svc, ok := m.byServiceIP[cleanIP]; ok {
		if svc.AppName != "" {
			return fmt.Sprintf("%s.%s.svc.cluster.local", svc.AppName, firstStr(svc.Namespace, "default")), true
		}
		if svc.ServiceName != "" {
			return fmt.Sprintf("%s.%s.svc.cluster.local", svc.ServiceName, firstStr(svc.Namespace, "default")), true
		}
	}
	if app, ok := m.byPodIP[cleanIP]; ok && app != "" {
		return app, true
	}
	return "", false
}

// BuildK8sTopologyIndex correlates Kubernetes Services, Endpoints, Ingresses, and Pods into
// ClusterIP -> K8sServiceTarget and PodIP -> AppName maps.
func BuildK8sTopologyIndex(podsRaw, servicesRaw, endpointsRaw, ingressesRaw []byte) (map[string]K8sServiceTarget, map[string]string) {
	svcByIP := map[string]K8sServiceTarget{}
	podIPToApp := map[string]string{}
	podNameToApp := map[string]string{}

	// 1. Parse Pods for PodIP & PodName -> AppName mappings
	if len(podsRaw) > 0 {
		var podList struct {
			Items []struct {
				Metadata struct {
					Name        string            `json:"name"`
					Namespace   string            `json:"namespace"`
					Labels      map[string]string `json:"labels"`
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
				Status struct {
					PodIP string `json:"podIP"`
				} `json:"status"`
			} `json:"items"`
		}
		if json.Unmarshal(podsRaw, &podList) == nil {
			for _, pod := range podList.Items {
				app := inferK8sAppName(pod.Metadata.Name, pod.Metadata.Labels, pod.Metadata.Annotations)
				if app == "" {
					continue
				}
				if ip := strings.TrimSpace(pod.Status.PodIP); ip != "" {
					podIPToApp[ip] = app
				}
				if pod.Metadata.Name != "" {
					podNameToApp[pod.Metadata.Namespace+"/"+pod.Metadata.Name] = app
				}
			}
		}
	}

	// 2. Parse Ingresses to map ns/service -> external Ingress hostnames
	ingressBySvc := map[string][]string{}
	if len(ingressesRaw) > 0 {
		var ingList struct {
			Items []struct {
				Metadata struct {
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					Rules []struct {
						Host string `json:"host"`
						HTTP *struct {
							Paths []struct {
								Backend struct {
									Service *struct {
										Name string `json:"name"`
									} `json:"service"`
									ServiceName string `json:"serviceName"`
								} `json:"backend"`
							} `json:"paths"`
						} `json:"http"`
					} `json:"rules"`
				} `json:"spec"`
			} `json:"items"`
		}
		if json.Unmarshal(ingressesRaw, &ingList) == nil {
			for _, ing := range ingList.Items {
				for _, rule := range ing.Spec.Rules {
					if rule.HTTP == nil {
						continue
					}
					for _, p := range rule.HTTP.Paths {
						svcName := p.Backend.ServiceName
						if p.Backend.Service != nil && p.Backend.Service.Name != "" {
							svcName = p.Backend.Service.Name
						}
						if svcName != "" && rule.Host != "" {
							key := ing.Metadata.Namespace + "/" + svcName
							ingressBySvc[key] = append(ingressBySvc[key], rule.Host)
						}
					}
				}
			}
		}
	}

	// 3. Parse Endpoints to resolve ns/service -> backing pod AppName & PodIPs
	svcBackingApp := map[string]string{}
	if len(endpointsRaw) > 0 {
		var epList struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Subsets []struct {
					Addresses []struct {
						IP        string `json:"ip"`
						TargetRef *struct {
							Kind      string `json:"kind"`
							Name      string `json:"name"`
							Namespace string `json:"namespace"`
						} `json:"targetRef"`
					} `json:"addresses"`
				} `json:"subsets"`
			} `json:"items"`
		}
		if json.Unmarshal(endpointsRaw, &epList) == nil {
			for _, ep := range epList.Items {
				key := ep.Metadata.Namespace + "/" + ep.Metadata.Name
				for _, sub := range ep.Subsets {
					for _, addr := range sub.Addresses {
						app := podIPToApp[strings.TrimSpace(addr.IP)]
						if app == "" && addr.TargetRef != nil && addr.TargetRef.Name != "" {
							ns := firstStr(addr.TargetRef.Namespace, ep.Metadata.Namespace)
							app = podNameToApp[ns+"/"+addr.TargetRef.Name]
							if app == "" {
								app = inferK8sAppName(addr.TargetRef.Name, nil, nil)
							}
						}
						if app != "" {
							if svcBackingApp[key] == "" {
								svcBackingApp[key] = app
							}
							if ip := strings.TrimSpace(addr.IP); ip != "" && podIPToApp[ip] == "" {
								podIPToApp[ip] = app
							}
						}
					}
				}
			}
		}
	}

	// 4. Parse Services to map ClusterIP (+ ClusterIPs) -> backing AppName + Ingress hosts
	if len(servicesRaw) > 0 {
		var svcList struct {
			Items []struct {
				Metadata struct {
					Name        string            `json:"name"`
					Namespace   string            `json:"namespace"`
					Labels      map[string]string `json:"labels"`
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
				Spec struct {
					ClusterIP  string            `json:"clusterIP"`
					ClusterIPs []string          `json:"clusterIPs"`
					Selector   map[string]string `json:"selector"`
				} `json:"spec"`
			} `json:"items"`
		}
		if json.Unmarshal(servicesRaw, &svcList) == nil {
			for _, svc := range svcList.Items {
				key := svc.Metadata.Namespace + "/" + svc.Metadata.Name
				app := svcBackingApp[key]
				if app == "" {
					// Fall back to selector app labels, then service labels, then service name
					app = inferK8sAppName(svc.Metadata.Name, svc.Spec.Selector, svc.Metadata.Annotations)
					if app == "" {
						app = inferK8sAppName(svc.Metadata.Name, svc.Metadata.Labels, svc.Metadata.Annotations)
					}
				}
				ips := append([]string{svc.Spec.ClusterIP}, svc.Spec.ClusterIPs...)
				for _, rawIP := range ips {
					ip := strings.TrimSpace(rawIP)
					if ip == "" || strings.EqualFold(ip, "None") {
						continue
					}
					svcByIP[ip] = K8sServiceTarget{
						Namespace:    svc.Metadata.Namespace,
						ServiceName:  svc.Metadata.Name,
						ClusterIP:    ip,
						AppName:      app,
						IngressHosts: ingressBySvc[key],
					}
				}
			}
		}
	}

	return svcByIP, podIPToApp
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
