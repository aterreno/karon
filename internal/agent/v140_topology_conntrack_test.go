package agent

import (
	"testing"
)

func TestK8sServiceIngressToPodTopologyResolution(t *testing.T) {
	podsJSON := []byte(`{
		"items": [
			{
				"metadata": {"name": "payments-api-7f8d9c6b4-xk2lm", "namespace": "prod", "labels": {"app.kubernetes.io/name": "payments-api"}},
				"status": {"podIP": "10.244.1.15"}
			}
		]
	}`)
	servicesJSON := []byte(`{
		"items": [
			{
				"metadata": {"name": "payments-svc", "namespace": "prod"},
				"spec": {"clusterIP": "10.96.14.22", "selector": {"app": "payments-api"}}
			},
			{
				"metadata": {"name": "redis-headless", "namespace": "prod"},
				"spec": {"clusterIP": "None"}
			}
		]
	}`)
	endpointsJSON := []byte(`{
		"items": [
			{
				"metadata": {"name": "payments-svc", "namespace": "prod"},
				"subsets": [{"addresses": [{"ip": "10.244.1.15", "targetRef": {"kind": "Pod", "name": "payments-api-7f8d9c6b4-xk2lm", "namespace": "prod"}}]}]
			}
		]
	}`)
	ingressesJSON := []byte(`{
		"items": [
			{
				"metadata": {"name": "payments-ing", "namespace": "prod"},
				"spec": {
					"rules": [{
						"host": "pay.karon.sh",
						"http": {"paths": [{"backend": {"service": {"name": "payments-svc"}}}]}
					}]
				}
			}
		]
	}`)

	svcIdx, podIPIdx := BuildK8sTopologyIndex(podsJSON, servicesJSON, endpointsJSON, ingressesJSON)
	svc, ok := svcIdx["10.96.14.22"]
	if !ok {
		t.Fatalf("expected ClusterIP 10.96.14.22 in service index, got %+v", svcIdx)
	}
	if svc.AppName != "payments-api" || len(svc.IngressHosts) != 1 || svc.IngressHosts[0] != "pay.karon.sh" {
		t.Fatalf("unexpected K8sServiceTarget: %+v", svc)
	}
	if podIPIdx["10.244.1.15"] != "payments-api" {
		t.Fatalf("expected pod IP 10.244.1.15 -> payments-api, got %+v", podIPIdx)
	}

	mapper := &K8sPodMapper{byServiceIP: svcIdx, byPodIP: podIPIdx}
	if host, ok := mapper.ResolveTargetIP("10.96.14.22"); !ok || host != "payments-api.prod.svc.cluster.local" {
		t.Fatalf("ResolveTargetIP(ClusterIP) = (%q, %v), want payments-api.prod.svc.cluster.local", host, ok)
	}
	if host, ok := mapper.ResolveTargetIP("10.244.1.15"); !ok || host != "payments-api" {
		t.Fatalf("ResolveTargetIP(PodIP) = (%q, %v), want payments-api", host, ok)
	}
}

func TestParseConntrackShortLivedFlows(t *testing.T) {
	sample := `
ipv4     2 tcp      6 118 TIME_WAIT src=10.77.1.50 dst=10.96.14.22 sport=49122 dport=5432 src=10.96.14.22 dst=10.77.1.50 sport=5432 dport=49122 [ASSURED]
ipv4     2 tcp      6 55 FIN_WAIT src=10.77.1.50 dst=10.77.2.10 sport=51200 dport=6379 src=10.77.2.10 dst=10.77.1.50 sport=6379 dport=51200 [ASSURED]
ipv4     2 tcp      6 90 CLOSE_WAIT src=10.77.1.50 dst=10.77.3.8 sport=53011 dport=50051 src=10.77.3.8 dst=10.77.1.50 sport=50051 dport=53011 [ASSURED]
ipv4     2 tcp      6 118 TIME_WAIT src=10.77.1.50 dst=127.0.0.1 sport=44112 dport=8080 src=127.0.0.1 dst=10.77.1.50 sport=8080 dport=44112
ipv4     2 tcp      6 118 TIME_WAIT src=10.77.9.99 dst=10.77.1.50 sport=44112 dport=8080 src=10.77.1.50 dst=10.77.9.99 sport=8080 dport=44112
ipv4     2 udp      17 20 src=10.77.1.50 dst=10.96.0.10 sport=55123 dport=53
ipv4     2 tcp      6 118 TIME_WAIT src=10.77.1.50 dst=10.96.14.22 sport=49999 dport=5432 src=10.96.14.22 dst=10.77.1.50 sport=5432 dport=49999 [ASSURED]
`
	localIPs := map[string]bool{"10.77.1.50": true}
	conns := ParseConntrackTable(sample, localIPs, 50)
	if len(conns) != 3 {
		t.Fatalf("expected 3 deduplicated outbound flows (postgres, redis, grpc), got %d: %+v", len(conns), conns)
	}
	if conns[0].Protocol != "postgres" || conns[0].State != "CONNTRACK:TIME_WAIT" {
		t.Fatalf("unexpected flow 0: %+v", conns[0])
	}
	if conns[1].Protocol != "redis" || conns[1].State != "CONNTRACK:FIN_WAIT" {
		t.Fatalf("unexpected flow 1: %+v", conns[1])
	}
	if conns[2].Protocol != "grpc" || conns[2].RemotePort != 50051 {
		t.Fatalf("unexpected flow 2: %+v", conns[2])
	}
}
