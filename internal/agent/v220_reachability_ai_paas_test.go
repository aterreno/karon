package agent

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

type v220RoundTripFunc func(*http.Request) (*http.Response, error)

func (f v220RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func v220Resp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}

func TestInMemoryLoadedReachabilityMarking(t *testing.T) {
	mapsSample := `
7f1234000000-7f1234020000 r-xp 00000000 fd:01 1234 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f1234100000-7f1234150000 r--s 00000000 fd:01 2345 /opt/payments/lib/log4j-core-2.14.1.jar
7f1234200000-7f1234210000 r-xp 00000000 fd:01 3456 /srv/app/node_modules/@babel/traverse/lib/index.node
7f1234300000-7f1234310000 r--p 00000000 fd:01 4567 /usr/local/lib/python3.11/site-packages/cryptography/_rust.so
`
	fdTargets := []string{
		"/opt/payments/lib/jackson-databind-2.13.4.jar",
		"/srv/app/node_modules/lodash/lodash.js",
	}

	loaded := ParseLoadedArtifacts(mapsSample, fdTargets)
	for _, want := range []string{"log4j-core", "log4j-core@2.14.1", "log4j-core-2.14.1.jar", "jackson-databind", "libssl.so.3", "@babel/traverse", "cryptography", "lodash"} {
		if !loaded[want] {
			t.Errorf("expected %q in loaded artifact map, got %v", want, loaded)
		}
	}

	comps := []model.CycloneDXComponent{
		{Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"},
		{Name: "unused-test-dep", Version: "1.0.0", PURL: "pkg:npm/unused-test-dep@1.0.0"},
	}

	marked := MarkLoadedSBOMComponents(comps, loaded)
	if marked != 2 {
		t.Fatalf("expected 2 marked components, got %d", marked)
	}
	if comps[0].GetProperty("karon:loaded_in_memory") != "true" {
		t.Errorf("expected log4j-core to be stamped loaded_in_memory=true")
	}
	if comps[1].GetProperty("karon:loaded_in_memory") != "true" {
		t.Errorf("expected lodash to be stamped loaded_in_memory=true")
	}
	if comps[2].GetProperty("karon:loaded_in_memory") != "" {
		t.Errorf("expected unused-test-dep NOT to be marked loaded")
	}
}

func TestAIRuntimeClassificationMLBOMAndHardening(t *testing.T) {
	c := NewProcessCrawler(DefaultConfig())

	cases := []struct {
		name, exe, cmd string
		args           []string
		wantRT         string
		wantModel      string
	}{
		{
			name:      "python3",
			exe:       "/usr/bin/python3",
			cmd:       "python3 -m vllm.entrypoints.openai.api_server --model meta-llama/Llama-3.1-8B-Instruct --port 8000",
			args:      []string{"python3", "-m", "vllm.entrypoints.openai.api_server", "--model", "meta-llama/Llama-3.1-8B-Instruct", "--port", "8000"},
			wantRT:    "vllm",
			wantModel: "meta-llama/Llama-3.1-8B-Instruct",
		},
		{
			name:   "ollama",
			exe:    "/usr/local/bin/ollama",
			cmd:    "/usr/local/bin/ollama serve",
			args:   []string{"/usr/local/bin/ollama", "serve"},
			wantRT: "ollama",
		},
		{
			name:      "llama-server",
			exe:       "/opt/llama/llama-server",
			cmd:       "/opt/llama/llama-server -m /models/mistral-7b-instruct.gguf --host 0.0.0.0 --port 8080",
			args:      []string{"/opt/llama/llama-server", "-m", "/models/mistral-7b-instruct.gguf", "--host", "0.0.0.0", "--port", "8080"},
			wantRT:    "llama-cpp",
			wantModel: "/models/mistral-7b-instruct.gguf",
		},
		{
			name:   "qdrant",
			exe:    "/usr/local/bin/qdrant",
			cmd:    "/usr/local/bin/qdrant",
			args:   []string{"/usr/local/bin/qdrant"},
			wantRT: "qdrant",
		},
		{
			name:   "tritonserver",
			exe:    "/opt/tritonserver/bin/tritonserver",
			cmd:    "/opt/tritonserver/bin/tritonserver --model-repository=/models",
			args:   []string{"/opt/tritonserver/bin/tritonserver", "--model-repository=/models"},
			wantRT: "triton",
			wantModel: "/models",
		},
	}

	var procs []model.ProcessInfo
	for i, tc := range cases {
		pi := c.classifyProcess(int32(3000+i), tc.name, tc.exe, tc.args, tc.cmd, "/opt/ai")
		if pi == nil || pi.Runtime != tc.wantRT {
			t.Fatalf("%s: expected runtime=%q, got %+v", tc.name, tc.wantRT, pi)
		}
		if tc.wantModel != "" && pi.Entrypoint != tc.wantModel {
			t.Errorf("%s: expected model=%q, got %q", tc.name, tc.wantModel, pi.Entrypoint)
		}
		pi.AppName = "ai-" + tc.wantRT
		procs = append(procs, *pi)
	}

	mlComps := ExtractMLBOMComponents(procs)
	if len(mlComps) < 2 {
		t.Fatalf("expected >=2 ML-BOM components, got %d", len(mlComps))
	}
	foundHF := false
	for _, mc := range mlComps {
		if mc.Type != "machine-learning-model" {
			t.Errorf("expected type=machine-learning-model, got %q", mc.Type)
		}
		if mc.GetProperty("karon:loaded_in_memory") != "true" {
			t.Errorf("expected ML-BOM component to be marked loaded_in_memory=true")
		}
		if strings.HasPrefix(mc.PURL, "pkg:huggingface/meta-llama/Llama-3.1-8B-Instruct") {
			foundHF = true
		}
	}
	if !foundHF {
		t.Errorf("expected HuggingFace PURL for meta-llama/Llama-3.1-8B-Instruct, got %+v", mlComps)
	}

	// Posture checks: shadow-ai-exposed + unsafe-ml-pickle
	tmpDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmpDir, "fraud_model.pkl"), []byte("pickle"), 0o644)

	findings := AuditProcessPosture(model.HostInfo{Hostname: "gpu-node-01"}, []model.ProcessInfo{
		{
			PID:               4001,
			Name:              "ollama",
			Runtime:           "ollama",
			Framework:         "Ollama LLM Server",
			AppName:           "shadow-ollama",
			ListeningPorts:    []uint32{11434},
			ListeningBindings: []string{"0.0.0.0:11434"},
			Exposure:          "network",
		},
		{
			PID:               4002,
			Name:              "ollama",
			Runtime:           "ollama",
			Framework:         "Ollama LLM Server",
			AppName:           "local-ollama",
			ListeningPorts:    []uint32{11434},
			ListeningBindings: []string{"127.0.0.1:11434"},
			Exposure:          "loopback",
		},
		{
			PID:       4003,
			Name:      "python3",
			Runtime:   "python",
			AppName:   "fraud-scoring",
			ServedDir: tmpDir,
			Cmdline:   "python3 serve.py --weights fraud_model.pkl",
		},
	})

	checkIDs := map[string]int{}
	for _, f := range findings {
		checkIDs[f.CheckID]++
	}
	if checkIDs["shadow-ai-exposed"] != 1 {
		t.Errorf("expected exactly 1 shadow-ai-exposed finding (ignoring loopback), got %d (%+v)", checkIDs["shadow-ai-exposed"], findings)
	}
	if checkIDs["unsafe-ml-pickle"] != 1 {
		t.Errorf("expected 1 unsafe-ml-pickle finding, got %d (%+v)", checkIDs["unsafe-ml-pickle"], findings)
	}

	if InferServiceProtocol(11434) != "ollama" || InferServiceProtocol(6333) != "qdrant" || InferServiceProtocol(19530) != "milvus" {
		t.Errorf("AI/vector port inference mismatch")
	}
}

func TestCloudPaaSCollectorsAndK8sVersion(t *testing.T) {
	ctx := context.Background()

	// 1. AWS RDS + MSK + ElastiCache + EKS
	awsClient := &http.Client{
		Transport: v220RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			u := r.URL.String()
			switch {
			case strings.Contains(u, "DescribeDBInstances"):
				return v220Resp(200, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>orders-pg-prod</DBInstanceIdentifier><Engine>postgres</Engine><EngineVersion>13.14</EngineVersion><PubliclyAccessible>true</PubliclyAccessible><Endpoint><Port>5432</Port></Endpoint></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`), nil
			case strings.HasSuffix(u, "/api/v1/clusters"):
				return v220Resp(200, `{"clusterInfoList":[{"clusterName":"events-msk","currentBrokerSoftwareInfo":{"kafkaVersion":"3.5.1"},"encryptionInfo":{"encryptionInTransit":{"clientBroker":"TLS_PLAINTEXT"}}}]}`), nil
			case strings.Contains(u, "DescribeCacheClusters"):
				return v220Resp(200, `<DescribeCacheClustersResponse><DescribeCacheClustersResult><CacheClusters><CacheCluster><CacheClusterId>session-valkey</CacheClusterId><Engine>valkey</Engine><EngineVersion>8.0</EngineVersion></CacheCluster></CacheClusters></DescribeCacheClustersResult></DescribeCacheClustersResponse>`), nil
			case strings.HasSuffix(u, "/clusters"):
				return v220Resp(200, `{"clusters":["prod-eks-01"]}`), nil
			case strings.HasSuffix(u, "/clusters/prod-eks-01"):
				return v220Resp(200, `{"cluster":{"name":"prod-eks-01","version":"1.28"}}`), nil
			default:
				return v220Resp(404, "not found"), nil
			}
		}),
	}
	awsSnap, err := CollectAWSManagedDataServices(ctx, CloudPaaSTarget{
		Provider:    "aws",
		Region:      "eu-west-2",
		EndpointURL: "https://mock.aws.local",
	}, "2.0.0", awsClient)
	if err != nil {
		t.Fatalf("CollectAWSManagedDataServices failed: %v", err)
	}
	if len(awsSnap.Processes) != 4 {
		t.Fatalf("expected 4 AWS PaaS services (RDS, MSK, ElastiCache, EKS), got %d: %+v", len(awsSnap.Processes), awsSnap.Processes)
	}
	if len(awsSnap.SecurityFindings) != 2 {
		t.Errorf("expected 2 AWS PaaS posture findings (public RDS + MSK plaintext), got %d", len(awsSnap.SecurityFindings))
	}

	// 2. GCP Cloud SQL + Memorystore + GKE
	gcpClient := &http.Client{
		Transport: v220RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			p := r.URL.Path
			switch {
			case strings.Contains(p, "/sql/v1beta4/"):
				return v220Resp(200, `{"items":[{"name":"ledger-sql","databaseVersion":"POSTGRES_14","region":"europe-west2","settings":{"ipConfiguration":{"ipv4Enabled":false}}}]}`), nil
			case strings.Contains(p, "/instances"):
				return v220Resp(200, `{"instances":[{"name":"projects/demo/locations/europe-west2/instances/cache-redis","redisVersion":"REDIS_7_0"}]}`), nil
			case strings.Contains(p, "/clusters"):
				return v220Resp(200, `{"clusters":[{"name":"gke-prod","currentMasterVersion":"1.29.6-gke.1038001","location":"europe-west2-a"}]}`), nil
			default:
				return v220Resp(404, "not found"), nil
			}
		}),
	}
	gcpSnap, err := CollectGCPManagedDataServices(ctx, CloudPaaSTarget{
		Provider:    "gcp",
		Project:     "karon-demo",
		Region:      "europe-west2",
		EndpointURL: "https://mock.gcp.local",
	}, "2.0.0", gcpClient)
	if err != nil {
		t.Fatalf("CollectGCPManagedDataServices failed: %v", err)
	}
	if len(gcpSnap.Processes) != 3 {
		t.Fatalf("expected 3 GCP PaaS services, got %d", len(gcpSnap.Processes))
	}
	if gcpSnap.Processes[0].Runtime != "postgres" || gcpSnap.Processes[0].RuntimeVersion != "14" {
		t.Errorf("unexpected Cloud SQL parse: %+v", gcpSnap.Processes[0])
	}

	// 3. Azure PostgreSQL + Redis + AKS
	azClient := &http.Client{
		Transport: v220RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			p := r.URL.Path
			switch {
			case strings.Contains(p, "Microsoft.DBforPostgreSQL"):
				return v220Resp(200, `{"value":[{"name":"az-pg-01","id":"/subs/1/pg","properties":{"version":"16"}}]}`), nil
			case strings.Contains(p, "Microsoft.Cache/redis"):
				return v220Resp(200, `{"value":[{"name":"az-redis-01","id":"/subs/1/redis","properties":{"redisVersion":"6.0"}}]}`), nil
			case strings.Contains(p, "Microsoft.ContainerService/managedClusters"):
				return v220Resp(200, `{"value":[{"name":"aks-prod","id":"/subs/1/aks","properties":{"kubernetesVersion":"1.29.4"}}]}`), nil
			default:
				return v220Resp(404, "not found"), nil
			}
		}),
	}
	azSnap, err := CollectAzureManagedDataServices(ctx, CloudPaaSTarget{
		Provider:       "azure",
		SubscriptionID: "sub-123",
		EndpointURL:    "https://mock.azure.local",
	}, "2.0.0", azClient)
	if err != nil {
		t.Fatalf("CollectAzureManagedDataServices failed: %v", err)
	}
	if len(azSnap.Processes) != 3 {
		t.Fatalf("expected 3 Azure PaaS services, got %d", len(azSnap.Processes))
	}

	// 4. K8s /version parsing
	if got := ParseK8sVersionJSON([]byte(`{"gitVersion":"v1.29.4+k3s1"}`)); got != "1.29.4" {
		t.Errorf("ParseK8sVersionJSON k3s = %q, want 1.29.4", got)
	}
	if got := ParseK8sVersionJSON([]byte(`{"gitVersion":"v1.28.11-gke.1019001"}`)); got != "1.28.11" {
		t.Errorf("ParseK8sVersionJSON gke = %q, want 1.28.11", got)
	}
	if got := ParseK8sVersionJSON([]byte(`{"major":"1","minor":"30+"}`)); got != "1.30" {
		t.Errorf("ParseK8sVersionJSON major/minor = %q, want 1.30", got)
	}
}
