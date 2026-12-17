package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestBackendInfrastructureDetectorsAndHardening(t *testing.T) {
	tmp := t.TempDir()

	// 1. Apache Kafka (KRaft mode + exact broker version extracted from kafka_2.13-3.7.0.jar)
	kafkaLib := filepath.Join(tmp, "kafka", "libs")
	kafkaCfgDir := filepath.Join(tmp, "kafka", "config")
	_ = os.MkdirAll(kafkaLib, 0o755)
	_ = os.MkdirAll(kafkaCfgDir, 0o755)
	_ = os.WriteFile(filepath.Join(kafkaLib, "kafka_2.13-3.7.0.jar"), []byte("PK"), 0o644)
	propsPath := filepath.Join(kafkaCfgDir, "server.properties")
	_ = os.WriteFile(propsPath, []byte("process.roles=broker,controller\nlisteners=PLAINTEXT://0.0.0.0:9092\n"), 0o644)

	crawler := NewProcessCrawler(DefaultConfig())
	kafkaPI := crawler.classifyProcess(101, "java", "/usr/bin/java",
		[]string{"java", "-cp", kafkaLib + "/*", "kafka.Kafka", propsPath},
		"java -cp "+kafkaLib+"/* kafka.Kafka "+propsPath, tmp)
	if kafkaPI == nil || kafkaPI.Runtime != "kafka" || kafkaPI.RuntimeVersion != "3.7.0" || kafkaPI.Framework != "Apache Kafka (KRaft)" {
		t.Fatalf("expected Kafka KRaft 3.7.0, got %+v", kafkaPI)
	}

	// 2. Elasticsearch 8.15.0 + ZooKeeper 3.8.4 + Cassandra 4.1.5 + OpenSearch 2.17.0
	esLib := filepath.Join(tmp, "es", "lib")
	_ = os.MkdirAll(esLib, 0o755)
	_ = os.WriteFile(filepath.Join(esLib, "elasticsearch-8.15.0.jar"), []byte("PK"), 0o644)
	esPI := crawler.classifyProcess(102, "java", "/usr/bin/java",
		[]string{"java", "-Des.path.home=" + filepath.Join(tmp, "es"), "-Dxpack.security.enabled=false", "-cp", esLib + "/*", "org.elasticsearch.bootstrap.Elasticsearch"},
		"java -Dxpack.security.enabled=false org.elasticsearch.bootstrap.Elasticsearch", tmp)
	if esPI == nil || esPI.Runtime != "elasticsearch" || esPI.RuntimeVersion != "8.15.0" {
		t.Fatalf("expected Elasticsearch 8.15.0, got %+v", esPI)
	}

	zkLib := filepath.Join(tmp, "zk", "lib")
	_ = os.MkdirAll(zkLib, 0o755)
	_ = os.WriteFile(filepath.Join(zkLib, "zookeeper-3.8.4.jar"), []byte("PK"), 0o644)
	zkPI := crawler.classifyProcess(103, "java", "/usr/bin/java",
		[]string{"java", "-cp", zkLib + "/*", "org.apache.zookeeper.server.quorum.QuorumPeerMain"},
		"java org.apache.zookeeper.server.quorum.QuorumPeerMain", tmp)
	if zkPI == nil || zkPI.Runtime != "zookeeper" || zkPI.RuntimeVersion != "3.8.4" {
		t.Fatalf("expected ZooKeeper 3.8.4, got %+v", zkPI)
	}

	// 3. RabbitMQ version + Erlang ERTS extracted passively from beam.smp args
	rabbitEbin := filepath.Join(tmp, "rabbitmq_server-3.13.7", "ebin")
	_ = os.MkdirAll(rabbitEbin, 0o755)
	_ = os.WriteFile(filepath.Join(rabbitEbin, "rabbit.app"), []byte(`{application,rabbit,[{vsn,"3.13.7"}]}.`), 0o644)
	rmqCmd := "/usr/lib/erlang/erts-14.2.5/bin/beam.smp -- -pa " + rabbitEbin + " -sname rabbit@broker01"
	rmqPI := crawler.classifyProcess(104, "beam.smp", "/usr/lib/erlang/erts-14.2.5/bin/beam.smp",
		[]string{"beam.smp", "-pa", rabbitEbin, "-sname", "rabbit@broker01"}, rmqCmd, tmp)
	if rmqPI == nil || rmqPI.Runtime != "rabbitmq" || rmqPI.RuntimeVersion != "3.13.7" {
		t.Fatalf("expected RabbitMQ 3.13.7, got %+v", rmqPI)
	}

	// 4. Native backend binaries: Valkey, NATS, ClickHouse, etcd, Vault, Traefik, Kong
	for _, tc := range []struct {
		bin, cmd, wantRT string
	}{
		{"valkey-server", "valkey-server *:6379", "valkey"},
		{"nats-server", "nats-server -p 4222", "nats"},
		{"clickhouse-server", "clickhouse-server --config=/etc/clickhouse/config.xml", "clickhouse"},
		{"etcd", "etcd --listen-client-urls=http://0.0.0.0:2379", "etcd"},
		{"vault", "vault server -dev", "vault"},
		{"traefik", "traefik --api.insecure=true", "traefik"},
		{"openresty", "openresty -p /usr/local/kong -c nginx.conf", "kong"},
	} {
		pi := crawler.classifyProcess(200, tc.bin, "/nonexistent/"+tc.bin, []string{tc.bin}, tc.cmd, tmp)
		if pi == nil || pi.Runtime != tc.wantRT {
			t.Fatalf("binary %s -> got %+v, want runtime %q", tc.bin, pi, tc.wantRT)
		}
	}

	// 5. Backend Runtime Hardening Posture Checks (Kafka plaintext, unauth ES, exposed ZooKeeper, Vault -dev)
	kafkaPI.ListeningPorts = []uint32{9092}
	kafkaPI.ListeningBindings = []string{"0.0.0.0:9092"}
	kafkaPI.Exposure = "network"

	esPI.ListeningPorts = []uint32{9200}
	esPI.ListeningBindings = []string{"0.0.0.0:9200"}
	esPI.Exposure = "network"

	zkPI.ListeningPorts = []uint32{2181}
	zkPI.ListeningBindings = []string{"0.0.0.0:2181"}
	zkPI.Exposure = "network"

	vaultProc := model.ProcessInfo{PID: 300, Name: "vault", Runtime: "vault", Cmdline: "vault server -dev"}

	findings := AuditProcessPosture(model.HostInfo{Hostname: "infra-01", OS: "linux"}, []model.ProcessInfo{*kafkaPI, *esPI, *zkPI, vaultProc})
	found := map[string]bool{}
	for _, f := range findings {
		found[f.CheckID] = true
	}
	for _, cid := range []string{"kafka-plaintext", "search-unauthenticated", "infra-control-exposed"} {
		if !found[cid] {
			t.Fatalf("expected posture check %q, got findings=%+v", cid, findings)
		}
	}
}
