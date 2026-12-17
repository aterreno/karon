package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

var (
	reKafkaJarVer      = regexp.MustCompile(`kafka(?:_[\d.]+|-clients|-server-common)?-(\d+\.\d+\.\d+)`)
	reZookeeperJarVer  = regexp.MustCompile(`zookeeper-(\d+\.\d+\.\d+)`)
	reElasticJarVer    = regexp.MustCompile(`elasticsearch(?:-core)?-(\d+\.\d+\.\d+)`)
	reOpenSearchJarVer = regexp.MustCompile(`opensearch(?:-core)?-(\d+\.\d+\.\d+)`)
	reCassandraJarVer  = regexp.MustCompile(`apache-cassandra-(\d+\.\d+\.\d+)`)
	reActiveMQJarVer   = regexp.MustCompile(`(?:activemq-broker|artemis-server|activemq-all)-(\d+\.\d+\.\d+)`)
	rePulsarJarVer     = regexp.MustCompile(`pulsar-(?:broker|common)-(\d+\.\d+\.\d+)`)
	reSparkJarVer      = regexp.MustCompile(`spark-core_[\d.]+-(\d+\.\d+\.\d+)`)
	reFlinkJarVer      = regexp.MustCompile(`flink-(?:dist|runtime)(?:_[\d.]+)?-(\d+\.\d+\.\d+)`)
	reKeycloakJarVer   = regexp.MustCompile(`keycloak-(?:server-spi|core|quarkus-server)-(\d+\.\d+\.\d+)`)
	reRabbitVerPath    = regexp.MustCompile(`rabbitmq_server-(\d+\.\d+\.\d+)`)
	reErlangOTPVer     = regexp.MustCompile(`erts-(\d+\.\d+(?:\.\d+)?)`)
	reRabbitVsnApp     = regexp.MustCompile(`\{vsn\s*,\s*"(\d+\.\d+\.\d+[^"]*)"\}`)
)

// detectJVMBackendService elevates JVM-hosted backend brokers, search engines, datastores, and
// platform servers (Kafka, ZooKeeper, Elasticsearch, OpenSearch, Cassandra, ActiveMQ/Artemis,
// Pulsar, Spark, Flink, Keycloak, Jenkins) from generic "java" into first-class runtimes with
// exact service versions while preserving the underlying JVM version in RuntimeDetail.
func detectJVMBackendService(pi *model.ProcessInfo, args []string, classpath, mainClass, jarPath string) bool {
	joinedArgs := strings.Join(args, " ")
	lowArgs := strings.ToLower(joinedArgs)
	lowCP := strings.ToLower(classpath)
	lowMain := strings.ToLower(mainClass)
	jvmVer := pi.RuntimeVersion

	setBackend := func(rt, framework, ver, served string) bool {
		pi.Runtime = rt
		if framework != "" {
			pi.Framework = framework
		}
		if ver != "" {
			pi.RuntimeVersion = ver
			if jvmVer != "" {
				pi.RuntimeDetail = framework + " " + ver + " on JVM " + jvmVer
			} else {
				pi.RuntimeDetail = framework + " " + ver
			}
		} else if jvmVer != "" {
			pi.RuntimeDetail = framework + " on JVM " + jvmVer
		}
		if served != "" {
			pi.ServedDir = served
		}
		return true
	}

	// 1. Apache Kafka (Broker / KRaft / Connect / Confluent Schema Registry)
	if strings.Contains(joinedArgs, "kafka.Kafka") ||
		strings.Contains(lowMain, "kafka.kafka") ||
		strings.Contains(joinedArgs, "ConnectDistributed") ||
		strings.Contains(joinedArgs, "ConnectStandalone") ||
		strings.Contains(joinedArgs, "SchemaRegistryMain") {
		fw := "Apache Kafka"
		if strings.Contains(joinedArgs, "ConnectDistributed") || strings.Contains(joinedArgs, "ConnectStandalone") {
			fw = "Apache Kafka Connect"
		} else if strings.Contains(joinedArgs, "SchemaRegistryMain") {
			fw = "Confluent Schema Registry"
		} else if detectKafkaKRaftMode(args, pi.Cwd) {
			fw = "Apache Kafka (KRaft)"
		} else {
			fw = "Apache Kafka (Broker)"
		}
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reKafkaJarVer)
		served := firstNonEmptyPath(findKafkaConfigDir(args, pi.Cwd), inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("kafka", fw, ver, served)
	}

	// 2. Apache ZooKeeper
	if strings.Contains(joinedArgs, "QuorumPeerMain") || strings.Contains(lowMain, "quorumpeermain") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reZookeeperJarVer)
		served := firstNonEmptyPath(inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("zookeeper", "Apache ZooKeeper", ver, served)
	}

	// 3. Elasticsearch
	if strings.Contains(joinedArgs, "org.elasticsearch.bootstrap.Elasticsearch") || strings.Contains(lowMain, "org.elasticsearch.") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reElasticJarVer)
		served := firstNonEmptyPath(extractJVMFlagValue(args, "-Des.path.home="), inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("elasticsearch", "Elasticsearch", ver, served)
	}

	// 4. OpenSearch
	if strings.Contains(joinedArgs, "org.opensearch.bootstrap.OpenSearch") || strings.Contains(lowMain, "org.opensearch.") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reOpenSearchJarVer)
		served := firstNonEmptyPath(extractJVMFlagValue(args, "-Dopensearch.path.home="), inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("opensearch", "OpenSearch", ver, served)
	}

	// 5. Apache Cassandra
	if strings.Contains(joinedArgs, "CassandraDaemon") || strings.Contains(lowMain, "cassandradaemon") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reCassandraJarVer)
		served := firstNonEmptyPath(extractJVMFlagValue(args, "-Dcassandra.storagedir="), inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("cassandra", "Apache Cassandra", ver, served)
	}

	// 6. Apache ActiveMQ / Artemis
	if strings.Contains(lowArgs, "activemq") || strings.Contains(joinedArgs, "org.apache.activemq.artemis") {
		fw := "Apache ActiveMQ"
		if strings.Contains(lowArgs, "artemis") {
			fw = "Apache ActiveMQ Artemis"
		}
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reActiveMQJarVer)
		served := firstNonEmptyPath(extractJVMFlagValue(args, "-Dactivemq.home="), extractJVMFlagValue(args, "-Dartemis.instance="), inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("activemq", fw, ver, served)
	}

	// 7. Apache Pulsar
	if strings.Contains(joinedArgs, "org.apache.pulsar.") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, rePulsarJarVer)
		served := firstNonEmptyPath(inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("pulsar", "Apache Pulsar", ver, served)
	}

	// 8. Apache Spark & Apache Flink
	if strings.Contains(joinedArgs, "org.apache.spark.deploy.") || strings.Contains(joinedArgs, "org.apache.spark.executor.") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reSparkJarVer)
		served := firstNonEmptyPath(inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("spark", "Apache Spark", ver, served)
	}
	if strings.Contains(joinedArgs, "org.apache.flink.runtime.") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reFlinkJarVer)
		served := firstNonEmptyPath(inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("flink", "Apache Flink", ver, served)
	}

	// 9. Keycloak IAM
	if strings.Contains(lowArgs, "keycloak") || strings.Contains(lowCP, "keycloak") {
		ver := extractVersionFromClasspathOrDirs(classpath, pi.Cwd, reKeycloakJarVer)
		served := firstNonEmptyPath(extractJVMFlagValue(args, "-Dkc.home.dir="), inferDirFromClasspath(classpath, pi.Cwd), pi.Cwd)
		return setBackend("keycloak", "Keycloak IAM", ver, served)
	}

	// 10. Jenkins CI
	if strings.HasSuffix(strings.ToLower(jarPath), "jenkins.war") || strings.Contains(lowArgs, "jenkins.war") {
		ver := ""
		if jarPath != "" && fileExists(jarPath) {
			ver = extractManifestVersionFromArchive(jarPath, "Jenkins-Version", "Implementation-Version")
		}
		served := firstNonEmptyPath(extractJVMFlagValue(args, "-DJENKINS_HOME="), filepath.Dir(jarPath), pi.Cwd)
		return setBackend("jenkins", "Jenkins CI", ver, served)
	}

	return false
}

// inspectRabbitMQ extracts RabbitMQ server version and Erlang/OTP runtime detail passively from
// beam.smp command-line paths and rabbit.app metadata without executing external commands.
func inspectRabbitMQ(pi *model.ProcessInfo, args []string, cmdline string) {
	pi.Runtime = "rabbitmq"
	pi.Framework = "RabbitMQ (Erlang/BEAM)"
	if pi.ServedDir == "" {
		pi.ServedDir = pi.Cwd
	}

	var rabbitVer, ertsVer string
	if m := reRabbitVerPath.FindStringSubmatch(cmdline); len(m) == 2 {
		rabbitVer = m[1]
	}
	if m := reErlangOTPVer.FindStringSubmatch(cmdline); len(m) == 2 {
		ertsVer = m[1]
	}
	// Check -pa / -pz beam ebin paths for rabbit.app version declaration (read-only)
	if rabbitVer == "" {
		for i := 0; i < len(args); i++ {
			if (args[i] == "-pa" || args[i] == "-pz") && i+1 < len(args) {
				candidate := filepath.Join(args[i+1], "rabbit.app")
				if data, err := readFileCapped(candidate, 64<<10); err == nil {
					if m := reRabbitVsnApp.FindSubmatch(data); len(m) == 2 {
						rabbitVer = strings.TrimSpace(string(m[1]))
						pi.ServedDir = filepath.Dir(args[i+1])
						break
					}
				}
			}
		}
	}
	pi.RuntimeVersion = rabbitVer
	if rabbitVer != "" && ertsVer != "" {
		pi.RuntimeDetail = "RabbitMQ " + rabbitVer + " (Erlang ERTS " + ertsVer + ")"
	} else if rabbitVer != "" {
		pi.RuntimeDetail = "RabbitMQ " + rabbitVer
	} else if ertsVer != "" {
		pi.RuntimeDetail = "RabbitMQ (Erlang ERTS " + ertsVer + ")"
	}
}

// classifyNativeBackendInfra matches standalone native backend brokers, datastores, proxies,
// secrets managers, and observability daemons (Valkey, Redpanda, NATS, ClickHouse, Memcached,
// etcd, Traefik, Kong, Caddy, Varnish, Vault, Consul, Prometheus, Grafana, OTel Collector).
func (c *ProcessCrawler) classifyNativeBackendInfra(pi *model.ProcessInfo, exeBase, baseName, cmdline string, args []string) bool {
	type nativeSpec struct {
		runtime   string
		framework string
		flag      string
	}
	lookup := map[string]nativeSpec{
		"valkey-server":     {"valkey", "Valkey (Redis-Compatible)", "--version"},
		"redpanda":          {"redpanda", "Redpanda (Kafka-Compatible)", "--version"},
		"nats-server":       {"nats", "NATS Server", "-v"},
		"clickhouse-server": {"clickhouse", "ClickHouse", "--version"},
		"clickhouse":        {"clickhouse", "ClickHouse", "--version"},
		"memcached":         {"memcached", "Memcached", "-V"},
		"etcd":              {"etcd", "etcd KV Store", "--version"},
		"traefik":           {"traefik", "Traefik Proxy", "version"},
		"caddy":             {"caddy", "Caddy Server", "version"},
		"varnishd":          {"varnish", "Varnish Cache", "-V"},
		"vault":             {"vault", "HashiCorp Vault", "version"},
		"consul":            {"consul", "HashiCorp Consul", "version"},
		"prometheus":        {"prometheus", "Prometheus TSDB", "--version"},
		"grafana":           {"grafana", "Grafana", "-v"},
		"grafana-server":    {"grafana", "Grafana", "-v"},
		"otelcol":           {"otel-collector", "OpenTelemetry Collector", "--version"},
		"otelcol-contrib":   {"otel-collector", "OpenTelemetry Collector", "--version"},
	}

	// Detect Kong API Gateway (OpenResty/Nginx with kong prefix/config)
	if (exeBase == "openresty" || exeBase == "nginx" || baseName == "openresty") && strings.Contains(strings.ToLower(cmdline), "kong") {
		c.inspectSimpleService(pi, "kong", "-v", args)
		pi.Framework = "Kong API Gateway"
		return true
	}

	spec, ok := lookup[exeBase]
	if !ok {
		spec, ok = lookup[baseName]
	}
	if !ok {
		return false
	}
	c.inspectSimpleService(pi, spec.runtime, spec.flag, args)
	pi.Framework = spec.framework
	return true
}

func detectKafkaKRaftMode(args []string, cwd string) bool {
	for _, a := range args {
		low := strings.ToLower(a)
		if strings.Contains(low, "kraft") {
			return true
		}
		if strings.HasSuffix(low, ".properties") {
			p := resolvePath(cwd, a)
			if data, err := readFileCapped(p, 128<<10); err == nil {
				content := string(data)
				if strings.Contains(content, "process.roles=") || strings.Contains(content, "controller.quorum.voters=") {
					return true
				}
			}
		}
	}
	return false
}

func findKafkaConfigDir(args []string, cwd string) string {
	for _, a := range args {
		if strings.HasSuffix(strings.ToLower(a), ".properties") {
			p := resolvePath(cwd, a)
			if fileExists(p) {
				return filepath.Dir(p)
			}
		}
	}
	return ""
}

func extractJVMFlagValue(args []string, prefix string) string {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(a, prefix))
		}
	}
	return ""
}

func extractVersionFromClasspathOrDirs(classpath, cwd string, re *regexp.Regexp) string {
	if re == nil {
		return ""
	}
	if m := re.FindStringSubmatch(classpath); len(m) == 2 {
		return m[1]
	}
	for _, raw := range strings.Split(classpath, string(os.PathListSeparator)) {
		clean := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(raw), "*"), string(os.PathSeparator))
		if clean == "" {
			continue
		}
		abs := resolvePath(cwd, clean)
		if !dirExists(abs) {
			continue
		}
		entries, err := os.ReadDir(abs)
		if err != nil {
			continue
		}
		for i, ent := range entries {
			if i >= 400 {
				break
			}
			if m := re.FindStringSubmatch(ent.Name()); len(m) == 2 {
				return m[1]
			}
		}
	}
	return ""
}

func inferDirFromClasspath(classpath, cwd string) string {
	for _, raw := range strings.Split(classpath, string(os.PathListSeparator)) {
		clean := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(raw), "*"), string(os.PathSeparator))
		if clean == "" || clean == "." {
			continue
		}
		abs := resolvePath(cwd, clean)
		if dirExists(abs) {
			return abs
		}
		if fileExists(abs) {
			return filepath.Dir(abs)
		}
	}
	return ""
}

func extractManifestVersionFromArchive(archivePath string, keys ...string) string {
	data, err := readFileCapped(archivePath, 4<<20)
	if err != nil {
		return ""
	}
	// Fast scan for MANIFEST.MF key lines (works cleanly for uncompressed/store entries or test fixtures)
	text := string(data)
	for _, k := range keys {
		re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(k) + `:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
		if m := re.FindStringSubmatch(text); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func firstNonEmptyPath(candidates ...string) string {
	for _, c := range candidates {
		if strings.TrimSpace(c) != "" {
			return strings.TrimSpace(c)
		}
	}
	return ""
}
