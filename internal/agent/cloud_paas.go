package agent

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

// CloudPaaSTarget configures agentless read-only discovery of managed cloud data services & K8s clusters:
//   - AWS: RDS/Aurora, MSK (Managed Kafka), ElastiCache, EKS
//   - GCP: Cloud SQL, Memorystore for Redis, GKE
//   - Azure: PostgreSQL/MySQL Flexible Servers, Azure Cache for Redis, AKS
type CloudPaaSTarget struct {
	Provider        string        `yaml:"provider"` // aws, gcp, azure
	Region          string        `yaml:"region,omitempty"`
	Project         string        `yaml:"project,omitempty"`         // GCP project ID
	SubscriptionID  string        `yaml:"subscription_id,omitempty"` // Azure subscription ID
	AccessKeyID     string        `yaml:"access_key_id,omitempty"`   // AWS
	SecretAccessKey string        `yaml:"secret_access_key,omitempty"`
	SessionToken    string        `yaml:"session_token,omitempty"`
	AccessToken     string        `yaml:"access_token,omitempty"` // GCP / Azure Bearer token
	EndpointURL     string        `yaml:"endpoint_url,omitempty"` // Optional test/mock base URL override
	App             model.AppMeta `yaml:"app"`
}

// CollectAWSManagedDataServices discovers AWS RDS/Aurora, MSK (Kafka), ElastiCache, and EKS cluster versions
// agentlessly using Karon's zero-SDK pure-Go SigV4 signer.
func CollectAWSManagedDataServices(ctx context.Context, target CloudPaaSTarget, agentVersion string, httpClient *http.Client) (*model.Snapshot, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	region := strings.TrimSpace(firstNonEmpty(target.Region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION")))
	if region == "" {
		return nil, fmt.Errorf("aws region is required for managed data service discovery")
	}
	ak := firstNonEmpty(target.AccessKeyID, os.Getenv("AWS_ACCESS_KEY_ID"))
	sk := firstNonEmpty(target.SecretAccessKey, os.Getenv("AWS_SECRET_ACCESS_KEY"))
	st := firstNonEmpty(target.SessionToken, os.Getenv("AWS_SESSION_TOKEN"))
	if (ak == "" || sk == "") && target.EndpointURL == "" {
		if a, s, t, ok := resolveAWSAmbientCredentials(ctx, region, httpClient); ok {
			ak, sk, st = a, s, t
		}
	}

	now := time.Now().UTC()
	var procs []model.ProcessInfo
	var findings []model.SecurityFinding
	pidSeq := int32(7000)

	doAWSGet := func(service, hostPrefix, pathAndQuery string) ([]byte, error) {
		base := strings.TrimRight(strings.TrimSpace(target.EndpointURL), "/")
		if base == "" {
			base = fmt.Sprintf("https://%s.%s.amazonaws.com", hostPrefix, region)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+pathAndQuery, nil)
		if err != nil {
			return nil, err
		}
		if ak != "" && sk != "" {
			signAWSv4(req, region, service, ak, sk, st, now)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("aws %s returned HTTP %d", service, resp.StatusCode)
		}
		return body, nil
	}

	// 1. Amazon RDS / Aurora (DescribeDBInstances)
	if raw, err := doAWSGet("rds", "rds", "/?Action=DescribeDBInstances&Version=2014-10-31"); err == nil {
		var rdsResp struct {
			DBInstances []struct {
				DBInstanceIdentifier string `xml:"DBInstanceIdentifier"`
				Engine               string `xml:"Engine"`
				EngineVersion        string `xml:"EngineVersion"`
				PubliclyAccessible   bool   `xml:"PubliclyAccessible"`
				EndpointPort         uint32 `xml:"Endpoint>Port"`
			} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
		}
		if xml.Unmarshal(raw, &rdsResp) == nil {
			for _, db := range rdsResp.DBInstances {
				pidSeq++
				rt := normalizeCloudDBEngine(db.Engine)
				exp := "network"
				if db.PubliclyAccessible {
					exp = "internet"
					findings = append(findings, model.SecurityFinding{
						CheckID:     "unencrypted-datastore",
						Severity:    "CRITICAL",
						Title:       fmt.Sprintf("AWS RDS instance %q (%s %s) is PubliclyAccessible", db.DBInstanceIdentifier, db.Engine, db.EngineVersion),
						Detail:      fmt.Sprintf("Managed RDS database %s in %s has PubliclyAccessible=true.", db.DBInstanceIdentifier, region),
						Remediation: "Disable PubliclyAccessible on the RDS instance and restrict access to private VPC subnets.",
						AppName:     db.DBInstanceIdentifier,
					})
				}
				var ports []uint32
				if db.EndpointPort > 0 {
					ports = []uint32{db.EndpointPort}
				}
				procs = append(procs, model.ProcessInfo{
					PID:            pidSeq,
					Name:           db.DBInstanceIdentifier,
					AppName:        db.DBInstanceIdentifier,
					Runtime:        rt,
					RuntimeVersion: db.EngineVersion,
					Framework:      "AWS RDS (" + db.Engine + ")",
					ServedDir:      fmt.Sprintf("aws://rds/%s/%s", region, db.DBInstanceIdentifier),
					Exposure:       exp,
					ListeningPorts: ports,
				})
			}
		}
	}

	// 2. Amazon MSK (Managed Kafka)
	if raw, err := doAWSGet("kafka", "kafka", "/api/v1/clusters"); err == nil {
		var mskResp struct {
			ClusterInfoList []struct {
				ClusterName              string `json:"clusterName"`
				CurrentBrokerSoftwareInfo struct {
					KafkaVersion string `json:"kafkaVersion"`
				} `json:"currentBrokerSoftwareInfo"`
				EncryptionInfo struct {
					EncryptionInTransit struct {
						ClientBroker string `json:"clientBroker"`
					} `json:"encryptionInTransit"`
				} `json:"encryptionInfo"`
			} `json:"clusterInfoList"`
		}
		if json.Unmarshal(raw, &mskResp) == nil {
			for _, cl := range mskResp.ClusterInfoList {
				pidSeq++
				ver := cl.CurrentBrokerSoftwareInfo.KafkaVersion
				procs = append(procs, model.ProcessInfo{
					PID:            pidSeq,
					Name:           cl.ClusterName,
					AppName:        cl.ClusterName,
					Runtime:        "kafka",
					RuntimeVersion: ver,
					Framework:      "AWS MSK (Managed Kafka)",
					ServedDir:      fmt.Sprintf("aws://msk/%s/%s", region, cl.ClusterName),
					Exposure:       "network",
					ListeningPorts: []uint32{9092},
				})
				if strings.Contains(strings.ToUpper(cl.EncryptionInfo.EncryptionInTransit.ClientBroker), "PLAINTEXT") {
					findings = append(findings, model.SecurityFinding{
						CheckID:     "kafka-plaintext",
						Severity:    "HIGH",
						Title:       fmt.Sprintf("AWS MSK cluster %q allows PLAINTEXT client-broker traffic", cl.ClusterName),
						Detail:      fmt.Sprintf("MSK cluster %s permits unencrypted clientBroker=%s.", cl.ClusterName, cl.EncryptionInfo.EncryptionInTransit.ClientBroker),
						Remediation: "Enforce clientBroker=TLS on AWS MSK EncryptionInTransit settings.",
						AppName:     cl.ClusterName,
					})
				}
			}
		}
	}

	// 3. Amazon ElastiCache (Redis / Valkey / Memcached)
	if raw, err := doAWSGet("elasticache", "elasticache", "/?Action=DescribeCacheClusters&Version=2015-02-02"); err == nil {
		var ecResp struct {
			Clusters []struct {
				CacheClusterId string `xml:"CacheClusterId"`
				Engine         string `xml:"Engine"`
				EngineVersion  string `xml:"EngineVersion"`
			} `xml:"DescribeCacheClustersResult>CacheClusters>CacheCluster"`
		}
		if xml.Unmarshal(raw, &ecResp) == nil {
			for _, cl := range ecResp.Clusters {
				pidSeq++
				procs = append(procs, model.ProcessInfo{
					PID:            pidSeq,
					Name:           cl.CacheClusterId,
					AppName:        cl.CacheClusterId,
					Runtime:        normalizeCloudDBEngine(cl.Engine),
					RuntimeVersion: cl.EngineVersion,
					Framework:      "AWS ElastiCache (" + cl.Engine + ")",
					ServedDir:      fmt.Sprintf("aws://elasticache/%s/%s", region, cl.CacheClusterId),
					Exposure:       "network",
				})
			}
		}
	}

	// 4. Amazon EKS Cluster Versions (Kubernetes EOL Radar)
	if raw, err := doAWSGet("eks", "eks", "/clusters"); err == nil {
		var listResp struct {
			Clusters []string `json:"clusters"`
		}
		if json.Unmarshal(raw, &listResp) == nil {
			for _, name := range listResp.Clusters {
				if detRaw, derr := doAWSGet("eks", "eks", "/clusters/"+name); derr == nil {
					var det struct {
						Cluster struct {
							Name    string `json:"name"`
							Version string `json:"version"`
						} `json:"cluster"`
					}
					if json.Unmarshal(detRaw, &det) == nil && det.Cluster.Version != "" {
						pidSeq++
						procs = append(procs, model.ProcessInfo{
							PID:            pidSeq,
							Name:           "eks:" + name,
							AppName:        name,
							Runtime:        "kubernetes",
							RuntimeVersion: det.Cluster.Version,
							Framework:      "Amazon EKS Control Plane",
							ServedDir:      fmt.Sprintf("aws://eks/%s/%s", region, name),
							Exposure:       "network",
						})
					}
				}
			}
		}
	}

	return buildCloudPaaSSnapshot("aws-paas-"+region, "aws-paas", "AWS Managed Data & K8s ("+region+")", region, target.App, procs, findings, agentVersion), nil
}

// CollectGCPManagedDataServices discovers GCP Cloud SQL, Memorystore for Redis, and GKE cluster versions agentlessly.
func CollectGCPManagedDataServices(ctx context.Context, target CloudPaaSTarget, agentVersion string, httpClient *http.Client) (*model.Snapshot, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	project := strings.TrimSpace(firstNonEmpty(target.Project, os.Getenv("GOOGLE_CLOUD_PROJECT"), os.Getenv("GCP_PROJECT")))
	region := strings.TrimSpace(firstNonEmpty(target.Region, os.Getenv("GCP_REGION"), "-"))
	if project == "" {
		return nil, fmt.Errorf("gcp project is required")
	}
	token := firstNonEmpty(target.AccessToken, os.Getenv("GCP_ACCESS_TOKEN"))
	if token == "" && target.EndpointURL == "" {
		token = fetchGCPMetadataToken(ctx, httpClient)
	}

	doGCPGet := func(defaultHost, path string, out any) error {
		base := strings.TrimRight(strings.TrimSpace(target.EndpointURL), "/")
		if base == "" {
			base = defaultHost
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("gcp API %s returned HTTP %d", path, resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
	}

	var procs []model.ProcessInfo
	var findings []model.SecurityFinding
	pidSeq := int32(7500)

	// 1. GCP Cloud SQL (Postgres / MySQL / SQL Server)
	var sqlResp struct {
		Items []struct {
			Name            string `json:"name"`
			DatabaseVersion string `json:"databaseVersion"` // e.g. POSTGRES_14, MYSQL_8_0
			Region          string `json:"region"`
			Settings        struct {
				IPConfiguration struct {
					IPv4Enabled bool `json:"ipv4Enabled"`
				} `json:"ipConfiguration"`
			} `json:"settings"`
		} `json:"items"`
	}
	if doGCPGet("https://sqladmin.googleapis.com", "/sql/v1beta4/projects/"+project+"/instances", &sqlResp) == nil {
		for _, inst := range sqlResp.Items {
			pidSeq++
			rt, ver := parseGCPCloudSQLVersion(inst.DatabaseVersion)
			exp := "network"
			if inst.Settings.IPConfiguration.IPv4Enabled {
				exp = "internet"
			}
			procs = append(procs, model.ProcessInfo{
				PID:            pidSeq,
				Name:           inst.Name,
				AppName:        inst.Name,
				Runtime:        rt,
				RuntimeVersion: ver,
				Framework:      "GCP Cloud SQL (" + inst.DatabaseVersion + ")",
				ServedDir:      fmt.Sprintf("gcp://cloudsql/%s/%s", project, inst.Name),
				Exposure:       exp,
			})
		}
	}

	// 2. GCP Memorystore for Redis
	var redisResp struct {
		Instances []struct {
			Name         string `json:"name"`
			RedisVersion string `json:"redisVersion"` // e.g. REDIS_7_0
		} `json:"instances"`
	}
	if doGCPGet("https://redis.googleapis.com", fmt.Sprintf("/v1/projects/%s/locations/%s/instances", project, region), &redisResp) == nil {
		for _, inst := range redisResp.Instances {
			pidSeq++
			shortName := inst.Name[strings.LastIndex(inst.Name, "/")+1:]
			_, ver := parseGCPCloudSQLVersion(inst.RedisVersion)
			procs = append(procs, model.ProcessInfo{
				PID:            pidSeq,
				Name:           shortName,
				AppName:        shortName,
				Runtime:        "redis",
				RuntimeVersion: ver,
				Framework:      "GCP Memorystore (" + inst.RedisVersion + ")",
				ServedDir:      "gcp://memorystore/" + inst.Name,
				Exposure:       "network",
			})
		}
	}

	// 3. GCP GKE Clusters (Kubernetes EOL Radar)
	var gkeResp struct {
		Clusters []struct {
			Name                 string `json:"name"`
			CurrentMasterVersion string `json:"currentMasterVersion"`
			Location             string `json:"location"`
		} `json:"clusters"`
	}
	if doGCPGet("https://container.googleapis.com", fmt.Sprintf("/v1/projects/%s/locations/%s/clusters", project, region), &gkeResp) == nil {
		for _, cl := range gkeResp.Clusters {
			pidSeq++
			procs = append(procs, model.ProcessInfo{
				PID:            pidSeq,
				Name:           "gke:" + cl.Name,
				AppName:        cl.Name,
				Runtime:        "kubernetes",
				RuntimeVersion: cl.CurrentMasterVersion,
				Framework:      "Google GKE Control Plane",
				ServedDir:      fmt.Sprintf("gcp://gke/%s/%s/%s", project, cl.Location, cl.Name),
				Exposure:       "network",
			})
		}
	}

	return buildCloudPaaSSnapshot("gcp-paas-"+project, "gcp-paas", "GCP Managed Data & GKE ("+project+")", region, target.App, procs, findings, agentVersion), nil
}

// CollectAzureManagedDataServices discovers Azure PostgreSQL/MySQL Flexible Servers, Azure Cache for Redis, and AKS clusters.
func CollectAzureManagedDataServices(ctx context.Context, target CloudPaaSTarget, agentVersion string, httpClient *http.Client) (*model.Snapshot, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	subID := strings.TrimSpace(firstNonEmpty(target.SubscriptionID, os.Getenv("AZURE_SUBSCRIPTION_ID")))
	if subID == "" {
		return nil, fmt.Errorf("azure subscription_id is required")
	}
	token := firstNonEmpty(target.AccessToken, os.Getenv("AZURE_ACCESS_TOKEN"))
	if token == "" && target.EndpointURL == "" {
		token = fetchAzureIMDSToken(ctx, httpClient)
	}
	base := strings.TrimRight(firstNonEmpty(target.EndpointURL, "https://management.azure.com"), "/")

	doARMGet := func(path string, out any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("azure ARM %s returned HTTP %d", path, resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
	}

	var procs []model.ProcessInfo
	pidSeq := int32(8000)

	// 1. Azure PostgreSQL Flexible Servers
	var pgResp struct {
		Value []struct {
			Name       string `json:"name"`
			ID         string `json:"id"`
			Properties struct {
				Version string `json:"version"`
			} `json:"properties"`
		} `json:"value"`
	}
	if doARMGet(fmt.Sprintf("/subscriptions/%s/providers/Microsoft.DBforPostgreSQL/flexibleServers?api-version=2023-06-01-preview", subID), &pgResp) == nil {
		for _, srv := range pgResp.Value {
			pidSeq++
			procs = append(procs, model.ProcessInfo{
				PID:            pidSeq,
				Name:           srv.Name,
				AppName:        srv.Name,
				Runtime:        "postgres",
				RuntimeVersion: srv.Properties.Version,
				Framework:      "Azure Database for PostgreSQL",
				ServedDir:      firstNonEmpty(srv.ID, "azure://postgres/"+srv.Name),
				Exposure:       "network",
			})
		}
	}

	// 2. Azure Cache for Redis
	var redisResp struct {
		Value []struct {
			Name       string `json:"name"`
			ID         string `json:"id"`
			Properties struct {
				RedisVersion string `json:"redisVersion"`
			} `json:"properties"`
		} `json:"value"`
	}
	if doARMGet(fmt.Sprintf("/subscriptions/%s/providers/Microsoft.Cache/redis?api-version=2023-08-01", subID), &redisResp) == nil {
		for _, srv := range redisResp.Value {
			pidSeq++
			procs = append(procs, model.ProcessInfo{
				PID:            pidSeq,
				Name:           srv.Name,
				AppName:        srv.Name,
				Runtime:        "redis",
				RuntimeVersion: srv.Properties.RedisVersion,
				Framework:      "Azure Cache for Redis",
				ServedDir:      firstNonEmpty(srv.ID, "azure://redis/"+srv.Name),
				Exposure:       "network",
			})
		}
	}

	// 3. Azure AKS Clusters (Kubernetes EOL Radar)
	var aksResp struct {
		Value []struct {
			Name       string `json:"name"`
			ID         string `json:"id"`
			Properties struct {
				KubernetesVersion string `json:"kubernetesVersion"`
			} `json:"properties"`
		} `json:"value"`
	}
	if doARMGet(fmt.Sprintf("/subscriptions/%s/providers/Microsoft.ContainerService/managedClusters?api-version=2024-02-01", subID), &aksResp) == nil {
		for _, cl := range aksResp.Value {
			pidSeq++
			procs = append(procs, model.ProcessInfo{
				PID:            pidSeq,
				Name:           "aks:" + cl.Name,
				AppName:        cl.Name,
				Runtime:        "kubernetes",
				RuntimeVersion: cl.Properties.KubernetesVersion,
				Framework:      "Azure AKS Control Plane",
				ServedDir:      firstNonEmpty(cl.ID, "azure://aks/"+cl.Name),
				Exposure:       "network",
			})
		}
	}

	return buildCloudPaaSSnapshot("azure-paas-"+subID, "azure-paas", "Azure Managed Data & AKS", subID, target.App, procs, nil, agentVersion), nil
}

func normalizeCloudDBEngine(engine string) string {
	low := strings.ToLower(strings.TrimSpace(engine))
	switch {
	case strings.Contains(low, "postgres"):
		return "postgres"
	case strings.Contains(low, "mariadb"):
		return "mariadb"
	case strings.Contains(low, "mysql") || strings.Contains(low, "aurora"):
		return "mysql"
	case strings.Contains(low, "oracle"):
		return "oracle-db"
	case strings.Contains(low, "sqlserver") || strings.Contains(low, "mssql"):
		return "mssql"
	case strings.Contains(low, "valkey"):
		return "valkey"
	case strings.Contains(low, "redis"):
		return "redis"
	case strings.Contains(low, "memcached"):
		return "memcached"
	default:
		return low
	}
}

func parseGCPCloudSQLVersion(raw string) (string, string) {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(raw)), "_")
	if len(parts) < 2 {
		return normalizeCloudDBEngine(raw), ""
	}
	rt := normalizeCloudDBEngine(parts[0])
	ver := strings.Join(parts[1:], ".")
	return rt, ver
}

func buildCloudPaaSSnapshot(hostID, platform, osName, region string, appMeta model.AppMeta, procs []model.ProcessInfo, findings []model.SecurityFinding, agentVersion string) *model.Snapshot {
	if appMeta.Name == "" {
		appMeta.Name = hostID
	}
	if appMeta.Environment == "" {
		appMeta.Environment = "prod"
	}
	if agentVersion == "" {
		agentVersion = version.Normalized()
	}
	var comps []model.CycloneDXComponent
	for _, p := range procs {
		if p.Runtime != "" && p.RuntimeVersion != "" {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "platform",
				Name:    p.Runtime,
				Version: p.RuntimeVersion,
				PURL:    runtimePURL(p.Runtime, p.RuntimeVersion),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "cloud-paas"},
					{Name: "karon:source_dir", Value: p.ServedDir},
					{Name: "karon:app", Value: p.AppName},
					{Name: "karon:scanner", Value: "karon-cloud-paas"},
				},
			})
		}
	}
	return &model.Snapshot{
		SchemaVersion:    "1.0",
		AgentID:          "karon-" + hostID,
		AgentVersion:     agentVersion,
		CollectedAt:      time.Now().UTC(),
		App:              appMeta,
		Host:             model.HostInfo{Hostname: hostID, MachineID: hostID, OS: "cloud", OSName: osName, OSVersion: region, Platform: platform},
		Processes:        procs,
		SecurityFindings: findings,
		SBOM: model.CycloneDXBOM{
			BOMFormat:    "CycloneDX",
			SpecVersion:  "1.5",
			SerialNumber: "urn:uuid:" + uuid.NewString(),
			Version:      1,
			Components:   comps,
		},
	}
}
