package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/karon-sh/karon/internal/agent"
	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

func main() {
	// Production safety: keep karon-agent single-core so it never contends with host workloads.
	runtime.GOMAXPROCS(1)
	agentVersion := version.Normalized()

	var (
		showVersion   = flag.Bool("version", false, "Print karon-agent version and exit")
		configPath    = flag.String("config", "", "Path to YAML agent configuration file")
		serverURL     = flag.String("server", "", "Override karon-server URL (e.g. http://localhost:8080)")
		appName       = flag.String("app", "", "Override application name")
		envName       = flag.String("env", "", "Override environment (prod, staging, dev)")
		teamName      = flag.String("team", "", "Override owning team")
		interval      = flag.Duration("interval", 0, "Override scan interval (e.g. 60s, 5m)")
		zosmfURL        = flag.String("zosmf-url", "", "Optional IBM z/OSMF or Zowe REST API URL for agentless mainframe discovery")
		zosmfUser       = flag.String("zosmf-user", os.Getenv("KARON_ZOSMF_USER"), "Read-only IBM z/OSMF username")
		zosmfPassword   = flag.String("zosmf-password", os.Getenv("KARON_ZOSMF_PASSWORD"), "Read-only IBM z/OSMF password")
		zosmfOnly       = flag.Bool("zosmf-only", false, "Only poll configured z/OSMF targets (skip local host crawl)")
		zosmfInsecure   = flag.Bool("zosmf-insecure", false, "Skip TLS verification for self-signed internal z/OSMF certificates")
		vcenterURL      = flag.String("vcenter-url", "", "Optional VMware vCenter REST API URL for agentless ESXi/vCenter discovery")
		vcenterUser     = flag.String("vcenter-user", os.Getenv("KARON_VCENTER_USER"), "Read-only VMware vCenter username")
		vcenterPassword = flag.String("vcenter-password", os.Getenv("KARON_VCENTER_PASSWORD"), "Read-only VMware vCenter password")
		vcenterOnly     = flag.Bool("vcenter-only", false, "Only poll configured vCenter targets (skip local host crawl)")
		vcenterInsecure = flag.Bool("vcenter-insecure", false, "Skip TLS verification for internal vCenter certificates")
		awsRegion       = flag.String("aws-region", "", "Optional AWS region to poll AWS Lambda functions agentlessly (e.g. eu-west-2)")
		awsLambdaOnly   = flag.Bool("aws-lambda-only", false, "Only poll configured AWS Lambda targets (skip local host crawl)")
		gcpProject      = flag.String("gcp-project", "", "Optional GCP project ID to poll Cloud Functions & Cloud Run agentlessly")
		gcpRegion       = flag.String("gcp-region", "-", "GCP region for serverless discovery (default '-' for all locations)")
		gcpOnly         = flag.Bool("gcp-only", false, "Only poll configured GCP serverless targets (skip local host crawl)")
		azureSub        = flag.String("azure-subscription", "", "Optional Azure Subscription ID to poll Azure Functions & App Service agentlessly")
		azureOnly       = flag.Bool("azure-only", false, "Only poll configured Azure Functions targets (skip local host crawl)")
		awsPaasRegion   = flag.String("aws-paas", "", "Optional AWS region to poll managed RDS/Aurora, MSK Kafka, ElastiCache, and EKS versions agentlessly")
		gcpPaasProject  = flag.String("gcp-paas", "", "Optional GCP project ID to poll Cloud SQL, Memorystore, and GKE versions agentlessly")
		azurePaasSub    = flag.String("azure-paas", "", "Optional Azure Subscription ID to poll Managed PostgreSQL, Redis Cache, and AKS versions agentlessly")
		cloudPaasOnly   = flag.Bool("cloud-paas-only", false, "Only poll configured managed cloud PaaS targets (skip local host crawl)")
		scanImage       = flag.String("scan-image", os.Getenv("KARON_SCAN_IMAGE"), "Pre-deploy CI mode: scan a container image or dir:<path> and evaluate against Karon Runtime Policies")
		policyFailOn    = flag.String("policy-fail-on", "high", "Severity threshold for --scan-image CI gate (critical, high, medium, low)")
		netConntrack    = flag.Bool("net-conntrack", false, "Opt-in read-only Linux conntrack (/proc/net/nf_conntrack) capture for short-lived outbound TCP flows")
		enrollToken     = flag.String("enroll-token", os.Getenv("KARON_ENROLL_TOKEN"), "Optional short-lived bootstrap token for 1-click host-scoped mTLS certificate enrollment")
		enrollDir       = flag.String("enroll-dir", os.Getenv("KARON_ENROLL_DIR"), "Directory to persist enrolled mTLS client cert/key & CA for zero-restart rotation")
		once            = flag.Bool("once", false, "Run a single discovery & submission cycle and exit")
		dryRun          = flag.Bool("dry-run", false, "Print discovered snapshot JSON to stdout instead of submitting")
	)
	flag.Parse()
	if *showVersion {
		fmt.Printf("karon-agent v%s\n", agentVersion)
		return
	}

	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("karon-agent: %v", err)
	}
	if *serverURL != "" {
		cfg.ServerURL = strings.TrimRight(strings.TrimSpace(*serverURL), "/")
	}
	if *appName != "" {
		cfg.App.Name = *appName
	}
	if *envName != "" {
		cfg.App.Environment = *envName
	}
	if *teamName != "" {
		cfg.App.Team = *teamName
	}
	// Propagate explicit CLI --app/--env/--team overrides to env-loaded remote targets too
	if *appName != "" || *envName != "" || *teamName != "" {
		applyMeta := func(m *model.AppMeta) {
			if *appName != "" {
				m.Name = *appName
			}
			if *envName != "" {
				m.Environment = *envName
			}
			if *teamName != "" {
				m.Team = *teamName
			}
		}
		for i := range cfg.ZOSMFTargets {
			applyMeta(&cfg.ZOSMFTargets[i].App)
		}
		for i := range cfg.VCenterTargets {
			applyMeta(&cfg.VCenterTargets[i].App)
		}
		for i := range cfg.AWSLambdaTargets {
			applyMeta(&cfg.AWSLambdaTargets[i].App)
		}
		for i := range cfg.GCPServerlessTargets {
			applyMeta(&cfg.GCPServerlessTargets[i].App)
		}
		for i := range cfg.AzureFunctionsTargets {
			applyMeta(&cfg.AzureFunctionsTargets[i].App)
		}
		for i := range cfg.CloudPaaSTargets {
			applyMeta(&cfg.CloudPaaSTargets[i].App)
		}
	}
	if *interval > 0 {
		cfg.Interval = *interval
	}
	if *zosmfURL != "" {
		cfg.ZOSMFTargets = append(cfg.ZOSMFTargets, agent.ZOSMFTarget{
			Name:               cfg.App.Name,
			URL:                *zosmfURL,
			Username:           *zosmfUser,
			Password:           *zosmfPassword,
			InsecureSkipVerify: *zosmfInsecure,
			App:                cfg.App,
		})
	}
	if *zosmfOnly {
		cfg.ZOSMFOnly = true
	}
	if *vcenterURL != "" {
		cfg.VCenterTargets = append(cfg.VCenterTargets, agent.VCenterTarget{
			Name:               cfg.App.Name,
			URL:                *vcenterURL,
			Username:           *vcenterUser,
			Password:           *vcenterPassword,
			InsecureSkipVerify: *vcenterInsecure,
			App:                cfg.App,
		})
	}
	if *vcenterOnly {
		cfg.VCenterOnly = true
	}
	if *awsRegion != "" {
		cfg.AWSLambdaTargets = append(cfg.AWSLambdaTargets, agent.AWSLambdaTarget{
			Region: *awsRegion,
			App:    cfg.App,
		})
	}
	if *awsLambdaOnly {
		cfg.AWSLambdaOnly = true
	}
	if *gcpProject != "" {
		cfg.GCPServerlessTargets = append(cfg.GCPServerlessTargets, agent.GCPServerlessTarget{
			Project: *gcpProject,
			Region:  *gcpRegion,
			App:     cfg.App,
		})
	}
	if *gcpOnly {
		cfg.GCPOnly = true
	}
	if *azureSub != "" {
		cfg.AzureFunctionsTargets = append(cfg.AzureFunctionsTargets, agent.AzureFunctionsTarget{
			SubscriptionID: *azureSub,
			App:            cfg.App,
		})
	}
	if *azureOnly {
		cfg.AzureOnly = true
	}
	if *awsPaasRegion != "" {
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, agent.CloudPaaSTarget{Provider: "aws", Region: *awsPaasRegion, App: cfg.App})
	}
	if *gcpPaasProject != "" {
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, agent.CloudPaaSTarget{Provider: "gcp", Project: *gcpPaasProject, Region: *gcpRegion, App: cfg.App})
	}
	if *azurePaasSub != "" {
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, agent.CloudPaaSTarget{Provider: "azure", SubscriptionID: *azurePaasSub, App: cfg.App})
	}
	if *cloudPaasOnly {
		cfg.CloudPaaSOnly = true
	}
	if *netConntrack {
		cfg.Scan.NetConntrack = true
	}

	// Optional 1-click bootstrap enrollment: mints host-scoped mTLS client cert & persists under --enroll-dir.
	if strings.TrimSpace(*enrollToken) != "" {
		dir := strings.TrimSpace(*enrollDir)
		if dir == "" {
			dir = "/var/lib/karon/pki"
		}
		hostname, _ := os.Hostname()
		eCtx, eCancel := context.WithTimeout(context.Background(), 20*time.Second)
		res, err := agent.EnrollAgent(eCtx, cfg.ServerURL, *enrollToken, hostname, dir, nil)
		eCancel()
		if err != nil {
			log.Fatalf("karon-agent --enroll-token: %v", err)
		}
		cfg.TLS.ClientCert = res.ClientCertPath
		cfg.TLS.ClientKey = res.ClientKeyPath
		if res.CACertPath != "" {
			cfg.TLS.CACert = res.CACertPath
		}
		if res.AppName != "" && *appName == "" {
			cfg.App.Name = res.AppName
		}
		if res.Environment != "" && *envName == "" {
			cfg.App.Environment = res.Environment
		}
		if res.Team != "" && *teamName == "" {
			cfg.App.Team = res.Team
		}
		log.Printf("[karon-agent] enrolled mTLS identity cn=%s expires=%s dir=%s", res.CommonName, res.NotAfter.Format(time.RFC3339), dir)
	}

	crawler := agent.NewProcessCrawler(cfg)
	sbomCollector := agent.NewSBOMCollector(cfg)
	client, err := agent.NewClientWithTLS(cfg.ServerURL, cfg.APIKey, cfg.TLS)
	if err != nil {
		log.Fatalf("karon-agent: tls setup error: %v", err)
	}
	if cfg.SpoolDir != "" {
		client.SetSpoolDir(cfg.SpoolDir)
	}

	// Pre-Deploy CI Image Policy Gate mode (--scan-image)
	if *scanImage != "" {
		ciCtx, ciStop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer ciStop()
		snap, err := agent.ScanContainerImage(ciCtx, *scanImage, cfg, agentVersion)
		if err != nil {
			log.Fatalf("karon-agent --scan-image: %v", err)
		}
		if *dryRun || cfg.ServerURL == "" {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(snap)
			return
		}
		passed, reportBytes, err := client.EvaluateSnapshotPolicy(ciCtx, snap, *policyFailOn)
		if err != nil {
			log.Fatalf("karon-agent policy gate error: %v", err)
		}
		_, _ = os.Stdout.Write(reportBytes)
		if !passed {
			os.Exit(2)
		}
		return
	}

	runDaemon := func(ctx context.Context) {
		submitOrPrint := func(snap *model.Snapshot) {
			if *dryRun {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(snap); err != nil {
					log.Printf("[karon-agent] encode error: %v", err)
				}
				return
			}
			if err := client.Submit(ctx, snap); err != nil {
				log.Printf("[karon-agent] submit failed (%s): %v", snap.AgentID, err)
			} else {
				log.Printf("[karon-agent] submitted snapshot (%s) to %s successfully", snap.AgentID, cfg.ServerURL)
			}
		}

		scanCount := 0
		runScan := func() {
			scanCount++
			if scanCount%20 == 0 {
				crawler.ResetCaches()
			}
			// Zero-restart automated mTLS certificate rotation check before expiry
			if dir := strings.TrimSpace(*enrollDir); dir != "" && scanCount%10 == 1 {
				if rotated, rerr := agent.RotateAgentCertIfNeeded(ctx, client, dir, 14*24*time.Hour); rerr != nil {
					log.Printf("[karon-agent] mTLS auto-rotation warning: %v", rerr)
				} else if rotated {
					log.Printf("[karon-agent] rotated mTLS client certificate seamlessly in %s (zero restart)", dir)
				}
			}

			if !cfg.ZOSMFOnly && !cfg.VCenterOnly && !cfg.AWSLambdaOnly && !cfg.GCPOnly && !cfg.AzureOnly && !cfg.CloudPaaSOnly {
				log.Printf("[karon-agent] scanning host=%s app=%s env=%s ...", cfg.AgentID, cfg.App.Name, cfg.App.Environment)

				hostInfo := agent.CollectHostInfo()
				procs, err := crawler.Crawl()
				if err != nil {
					log.Printf("[karon-agent] process crawl error: %v", err)
				}
				sbom, scannerInfo := sbomCollector.Collect(hostInfo, procs)
				tlsCerts := agent.CollectTLSCerts(procs, cfg.Scan.ScanTLSCerts)
				findings := agent.AuditProcessPosture(hostInfo, procs)

				snap := &model.Snapshot{
					SchemaVersion:    "1.0",
					AgentID:          cfg.AgentID,
					AgentVersion:     agentVersion,
					CollectedAt:      time.Now().UTC(),
					App:              cfg.App,
					Host:             hostInfo,
					Processes:        procs,
					TLSCerts:         tlsCerts,
					SecurityFindings: findings,
					SBOM:             sbom,
					Scanner:          scannerInfo,
				}

				log.Printf("[karon-agent] discovered os=%s %s arch=%s platform=%s processes=%d tls_certs=%d findings=%d sbom_components=%d syft=%v (%dms)",
					hostInfo.OSName, hostInfo.OSVersion, hostInfo.Arch, hostInfo.Platform,
					len(procs), len(tlsCerts), len(findings), len(sbom.Components), scannerInfo.SyftAvailable, scannerInfo.DurationMS)

				submitOrPrint(snap)
			}

			for _, target := range cfg.ZOSMFTargets {
				log.Printf("[karon-agent] polling IBM z/OSMF target=%s url=%s ...", target.Name, target.URL)
				snap, err := agent.CollectZOSMF(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] z/OSMF poll error (%s): %v", target.URL, err)
					continue
				}
				log.Printf("[karon-agent] discovered z/OS lpar=%s os=%s %s jobs=%d sbom_components=%d (%dms)",
					snap.Host.Hostname, snap.Host.OSName, snap.Host.OSVersion,
					len(snap.Processes), len(snap.SBOM.Components), snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.VCenterTargets {
				log.Printf("[karon-agent] polling VMware vCenter target=%s url=%s ...", target.Name, target.URL)
				snaps, err := agent.CollectVCenter(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] vCenter poll error (%s): %v", target.URL, err)
					continue
				}
				log.Printf("[karon-agent] discovered vCenter + %d ESXi hosts from %s", len(snaps)-1, target.URL)
				for _, snap := range snaps {
					submitOrPrint(snap)
				}
			}

			for _, target := range cfg.AWSLambdaTargets {
				log.Printf("[karon-agent] polling AWS Lambda region=%s ...", target.Region)
				snap, err := agent.CollectAWSLambda(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] AWS Lambda poll error (%s): %v", target.Region, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d AWS Lambda functions in %s (%dms)",
					len(snap.Processes), target.Region, snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.GCPServerlessTargets {
				log.Printf("[karon-agent] polling GCP Serverless project=%s region=%s ...", target.Project, target.Region)
				snap, err := agent.CollectGCPServerless(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] GCP Serverless poll error (%s/%s): %v", target.Project, target.Region, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d GCP Functions/Cloud Run services in %s (%dms)",
					len(snap.Processes), target.Project, snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.AzureFunctionsTargets {
				log.Printf("[karon-agent] polling Azure Functions subscription=%s ...", target.SubscriptionID)
				snap, err := agent.CollectAzureFunctions(ctx, target, agentVersion)
				if err != nil {
					log.Printf("[karon-agent] Azure Functions poll error (%s): %v", target.SubscriptionID, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d Azure Functions/App Services (%dms)",
					len(snap.Processes), snap.Scanner.DurationMS)
				submitOrPrint(snap)
			}

			for _, target := range cfg.CloudPaaSTargets {
				var (
					snap *model.Snapshot
					err  error
				)
				switch strings.ToLower(strings.TrimSpace(target.Provider)) {
				case "aws":
					log.Printf("[karon-agent] polling AWS managed data services & EKS region=%s ...", target.Region)
					snap, err = agent.CollectAWSManagedDataServices(ctx, target, agentVersion, nil)
				case "gcp":
					log.Printf("[karon-agent] polling GCP Cloud SQL, Memorystore & GKE project=%s ...", target.Project)
					snap, err = agent.CollectGCPManagedDataServices(ctx, target, agentVersion, nil)
				case "azure":
					log.Printf("[karon-agent] polling Azure Managed Data & AKS subscription=%s ...", target.SubscriptionID)
					snap, err = agent.CollectAzureManagedDataServices(ctx, target, agentVersion, nil)
				default:
					continue
				}
				if err != nil {
					log.Printf("[karon-agent] cloud PaaS poll error (%s): %v", target.Provider, err)
					continue
				}
				log.Printf("[karon-agent] discovered %d managed cloud PaaS / K8s control-plane services (%s)",
					len(snap.Processes), target.Provider)
				submitOrPrint(snap)
			}

			// Return transient scan buffers to the OS to keep idle RSS low
			debug.FreeOSMemory()
		}

		runScan()
		if *once || *dryRun {
			return
		}

		fmt.Fprintf(os.Stderr, "[karon-agent] daemon running; scanning every ~%s (±15%% jitter, GOMAXPROCS=1)\n", cfg.Interval)
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		timer := time.NewTimer(jitterDuration(cfg.Interval, rng))
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				log.Printf("[karon-agent] shutting down cleanly")
				return
			case <-timer.C:
				runScan()
				timer.Reset(jitterDuration(cfg.Interval, rng))
			}
		}
	}

	// Native Windows Service Control Manager (SCM) lifecycle when installed as a Windows Service
	if !*once && !*dryRun && maybeRunAsWindowsService(runDaemon) {
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	runDaemon(ctx)
}

func jitterDuration(base time.Duration, rng *rand.Rand) time.Duration {
	if base <= 0 {
		return 60 * time.Second
	}
	// ±15% jitter avoids fleet-wide thundering herds on karon-server
	spread := float64(base) * 0.15
	offset := (rng.Float64()*2 - 1) * spread
	d := time.Duration(float64(base) + offset)
	if d < time.Second {
		return time.Second
	}
	return d
}
