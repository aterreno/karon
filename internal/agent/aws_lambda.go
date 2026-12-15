package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aterreno/karon/internal/model"
)

// AWSLambdaTarget configures agentless read-only discovery of AWS Lambda functions in a region.
// Requires only IAM `lambda:ListFunctions` permission.
type AWSLambdaTarget struct {
	Name            string        `yaml:"name,omitempty"`
	Region          string        `yaml:"region"`                       // e.g. eu-west-2, us-east-1
	EndpointURL     string        `yaml:"endpoint_url,omitempty"`       // Optional override (e.g. LocalStack)
	AccessKeyID     string        `yaml:"access_key_id,omitempty"`      // Falls back to AWS_ACCESS_KEY_ID
	SecretAccessKey string        `yaml:"secret_access_key,omitempty"`  // Falls back to AWS_SECRET_ACCESS_KEY
	SessionToken    string        `yaml:"session_token,omitempty"`      // Falls back to AWS_SESSION_TOKEN
	AccountID       string        `yaml:"account_id,omitempty"`         // Optional label (auto-extracted from FunctionArn)
	App             model.AppMeta `yaml:"app"`
}

type awsListFunctionsResp struct {
	Functions  []awsLambdaFunction `json:"Functions"`
	NextMarker string              `json:"NextMarker"`
}

type awsLambdaFunction struct {
	FunctionName  string           `json:"FunctionName"`
	FunctionArn   string           `json:"FunctionArn"`
	Runtime       string           `json:"Runtime"`
	Role          string           `json:"Role"`
	Handler       string           `json:"Handler"`
	CodeSize      int64            `json:"CodeSize"`
	Description   string           `json:"Description"`
	Timeout       int              `json:"Timeout"`
	MemorySize    int              `json:"MemorySize"`
	LastModified  string           `json:"LastModified"`
	Version       string           `json:"Version"`
	PackageType   string           `json:"PackageType"` // Zip or Image
	Architectures []string         `json:"Architectures"`
	Layers        []awsLambdaLayer `json:"Layers"`
}

type awsLambdaLayer struct {
	Arn      string `json:"Arn"`
	CodeSize int64  `json:"CodeSize"`
}

var reLambdaRuntime = regexp.MustCompile(`^([a-zA-Z]+)(\d+(?:\.\d+)?)`)

// CollectAWSLambda performs agentless read-only discovery of all AWS Lambda functions in a region
// using pure-Go AWS SigV4 (zero AWS SDK bloat) and returns a standard Karon Snapshot.
func CollectAWSLambda(ctx context.Context, target AWSLambdaTarget, agentVersion string) (*model.Snapshot, error) {
	httpClient := &http.Client{Timeout: 25 * time.Second}
	return collectAWSLambdaWithClient(ctx, target, agentVersion, httpClient, time.Now().UTC())
}

func collectAWSLambdaWithClient(ctx context.Context, target AWSLambdaTarget, agentVersion string, httpClient *http.Client, now time.Time) (*model.Snapshot, error) {
	start := time.Now()
	region := strings.TrimSpace(target.Region)
	if region == "" {
		region = strings.TrimSpace(os.Getenv("AWS_REGION"))
	}
	if region == "" {
		region = strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION"))
	}
	if region == "" {
		return nil, fmt.Errorf("aws lambda region is empty")
	}

	accessKey := firstNonEmpty(target.AccessKeyID, os.Getenv("AWS_ACCESS_KEY_ID"))
	secretKey := firstNonEmpty(target.SecretAccessKey, os.Getenv("AWS_SECRET_ACCESS_KEY"))
	sessionToken := firstNonEmpty(target.SessionToken, os.Getenv("AWS_SESSION_TOKEN"))

	baseURL := strings.TrimRight(strings.TrimSpace(target.EndpointURL), "/")
	if baseURL == "" {
		baseURL = fmt.Sprintf("https://lambda.%s.amazonaws.com", region)
	}

	var allFuncs []awsLambdaFunction
	marker := ""
	for page := 0; page < 50; page++ {
		path := "/2015-03-31/functions"
		query := ""
		if marker != "" {
			query = "Marker=" + url.QueryEscape(marker)
		}
		fullURL := baseURL + path
		if query != "" {
			fullURL += "?" + query
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if accessKey != "" && secretKey != "" {
			signAWSv4(req, region, "lambda", accessKey, secretKey, sessionToken, now)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("aws lambda ListFunctions (%s): %w", region, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("aws lambda ListFunctions returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var out awsListFunctionsResp
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("decode aws lambda response: %w", err)
		}
		allFuncs = append(allFuncs, out.Functions...)
		if out.NextMarker == "" {
			break
		}
		marker = out.NextMarker
	}

	accountID := target.AccountID
	if accountID == "" && len(allFuncs) > 0 {
		// ARN format: arn:aws:lambda:<region>:<account-id>:function:<name>
		parts := strings.Split(allFuncs[0].FunctionArn, ":")
		if len(parts) >= 5 {
			accountID = parts[4]
		}
	}
	if accountID == "" {
		accountID = "aws"
	}

	var procs []model.ProcessInfo
	var comps []model.CycloneDXComponent
	seenComp := map[string]bool{}
	var scannedPaths []string

	addComp := func(ctype, name, ver, purl, eco, srcDir string) {
		if seenComp[purl+"|"+srcDir] {
			return
		}
		seenComp[purl+"|"+srcDir] = true
		comps = append(comps, model.CycloneDXComponent{
			BOMRef:  purl,
			Type:    ctype,
			Name:    name,
			Version: ver,
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: eco},
				{Name: "karon:source_dir", Value: srcDir},
				{Name: "karon:scanner", Value: "aws-lambda-api"},
			},
		})
	}

	for idx, fn := range allFuncs {
		rt, rtVer := parseLambdaRuntime(fn.Runtime, fn.PackageType)
		modTime := parseLambdaTimestamp(fn.LastModified)
		arch := "x86_64"
		if len(fn.Architectures) > 0 {
			arch = fn.Architectures[0]
		}
		pkgType := firstNonEmpty(fn.PackageType, "Zip")
		served := firstNonEmpty(fn.FunctionArn, "lambda://"+region+"/"+fn.FunctionName)
		scannedPaths = append(scannedPaths, served)

		detail := fmt.Sprintf("AWS Lambda %s (%s, %dMB, %s)", firstNonEmpty(fn.Runtime, pkgType), arch, fn.MemorySize, pkgType)
		procs = append(procs, model.ProcessInfo{
			PID:                int32(3000 + idx),
			PPID:               1,
			User:               "aws-lambda",
			Name:               fn.FunctionName,
			Exe:                firstNonEmpty(fn.Runtime, "container-image"),
			Cmdline:            fmt.Sprintf("lambda:%s handler=%s runtime=%s mem=%dMB", fn.FunctionName, firstNonEmpty(fn.Handler, pkgType), firstNonEmpty(fn.Runtime, "image"), fn.MemorySize),
			Cwd:                served,
			ServedDir:          served,
			Entrypoint:         firstNonEmpty(fn.Handler, pkgType),
			Runtime:            rt,
			RuntimeVersion:     rtVer,
			RuntimeDetail:      detail,
			Framework:          "AWS Lambda",
			MemoryRSSMB:        float64(fn.MemorySize),
			StartedAt:          modTime,
			ArtifactModifiedAt: modTime,
			AppName:            fn.FunctionName,
		})

		if rt != "" && rtVer != "" {
			addComp("platform", rt, rtVer, runtimePURL(rt, rtVer), "AWS-Lambda", served)
		}
		for _, layer := range fn.Layers {
			lName, lVer := parseLayerArn(layer.Arn)
			if lName != "" {
				purl := fmt.Sprintf("pkg:generic/aws-lambda-layer/%s@%s", lName, lVer)
				addComp("library", lName, lVer, purl, "AWS-Lambda-Layer", served)
			}
		}
	}

	appMeta := target.App
	if appMeta.Name == "" {
		appMeta.Name = firstNonEmpty(target.Name, "aws-lambda-"+region)
	}
	if appMeta.Environment == "" {
		appMeta.Environment = "prod"
	}
	if appMeta.Team == "" {
		appMeta.Team = "cloud-platform"
	}
	if appMeta.BusinessUnit == "" {
		appMeta.BusinessUnit = "Infrastructure & Cloud"
	}
	if appMeta.Criticality == "" {
		appMeta.Criticality = "tier-1"
	}

	hostname := fmt.Sprintf("aws-lambda-%s-%s", accountID, region)
	return &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-" + hostname,
		AgentVersion:  agentVersion,
		CollectedAt:   now,
		App:           appMeta,
		Host: model.HostInfo{
			Hostname:      hostname,
			MachineID:     hostname,
			OS:            "linux",
			OSName:        "Amazon Linux (AWS Lambda)",
			OSVersion:     region,
			OSDistro:      "amazon-linux",
			KernelVersion: "serverless",
			Arch:          "serverless",
			Platform:      "aws-lambda",
		},
		Processes: procs,
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components:  comps,
		},
		Scanner: model.ScannerInfo{
			SyftAvailable: false,
			SyftVersion:   "aws-lambda-rest-api",
			ScannedPaths:  scannedPaths,
			DurationMS:    time.Since(start).Milliseconds(),
		},
	}, nil
}

// parseLambdaRuntime maps AWS Lambda runtime identifiers (e.g. "nodejs18.x", "python3.8", "java11", "dotnet6")
// to Karon's normalized runtime + version for automatic EOL & runtime-matrix matching.
func parseLambdaRuntime(raw, pkgType string) (runtimeName, version string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		if strings.EqualFold(pkgType, "Image") {
			return "container", "image"
		}
		return "serverless", ""
	}
	if strings.HasPrefix(s, "provided") {
		ver := strings.TrimPrefix(s, "provided.")
		if ver == s {
			ver = "custom"
		}
		return "custom-runtime", ver
	}
	if m := reLambdaRuntime.FindStringSubmatch(s); len(m) == 3 {
		name := m[1]
		ver := m[2]
		switch name {
		case "nodejs":
			return "nodejs", ver
		case "python":
			return "python", ver
		case "java":
			return "java", ver
		case "dotnet", "dotnetcore":
			return "dotnet", ver
		case "ruby":
			return "ruby", ver
		case "go":
			return "go", ver
		default:
			return name, ver
		}
	}
	return s, ""
}

func parseLambdaTimestamp(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		"2006-01-02T15:04:05.000-0700",
		"2006-01-02T15:04:05.000+0000",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func parseLayerArn(arn string) (name, ver string) {
	// arn:aws:lambda:<region>:<acct>:layer:<layer-name>:<version>
	parts := strings.Split(arn, ":")
	if len(parts) >= 8 {
		return parts[6], parts[7]
	}
	return "", ""
}

// signAWSv4 signs an HTTP GET request with AWS Signature Version 4 (zero external dependencies).
func signAWSv4(req *http.Request, region, service, accessKey, secretKey, sessionToken string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	emptyHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	req.Header.Set("X-Amz-Date", amzDate)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	host := req.URL.Host
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-date:%s\n", host, amzDate)
	signedHeaders := "host;x-amz-date"
	if sessionToken != "" {
		canonicalHeaders += fmt.Sprintf("x-amz-security-token:%s\n", sessionToken)
		signedHeaders += ";x-amz-security-token"
	}

	canonicalReq := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		emptyHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, hex.EncodeToString(crSum[:]))

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", auth)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}
