package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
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
	if (accessKey == "" || secretKey == "") && strings.TrimSpace(target.EndpointURL) == "" {
		if ak, sk, st, ok := resolveAWSAmbientCredentials(ctx, region, httpClient); ok {
			accessKey, secretKey, sessionToken = ak, sk, st
		}
	}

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

// resolveAWSAmbientCredentials resolves temporary IAM credentials without static keys,
// supporting EKS IRSA (WebIdentity), ECS Task Roles, and EC2 IMDSv2 in standard AWS SDK order.
func resolveAWSAmbientCredentials(ctx context.Context, region string, httpClient *http.Client) (accessKey, secretKey, sessionToken string, ok bool) {
	// 1. EKS IRSA (AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN)
	tokenFile := strings.TrimSpace(os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE"))
	roleARN := strings.TrimSpace(os.Getenv("AWS_ROLE_ARN"))
	if tokenFile != "" && roleARN != "" {
		stsEndpoint := firstNonEmpty(os.Getenv("KARON_AWS_STS_ENDPOINT"), fmt.Sprintf("https://sts.%s.amazonaws.com", region))
		if ak, sk, st, err := fetchAWSWebIdentityCreds(ctx, httpClient, stsEndpoint, roleARN, tokenFile); err == nil && ak != "" && sk != "" {
			return ak, sk, st, true
		}
	}

	// 2. ECS Task Role (AWS_CONTAINER_CREDENTIALS_RELATIVE_URI or FULL_URI)
	if relURI := strings.TrimSpace(os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")); relURI != "" {
		ecsURL := "http://169.254.170.2" + relURI
		if ak, sk, st, err := fetchAWSECSCreds(ctx, httpClient, ecsURL, ""); err == nil && ak != "" && sk != "" {
			return ak, sk, st, true
		}
	} else if fullURI := strings.TrimSpace(os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")); fullURI != "" {
		if ak, sk, st, err := fetchAWSECSCreds(ctx, httpClient, fullURI, os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")); err == nil && ak != "" && sk != "" {
			return ak, sk, st, true
		}
	}

	// 3. EC2 IMDSv2 Instance Profile (short 3s timeout so non-EC2 hosts never stall)
	imdsBase := firstNonEmpty(os.Getenv("KARON_AWS_IMDS_ENDPOINT"), "http://169.254.169.254")
	imdsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if ak, sk, st, err := fetchAWSIMDSv2Creds(imdsCtx, httpClient, imdsBase); err == nil && ak != "" && sk != "" {
		return ak, sk, st, true
	}
	return "", "", "", false
}

func fetchAWSWebIdentityCreds(ctx context.Context, httpClient *http.Client, stsBaseURL, roleARN, tokenFile string) (string, string, string, error) {
	rawToken, err := readFileCapped(tokenFile, 256*1024)
	if err != nil {
		return "", "", "", err
	}
	jwt := strings.TrimSpace(string(rawToken))
	if jwt == "" {
		return "", "", "", fmt.Errorf("empty web identity token file")
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {roleARN},
		"RoleSessionName":  {"karon-agent-readonly"},
		"WebIdentityToken": {jwt},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(stsBaseURL, "/")+"/", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode >= 400 {
		return "", "", "", fmt.Errorf("sts AssumeRoleWithWebIdentity status %d", resp.StatusCode)
	}
	var out struct {
		Result struct {
			Creds struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if err := xml.Unmarshal(body, &out); err != nil {
		return "", "", "", err
	}
	return out.Result.Creds.AccessKeyID, out.Result.Creds.SecretAccessKey, out.Result.Creds.SessionToken, nil
}

func fetchAWSECSCreds(ctx context.Context, httpClient *http.Client, credURL, authHeader string) (string, string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, credURL, nil)
	if err != nil {
		return "", "", "", err
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", "", "", fmt.Errorf("ecs creds status %d", resp.StatusCode)
	}
	var creds struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&creds); err != nil {
		return "", "", "", err
	}
	return creds.AccessKeyID, creds.SecretAccessKey, creds.Token, nil
}

func fetchAWSIMDSv2Creds(ctx context.Context, httpClient *http.Client, imdsBase string) (string, string, string, error) {
	base := strings.TrimRight(imdsBase, "/")
	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/latest/api/token", nil)
	if err != nil {
		return "", "", "", err
	}
	tokenReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "300")
	tokenResp, err := httpClient.Do(tokenReq)
	if err != nil {
		return "", "", "", err
	}
	tokenBytes, err := io.ReadAll(io.LimitReader(tokenResp.Body, 8192))
	tokenResp.Body.Close()
	if err != nil || tokenResp.StatusCode >= 400 {
		return "", "", "", fmt.Errorf("imds token status %d", tokenResp.StatusCode)
	}
	imdsToken := strings.TrimSpace(string(tokenBytes))

	roleReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/latest/meta-data/iam/security-credentials/", nil)
	if err != nil {
		return "", "", "", err
	}
	roleReq.Header.Set("X-aws-ec2-metadata-token", imdsToken)
	roleResp, err := httpClient.Do(roleReq)
	if err != nil {
		return "", "", "", err
	}
	roleBytes, err := io.ReadAll(io.LimitReader(roleResp.Body, 4096))
	roleResp.Body.Close()
	if err != nil || roleResp.StatusCode >= 400 {
		return "", "", "", fmt.Errorf("imds role status %d", roleResp.StatusCode)
	}
	roleName := strings.TrimSpace(strings.Split(strings.TrimSpace(string(roleBytes)), "\n")[0])
	if roleName == "" {
		return "", "", "", fmt.Errorf("empty imds role")
	}

	credReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/latest/meta-data/iam/security-credentials/"+url.PathEscape(roleName), nil)
	if err != nil {
		return "", "", "", err
	}
	credReq.Header.Set("X-aws-ec2-metadata-token", imdsToken)
	credResp, err := httpClient.Do(credReq)
	if err != nil {
		return "", "", "", err
	}
	defer credResp.Body.Close()
	if credResp.StatusCode >= 400 {
		return "", "", "", fmt.Errorf("imds creds status %d", credResp.StatusCode)
	}
	var creds struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err := json.NewDecoder(io.LimitReader(credResp.Body, 1<<20)).Decode(&creds); err != nil {
		return "", "", "", err
	}
	return creds.AccessKeyID, creds.SecretAccessKey, creds.Token, nil
}
