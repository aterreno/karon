package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectAWSLambdaAndSigV4(t *testing.T) {
	var seenAuth string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/2015-03-31/functions" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Functions": []map[string]any{
				{
					"FunctionName":  "promo-webhook-handler",
					"FunctionArn":   "arn:aws:lambda:eu-west-2:123456789012:function:promo-webhook-handler",
					"Runtime":       "nodejs18.x",
					"Handler":       "index.handler",
					"MemorySize":    256,
					"LastModified":  "2022-11-10T14:22:00.000+0000",
					"PackageType":   "Zip",
					"Architectures": []string{"arm64"},
					"Layers": []map[string]any{
						{"Arn": "arn:aws:lambda:eu-west-2:123456789012:layer:shared-observability:7", "CodeSize": 102400},
					},
				},
				{
					"FunctionName":  "nightly-etl-python",
					"FunctionArn":   "arn:aws:lambda:eu-west-2:123456789012:function:nightly-etl-python",
					"Runtime":       "python3.8",
					"Handler":       "main.run",
					"MemorySize":    512,
					"LastModified":  "2021-06-05T08:00:00.000+0000",
					"PackageType":   "Zip",
					"Architectures": []string{"x86_64"},
				},
			},
		})
	})

	mockClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	snap, err := collectAWSLambdaWithClient(context.Background(), AWSLambdaTarget{
		Region:          "eu-west-2",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}, "0.2.0", mockClient, now)
	if err != nil {
		t.Fatalf("collectAWSLambdaWithClient failed: %v", err)
	}

	if !strings.HasPrefix(seenAuth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260601/eu-west-2/lambda/aws4_request") {
		t.Errorf("unexpected SigV4 Authorization header: %q", seenAuth)
	}
	if snap.Host.Platform != "aws-lambda" || snap.Host.Hostname != "aws-lambda-123456789012-eu-west-2" {
		t.Errorf("unexpected host: %+v", snap.Host)
	}
	if len(snap.Processes) != 2 {
		t.Fatalf("expected 2 lambda functions, got %d", len(snap.Processes))
	}
	if snap.Processes[0].Runtime != "nodejs" || snap.Processes[0].RuntimeVersion != "18" {
		t.Errorf("unexpected lambda[0] runtime: %s %s", snap.Processes[0].Runtime, snap.Processes[0].RuntimeVersion)
	}
	if snap.Processes[1].Runtime != "python" || snap.Processes[1].RuntimeVersion != "3.8" {
		t.Errorf("unexpected lambda[1] runtime: %s %s", snap.Processes[1].Runtime, snap.Processes[1].RuntimeVersion)
	}
	if snap.Processes[1].ArtifactModifiedAt.Year() != 2021 {
		t.Errorf("expected 2021 LastModified, got %v", snap.Processes[1].ArtifactModifiedAt)
	}
	if len(snap.SBOM.Components) < 3 {
		t.Errorf("expected runtime + layer components in SBOM, got %d", len(snap.SBOM.Components))
	}
}

func TestAWSAmbientCredentialsIMDSv2AndIRSA(t *testing.T) {
	// 1. Verify EC2 IMDSv2 token + role + temporary credentials exchange
	imdsClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			switch {
			case req.Method == http.MethodPut && req.URL.Path == "/latest/api/token":
				_, _ = rec.WriteString("imds-tok-123")
			case req.URL.Path == "/latest/meta-data/iam/security-credentials/":
				if req.Header.Get("X-aws-ec2-metadata-token") != "imds-tok-123" {
					rec.WriteHeader(http.StatusUnauthorized)
					return rec.Result(), nil
				}
				_, _ = rec.WriteString("karon-ro-role\n")
			case req.URL.Path == "/latest/meta-data/iam/security-credentials/karon-ro-role":
				_ = json.NewEncoder(rec).Encode(map[string]string{
					"AccessKeyId":     "ASIAIMDS123",
					"SecretAccessKey": "secret-imds",
					"Token":           "sess-imds",
				})
			default:
				rec.WriteHeader(http.StatusNotFound)
			}
			return rec.Result(), nil
		}),
	}
	ak, sk, st, err := fetchAWSIMDSv2Creds(context.Background(), imdsClient, "http://169.254.169.254")
	if err != nil || ak != "ASIAIMDS123" || sk != "secret-imds" || st != "sess-imds" {
		t.Fatalf("unexpected IMDSv2 creds: ak=%q sk=%q st=%q err=%v", ak, sk, st, err)
	}

	// 2. Verify EKS IRSA AssumeRoleWithWebIdentity XML exchange
	tokPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokPath, []byte("eyJhbGciOiJSUzI1NiJ9.mock.jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	stsClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAIRSA999</AccessKeyId><SecretAccessKey>secret-irsa</SecretAccessKey><SessionToken>sess-irsa</SessionToken></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
			return rec.Result(), nil
		}),
	}
	ak, sk, st, err = fetchAWSWebIdentityCreds(context.Background(), stsClient, "https://sts.eu-west-2.amazonaws.com", "arn:aws:iam::111610332431:role/karon-ro", tokPath)
	if err != nil || ak != "ASIAIRSA999" || sk != "secret-irsa" || st != "sess-irsa" {
		t.Fatalf("unexpected IRSA creds: ak=%q sk=%q st=%q err=%v", ak, sk, st, err)
	}
}
