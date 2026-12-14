package agent

import (
	"strings"
	"testing"
)

func TestRedactCmdline(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		mustHide []string
		mustKeep []string
	}{
		{
			name:     "JVM keystore and datasource passwords",
			in:       "/usr/bin/java -Djavax.net.ssl.keyStorePassword=SuperSecret123 -Dspring.datasource.password=db_pass!9 -jar /opt/app/svc.jar",
			mustHide: []string{"SuperSecret123", "db_pass!9"},
			mustKeep: []string{"/usr/bin/java", "/opt/app/svc.jar", "REDACTED"},
		},
		{
			name:     "Database URL credentials",
			in:       "node server.js --db postgres://admin:MyP4ssw0rd@db.internal:5432/orders",
			mustHide: []string{"MyP4ssw0rd"},
			mustKeep: []string{"postgres://admin:REDACTED@db.internal:5432/orders"},
		},
		{
			name:     "Space-separated secret flags",
			in:       "karon-agent --vcenter-password topsecret --api-key ak_live_987654 --token tok_xyz --env prod",
			mustHide: []string{"topsecret", "ak_live_987654", "tok_xyz"},
			mustKeep: []string{"--env prod", "REDACTED"},
		},
		{
			name:     "Harmless command unchanged",
			in:       "python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000",
			mustHide: nil,
			mustKeep: []string{"python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactCmdline(tc.in)
			for _, h := range tc.mustHide {
				if strings.Contains(got, h) {
					t.Errorf("secret %q leaked in %q", h, got)
				}
			}
			for _, k := range tc.mustKeep {
				if !strings.Contains(got, k) {
					t.Errorf("expected %q to be preserved in %q", k, got)
				}
			}
		})
	}
}
