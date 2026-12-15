package server

import (
	"testing"
	"time"
)

func TestEvaluateRuntimeAndOSEOL(t *testing.T) {
	ref := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		kind   string
		name   string
		ver    string
		want   string
		latest string
	}{
		{"rt", "java", "1.8.0_372", "eol", "21 LTS"},
		{"rt", "kotlin", "17.0.9", "supported", "21 LTS"},
		{"rt", "nodejs", "18.18.2", "eol", "22 LTS"},
		{"rt", "nodejs", "22.11.0", "supported", "22 LTS"},
		{"rt", "python", "3.6.8", "eol", "3.13"},
		{"rt", "python", "3.8.18", "eol", "3.13"},
		{"rt", "python", "3.10.12", "approaching", "3.13"},
		{"rt", "nginx", "1.24.0", "eol", "1.28"},
		{"rt", "dotnet", "6.0", "eol", "10.0 LTS"},
		{"rt", "php", "7.4.33", "eol", "8.4"},
		{"rt", "go", "1.22.1", "eol", "1.26"},
		{"rt", "cics", "5.5.0", "eol", "6.2"},
		{"rt", "cobol", "3.1.2", "eol", "6.4"},
		{"rt", "cobol", "3.2.0", "supported", "6.4"},
		{"rt", "cobol", "6.2.0", "eol", "6.4"},
		{"rt", "db2", "12.1.500", "approaching", "13"},
		{"rt", "ibm-mq", "9.3.0", "supported", "9.4 LTS"},
		{"os", "zos", "2.4", "eol", "3.1"},
		{"os", "z/os", "3.1", "supported", "3.1"},
		{"os", "sles", "10", "eol", "15"},
		{"os", "sles", "12.5", "eol", "15"},
		{"os", "sles", "15.7", "supported", "15"},
		{"os", "opensuse", "11.1", "eol", "15.6"},
		{"os", "ol", "7.9", "eol", "9"},
		{"os", "oracle-linux", "8.10", "supported", "9"},
		{"os", "aix", "7.1", "eol", "7.3"},
		{"os", "aix", "7.2", "eol", "7.3"},
		{"os", "aix", "7.3", "supported", "7.3"},
		{"os", "esxi", "6.5.0", "eol", "8.0"},
		{"os", "esxi", "7.0.3", "eol", "8.0"},
		{"os", "esxi", "8.0.3", "supported", "8.0"},
		{"os", "vcenter", "7.0.3", "eol", "8.0"},
		{"os", "rhel", "7.9", "eol", "9"},
		{"os", "rocky", "8.10", "supported", "9"},
		{"os", "almalinux", "9.4", "supported", "9"},
		{"os", "alpine", "3.21.10", "approaching", "3.22"},
		{"os", "ubuntu", "18.04.6 LTS", "eol", "24.04 LTS"},
		{"os", "ubuntu", "24.04.1 LTS", "supported", "24.04 LTS"},
		{"os", "debian", "12 (bookworm)", "supported", "12"},
		{"os", "macos", "15.2", "unknown", ""},
	}

	for _, tc := range cases {
		var got EOLInfo
		if tc.kind == "rt" {
			got = EvaluateRuntimeEOL(tc.name, tc.ver, ref)
		} else {
			got = EvaluateOSEOL(tc.name, tc.ver, ref)
		}
		if got.Status != tc.want {
			t.Errorf("%s(%q, %q) status = %q, want %q (date=%s)", tc.kind, tc.name, tc.ver, got.Status, tc.want, got.EOLDate)
		}
		if tc.latest != "" && got.LatestCycle != tc.latest {
			t.Errorf("%s(%q, %q) latest = %q, want %q", tc.kind, tc.name, tc.ver, got.LatestCycle, tc.latest)
		}
	}
}
