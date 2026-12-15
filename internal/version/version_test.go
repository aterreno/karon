package version

import "testing"

func TestNormalizedVersion(t *testing.T) {
	orig := Version
	defer func() { Version = orig }()

	cases := []struct {
		raw  string
		want string
	}{
		{"v1.0.1", "1.0.1"},
		{" 1.0.0 ", "1.0.0"},
		{"", "0.0.0-dev"},
		{"   ", "0.0.0-dev"},
	}
	for _, tc := range cases {
		Version = tc.raw
		if got := Normalized(); got != tc.want {
			t.Errorf("Normalized(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
