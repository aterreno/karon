package version

import "strings"

// Version is injected at build time via:
//
//	-ldflags "-X github.com/aterreno/karon/internal/version.Version=0.5.1"
//
// When not overridden by ldflags, it defaults to the current release version in the root VERSION file.
var Version = "0.5.1"

// Normalized returns the clean semantic version without a leading "v" (e.g. "0.3.0").
func Normalized() string {
	v := strings.TrimSpace(strings.TrimPrefix(Version, "v"))
	if v == "" {
		return "0.0.0-dev"
	}
	return v
}
