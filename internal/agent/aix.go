package agent

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/aterreno/karon/internal/model"
)

// parseAIXInfo populates IBM AIX OS version and maintenance level via `oslevel -s`.
func parseAIXInfo(info *model.HostInfo) {
	info.OSName = "IBM AIX"
	info.OSDistro = "aix"
	info.Platform = "aix"

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "oslevel", "-s").Output(); err == nil {
		ver, level := parseAIXOSLevel(string(out))
		if ver != "" {
			info.OSVersion = ver
		}
		if level != "" {
			info.KernelVersion = level
		}
	}
	if info.OSVersion == "" {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel2()
		if out, err := exec.CommandContext(ctx2, "oslevel").Output(); err == nil {
			ver, _ := parseAIXOSLevel(string(out))
			if ver != "" {
				info.OSVersion = ver
			}
		}
	}
}

// parseAIXOSLevel converts AIX `oslevel -s` output (e.g. "7200-05-07-2346" or "7.2.0.0")
// into a clean OS version ("7.2") and full maintenance level string.
func parseAIXOSLevel(raw string) (osVersion, fullLevel string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	fullLevel = s
	// Standard `oslevel -s` format: VRMF-TL-SP-YYWW (e.g., 7200-05-07-2346 -> 7.2, 7100-05-10 -> 7.1, 7300-02-01 -> 7.3)
	if len(s) >= 4 && s[0] >= '0' && s[0] <= '9' && s[1] >= '0' && s[1] <= '9' && s[2] >= '0' && s[2] <= '9' && s[3] >= '0' && s[3] <= '9' {
		return fmt.Sprintf("%c.%c", s[0], s[1]), fullLevel
	}
	// Fallback `oslevel` dotted format: 7.2.0.0 -> 7.2
	parts := strings.Split(s, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1], fullLevel
	}
	return s, fullLevel
}

// collectAIXLPPPackages runs `lslpp -Lc` on AIX to extract installed LPP filesets into CycloneDX components.
func collectAIXLPPPackages() []model.CycloneDXComponent {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "lslpp", "-Lc").Output()
	if err != nil {
		return nil
	}
	return parseAIXLslpp(string(out))
}

// parseAIXLslpp parses colon-separated `lslpp -Lc` output:
// #Package Name:Fileset:Level:State:PTF Id:Fix State:Type:Description:...
func parseAIXLslpp(output string) []model.CycloneDXComponent {
	var comps []model.CycloneDXComponent
	seen := make(map[string]bool)

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		fileset := strings.TrimSpace(fields[1])
		level := strings.TrimSpace(fields[2])
		if fileset == "" || level == "" {
			continue
		}
		key := fileset + "@" + level
		if seen[key] {
			continue
		}
		seen[key] = true
		purl := fmt.Sprintf("pkg:generic/aix/%s@%s", fileset, level)
		comps = append(comps, model.CycloneDXComponent{
			BOMRef:  purl,
			Type:    "operating-system",
			Name:    fileset,
			Version: level,
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "IBM-AIX-LPP"},
				{Name: "karon:scanner", Value: "native-lslpp"},
			},
		})
	}
	return comps
}
