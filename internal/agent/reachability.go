package agent

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxProcMapsBytes = 4 << 20 // 4 MiB hard cap per PID
	maxProcFDEntries = 512     // cap open FD inspections per PID
)

// CollectLoadedArtifactsForPIDs passively inspects Linux /proc/<pid>/maps and /proc/<pid>/fd
// (read-only, zero debugger attach) to build a set of artifacts/libraries confirmed loaded in
// live process memory for each running PID. Returns an empty map cleanly on non-Linux hosts.
func CollectLoadedArtifactsForPIDs(procs []model.ProcessInfo) map[string]bool {
	loaded := make(map[string]bool)
	if runtime.GOOS != "linux" {
		return loaded
	}
	for _, p := range procs {
		if p.PID <= 0 {
			continue
		}
		var mapsText string
		if raw, err := readFileCapped(fmt.Sprintf("/proc/%d/maps", p.PID), maxProcMapsBytes); err == nil {
			mapsText = string(raw)
		}
		var fdTargets []string
		fdDir := fmt.Sprintf("/proc/%d/fd", p.PID)
		if entries, err := os.ReadDir(fdDir); err == nil {
			for i, ent := range entries {
				if i >= maxProcFDEntries {
					break
				}
				if target, rerr := os.Readlink(filepath.Join(fdDir, ent.Name())); rerr == nil && strings.HasPrefix(target, "/") {
					fdTargets = append(fdTargets, target)
				}
			}
		}
		for k := range ParseLoadedArtifacts(mapsText, fdTargets) {
			loaded[k] = true
		}
	}
	return loaded
}

// ParseLoadedArtifacts parses /proc/<pid>/maps lines and open FD symlink targets into a
// normalized lookup set of loaded library filenames and package stems (e.g. "log4j-core-2.14.1.jar",
// "log4j-core", "libssl.so.3", "lodash").
func ParseLoadedArtifacts(mapsText string, fdTargets []string) map[string]bool {
	loaded := make(map[string]bool)
	addPath := func(p string) {
		clean := strings.TrimSpace(strings.TrimSuffix(p, " (deleted)"))
		if clean == "" || !strings.HasPrefix(clean, "/") {
			return
		}
		lowPath := strings.ToLower(clean)
		base := strings.ToLower(filepath.Base(clean))
		if base == "" {
			return
		}
		// Record exact filename for JARs, shared objects, native node addons, Python wheels/compiled extensions
		switch {
		case strings.HasSuffix(base, ".jar"),
			strings.HasSuffix(base, ".war"),
			strings.HasSuffix(base, ".so"),
			strings.Contains(base, ".so."),
			strings.HasSuffix(base, ".node"),
			strings.HasSuffix(base, ".pyd"),
			strings.HasSuffix(base, ".pyc"):
			loaded[base] = true
			// Also extract artifact stem before version (e.g. log4j-core-2.14.1.jar -> log4j-core)
			if m := reJarFile.FindStringSubmatch(base); len(m) == 3 {
				loaded[m[1]] = true
				loaded[m[1]+"@"+m[2]] = true
			}
		}
		// Extract node_modules/<pkg> or site-packages/<pkg> segments when mapped/open
		for _, marker := range []string{"/node_modules/", "/site-packages/", "/dist-packages/"} {
			if idx := strings.Index(lowPath, marker); idx >= 0 {
				rest := lowPath[idx+len(marker):]
				parts := strings.Split(rest, "/")
				if len(parts) > 0 && parts[0] != "" {
					pkg := parts[0]
					if strings.HasPrefix(pkg, "@") && len(parts) > 1 {
						pkg = pkg + "/" + parts[1]
					}
					pkg = strings.TrimSuffix(pkg, ".py")
					pkg = strings.TrimSuffix(pkg, ".js")
					if pkg != "" && pkg != ".bin" {
						loaded[pkg] = true
					}
				}
			}
		}
	}

	scanner := bufio.NewScanner(strings.NewReader(mapsText))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 6 {
			addPath(strings.Join(fields[5:], " "))
		}
	}
	for _, target := range fdTargets {
		addPath(target)
	}
	return loaded
}

// MarkLoadedSBOMComponents annotates CycloneDX components that match artifacts confirmed loaded
// in live process memory with `karon:loaded_in_memory = "true"`.
func MarkLoadedSBOMComponents(comps []model.CycloneDXComponent, loaded map[string]bool) int {
	if len(loaded) == 0 || len(comps) == 0 {
		return 0
	}
	marked := 0
	for i := range comps {
		c := &comps[i]
		nameLow := strings.ToLower(strings.TrimSpace(c.Name))
		verLow := strings.ToLower(strings.TrimSpace(c.Version))
		if nameLow == "" {
			continue
		}
		matched := loaded[nameLow] ||
			(verLow != "" && (loaded[nameLow+"@"+verLow] || loaded[nameLow+"-"+verLow+".jar"]))
		if !matched && strings.Contains(nameLow, ":") {
			// Maven group:artifact format -> check artifact half
			_, art, _ := strings.Cut(nameLow, ":")
			matched = loaded[art] || (verLow != "" && (loaded[art+"@"+verLow] || loaded[art+"-"+verLow+".jar"]))
		}
		if matched {
			if c.GetProperty("karon:loaded_in_memory") == "" {
				c.Properties = append(c.Properties, model.CycloneDXProperty{
					Name:  "karon:loaded_in_memory",
					Value: "true",
				})
			}
			marked++
		}
	}
	return marked
}
