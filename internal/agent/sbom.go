package agent

import (
	"archive/zip"
	"bufio"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

const maxManifestReadBytes int64 = 16 << 20 // 16 MB safety cap per manifest/lockfile

var (
	reReqLine = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)`)
	reJarFile = regexp.MustCompile(`^([a-zA-Z0-9_.\-]+?)-(\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9]+)?)\.jar$`)
)

// SBOMCollector extracts OS, runtime, and library dependencies using Syft (when available)
// plus built-in native extractors (Go buildinfo, npm, Maven/JAR, Python, dpkg/apk/rpm).
type SBOMCollector struct {
	cfg           *Config
	syftAvailable bool
	syftVersion   string
}

func NewSBOMCollector(cfg *Config) *SBOMCollector {
	sc := &SBOMCollector{cfg: cfg}
	if cfg.Scan.UseSyft {
		sc.detectSyft()
	}
	return sc
}

func (s *SBOMCollector) detectSyft() {
	path, err := exec.LookPath(s.cfg.Scan.SyftPath)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if err != nil {
		return
	}
	s.syftAvailable = true
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(strings.ToLower(line), "version:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				s.syftVersion = strings.TrimSpace(parts[1])
				break
			}
		}
	}
	if s.syftVersion == "" {
		s.syftVersion = "installed"
	}
}

// Collect builds a CycloneDX 1.5 SBOM scoped to the host OS and all discovered live process served folders/binaries.
func (s *SBOMCollector) Collect(host model.HostInfo, procs []model.ProcessInfo) (model.CycloneDXBOM, model.ScannerInfo) {
	start := time.Now()
	bom := model.CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Version:      1,
		Metadata: model.CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []model.CycloneDXTool{
				{Vendor: "Karon", Name: "karon-agent", Version: version.Normalized()},
			},
			Component: &model.CycloneDXComponent{
				BOMRef:  "app:" + s.cfg.App.Name,
				Type:    "application",
				Name:    s.cfg.App.Name,
				Version: s.cfg.App.Environment,
			},
		},
	}
	if s.syftAvailable {
		bom.Metadata.Tools = append(bom.Metadata.Tools, model.CycloneDXTool{
			Vendor:  "Anchore",
			Name:    "syft",
			Version: s.syftVersion,
		})
	}

	seen := make(map[string]bool)
	addComp := func(c model.CycloneDXComponent) {
		if c.Name == "" {
			return
		}
		key := c.PURL + "|" + c.Name + "|" + c.Version + "|" + c.GetProperty("karon:source_dir") + "|" + c.GetProperty("karon:app")
		if seen[key] {
			return
		}
		seen[key] = true
		if c.BOMRef == "" {
			if c.PURL != "" {
				c.BOMRef = c.PURL
			} else {
				c.BOMRef = fmt.Sprintf("%s:%s@%s", c.Type, c.Name, c.Version)
			}
		}
		bom.Components = append(bom.Components, c)
	}
	tagApp := func(c model.CycloneDXComponent, appName string) model.CycloneDXComponent {
		if appName != "" && c.GetProperty("karon:app") == "" {
			c.Properties = append(c.Properties, model.CycloneDXProperty{Name: "karon:app", Value: appName})
		}
		return c
	}

	// 1. Add host OS as a component
	if host.OSName != "" {
		addComp(model.CycloneDXComponent{
			Type:    "operating-system",
			Name:    host.OSName,
			Version: host.OSVersion,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "os"},
				{Name: "karon:distro", Value: host.OSDistro},
				{Name: "karon:kernel", Value: host.KernelVersion},
				{Name: "karon:scanner", Value: "native"},
			},
		})
	}

	// 2. Add discovered runtimes as components
	for _, p := range procs {
		if p.Runtime == "" || p.RuntimeVersion == "" {
			continue
		}
		addComp(tagApp(model.CycloneDXComponent{
			Type:    "platform",
			Name:    p.Runtime,
			Version: p.RuntimeVersion,
			PURL:    runtimePURL(p.Runtime, p.RuntimeVersion),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "runtime"},
				{Name: "karon:source_dir", Value: p.ServedDir},
				{Name: "karon:scanner", Value: "native"},
			},
		}, p.AppName))
	}

	var scannedPaths []string

	// 3. Scan unique served directories & JARs / Go binaries from running processes
	if s.cfg.Scan.ScanServedDirs {
		scannedDirs := make(map[string]bool)
		scannedBins := make(map[string]bool)

		for _, p := range procs {
			binKey := p.Exe + "|" + p.AppName
			// Always extract compiled Go module dependencies directly from running Go binaries
			if p.Runtime == "go" && p.Exe != "" && !scannedBins[binKey] {
				scannedBins[binKey] = true
				for _, c := range extractGoBinaryDeps(p.Exe, p.ServedDir) {
					addComp(tagApp(c, p.AppName))
				}
			}

			// Extract embedded crates.io dependencies from Rust cargo-auditable binaries (.dep-v0)
			if p.Runtime == "rust" && p.Exe != "" && !scannedBins[binKey] {
				scannedBins[binKey] = true
				for _, c := range extractCargoAuditableDeps(p.Exe, p.ServedDir) {
					addComp(tagApp(c, p.AppName))
				}
			}

			// If JVM process runs a specific JAR, inspect it
			if (p.Runtime == "java" || p.Runtime == "kotlin" || p.Runtime == "scala") && strings.HasSuffix(p.Entrypoint, ".jar") {
				jarPath := filepath.Join(p.ServedDir, p.Entrypoint)
				jarKey := jarPath + "|" + p.AppName
				if fileExists(jarPath) && !scannedBins[jarKey] {
					scannedBins[jarKey] = true
					scannedPaths = append(scannedPaths, jarPath)
					if s.syftAvailable {
						for _, c := range s.runSyft("file:"+jarPath, p.ServedDir) {
							addComp(tagApp(c, p.AppName))
						}
					} else {
						for _, c := range extractJarDeps(jarPath, p.ServedDir) {
							addComp(tagApp(c, p.AppName))
						}
					}
				}
			}

			dir := p.ServedDir
			if dir == "" || dir == "/" || dir == "/tmp" || dir == "/usr" || dir == "/bin" || dir == "/var" {
				continue
			}
			// Scope directory deduplication by app name so multiple Kubernetes pods on the same
			// host using identical WORKDIR paths (e.g. /app) are each scanned in their own mount namespace.
			scanKey := dir
			if p.AppName != "" {
				scanKey = p.AppName + "|" + dir
			}
			if scannedDirs[scanKey] || len(scannedDirs) >= s.cfg.Scan.MaxSBOMDirs {
				continue
			}
			accessDir := resolveAccessibleDir(p.PID, dir)
			if accessDir == "" {
				continue
			}
			scannedDirs[scanKey] = true
			scannedPaths = append(scannedPaths, dir)

			var dirComps []model.CycloneDXComponent
			if s.syftAvailable {
				dirComps = s.runSyft("dir:"+accessDir, dir)
			}
			if len(dirComps) == 0 {
				dirComps = extractNativeDirDeps(accessDir, dir)
			}
			for _, c := range dirComps {
				addComp(tagApp(c, p.AppName))
			}
			// Always inspect static frontend bundles, JS/CSS version banners, and HTML CDN <script> tags
			for _, c := range extractFrontendBundleDeps(accessDir) {
				for i := range c.Properties {
					if c.Properties[i].Name == "karon:source_dir" {
						c.Properties[i].Value = dir
					}
				}
				addComp(tagApp(c, p.AppName))
			}
		}
	}

	// 4. Scan OS packages on Linux (dpkg/apk/rpm) and IBM AIX (lslpp)
	if s.cfg.Scan.ScanOSPackages {
		if runtime.GOOS == "linux" {
			for _, c := range extractLinuxOSPackages(host.OSDistro) {
				addComp(c)
			}
		} else if runtime.GOOS == "aix" {
			for _, c := range collectAIXLPPPackages() {
				addComp(c)
			}
		}
	}

	// 5. Append CycloneDX 1.5 ML-BOM components for live AI/LLM inference servers & served model weights
	for _, c := range ExtractMLBOMComponents(procs) {
		addComp(c)
	}

	// 6. Stamp in-memory loaded reachability (karon:loaded_in_memory=true) from passive Linux /proc/<pid>/maps & /proc/<pid>/fd
	if loaded := CollectLoadedArtifactsForPIDs(procs); len(loaded) > 0 {
		MarkLoadedSBOMComponents(bom.Components, loaded)
	}

	info := model.ScannerInfo{
		SyftAvailable: s.syftAvailable,
		SyftVersion:   s.syftVersion,
		ScannedPaths:  scannedPaths,
		DurationMS:    time.Since(start).Milliseconds(),
	}
	return bom, info
}

// resolveAccessibleDir returns the process's own mount-namespace path (/proc/<pid>/root<dir>)
// on Linux when inspecting another process (e.g., containers from a hostPID DaemonSet),
// falling back to dir directly when readable locally.
func resolveAccessibleDir(pid int32, dir string) string {
	if runtime.GOOS == "linux" && pid > 0 && int(pid) != os.Getpid() && filepath.IsAbs(dir) {
		procDir := filepath.Join(fmt.Sprintf("/proc/%d/root", pid), dir)
		if dirExists(procDir) {
			return procDir
		}
	}
	if dirExists(dir) {
		return dir
	}
	return ""
}

func (s *SBOMCollector) runSyft(target string, sourceDir string) []model.CycloneDXComponent {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if niceBin, err := exec.LookPath("nice"); err == nil {
		cmd = exec.CommandContext(ctx, niceBin, "-n", "19", s.cfg.Scan.SyftPath, target, "-o", "cyclonedx-json", "-q")
	} else {
		cmd = exec.CommandContext(ctx, s.cfg.Scan.SyftPath, target, "-o", "cyclonedx-json", "-q")
	}
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}

	return parseSyftCycloneDX(out, sourceDir)
}

// parseSyftCycloneDX parses components from Syft CycloneDX 1.4, 1.5, and 1.6 JSON outputs
// (ignoring schema differences in metadata.tools between 1.5 arrays and 1.6 objects).
func parseSyftCycloneDX(out []byte, sourceDir string) []model.CycloneDXComponent {
	var parsed struct {
		Components []model.CycloneDXComponent `json:"components"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil
	}

	var comps []model.CycloneDXComponent
	for _, c := range parsed.Components {
		if c.Name == "" || c.Version == "" {
			continue
		}
		c.Properties = append(c.Properties,
			model.CycloneDXProperty{Name: "karon:source_dir", Value: sourceDir},
			model.CycloneDXProperty{Name: "karon:ecosystem", Value: ecosystemFromPURL(c.PURL)},
			model.CycloneDXProperty{Name: "karon:scanner", Value: "syft"},
		)
		comps = append(comps, c)
	}
	return comps
}

func readFileCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte safety limit", path, maxBytes)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes+1))
}

// --- Native Fallback Extractors (zero external binaries required) ---

func extractGoBinaryDeps(exePath, sourceDir string) []model.CycloneDXComponent {
	bi, err := buildinfo.ReadFile(exePath)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for _, dep := range bi.Deps {
		ver := strings.TrimPrefix(dep.Version, "v")
		if dep.Replace != nil && dep.Replace.Version != "" {
			ver = strings.TrimPrefix(dep.Replace.Version, "v")
		}
		if ver == "" || ver == "(devel)" {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    dep.Path,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:golang/%s@v%s", dep.Path, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Go"},
				{Name: "karon:scanner", Value: "native-gobuildinfo"},
			},
		})
	}
	return comps
}

func extractNativeDirDeps(accessDir, logicalDir string) []model.CycloneDXComponent {
	var comps []model.CycloneDXComponent

	// Node.js / Frontend: prefer lockfiles (package-lock.json, yarn.lock, pnpm-lock.yaml), fall back to package.json
	if lockPath := filepath.Join(accessDir, "package-lock.json"); fileExists(lockPath) {
		comps = append(comps, extractPackageLock(lockPath, logicalDir)...)
	} else if yarnPath := filepath.Join(accessDir, "yarn.lock"); fileExists(yarnPath) {
		comps = append(comps, parseYarnLock(yarnPath, logicalDir)...)
	} else if pnpmPath := filepath.Join(accessDir, "pnpm-lock.yaml"); fileExists(pnpmPath) {
		comps = append(comps, parsePnpmLock(pnpmPath, logicalDir)...)
	} else if pkgPath := filepath.Join(accessDir, "package.json"); fileExists(pkgPath) {
		comps = append(comps, extractPackageJSON(pkgPath, logicalDir)...)
	}

	// Python: poetry.lock, uv.lock, Pipfile.lock, requirements.txt
	if poetryPath := filepath.Join(accessDir, "poetry.lock"); fileExists(poetryPath) {
		comps = append(comps, extractPythonTOMLLock(poetryPath, logicalDir, "native-poetry")...)
	} else if uvPath := filepath.Join(accessDir, "uv.lock"); fileExists(uvPath) {
		comps = append(comps, extractPythonTOMLLock(uvPath, logicalDir, "native-uv")...)
	} else if pipfilePath := filepath.Join(accessDir, "Pipfile.lock"); fileExists(pipfilePath) {
		comps = append(comps, extractPipfileLock(pipfilePath, logicalDir)...)
	} else if reqPath := filepath.Join(accessDir, "requirements.txt"); fileExists(reqPath) {
		comps = append(comps, extractRequirementsTxt(reqPath, logicalDir)...)
	}

	// Java / Kotlin / Scala: pom.xml & gradle.lockfile (also check parent dir when classpath points to /lib, /libs, /target, or /build)
	jvmDirs := []string{accessDir}
	switch strings.ToLower(filepath.Base(accessDir)) {
	case "lib", "libs", "target", "build", "dist":
		if parent := filepath.Dir(accessDir); parent != "" && parent != "/" && parent != accessDir {
			jvmDirs = append(jvmDirs, parent)
		}
	}
	for _, jd := range jvmDirs {
		if pomPath := filepath.Join(jd, "pom.xml"); fileExists(pomPath) {
			comps = append(comps, extractPomXML(pomPath, logicalDir)...)
			break
		}
	}
	for _, jd := range jvmDirs {
		if gradlePath := filepath.Join(jd, "gradle.lockfile"); fileExists(gradlePath) {
			comps = append(comps, extractGradleLockfile(gradlePath, logicalDir)...)
			break
		}
	}

	// Go: go.mod
	if gomodPath := filepath.Join(accessDir, "go.mod"); fileExists(gomodPath) {
		comps = append(comps, extractGoMod(gomodPath, logicalDir)...)
	}

	// Rust: Cargo.lock
	if cargoLock := filepath.Join(accessDir, "Cargo.lock"); fileExists(cargoLock) {
		comps = append(comps, extractCargoLock(cargoLock, logicalDir)...)
	}

	// PHP: composer.lock
	if compLock := filepath.Join(accessDir, "composer.lock"); fileExists(compLock) {
		comps = append(comps, extractComposerLock(compLock, logicalDir)...)
	}

	// Ruby: Gemfile.lock
	if gemLock := filepath.Join(accessDir, "Gemfile.lock"); fileExists(gemLock) {
		comps = append(comps, extractGemfileLock(gemLock, logicalDir)...)
	}

	// C / C++: conan.lock & vcpkg.json
	if conanLock := filepath.Join(accessDir, "conan.lock"); fileExists(conanLock) {
		comps = append(comps, extractConanLock(conanLock, logicalDir)...)
	}
	if vcpkgPath := filepath.Join(accessDir, "vcpkg.json"); fileExists(vcpkgPath) {
		comps = append(comps, extractVcpkgJSON(vcpkgPath, logicalDir)...)
	}

	// Elixir: mix.lock
	if mixLock := filepath.Join(accessDir, "mix.lock"); fileExists(mixLock) {
		comps = append(comps, extractMixLock(mixLock, logicalDir)...)
	}

	// Swift: Package.resolved
	if swiftRes := filepath.Join(accessDir, "Package.resolved"); fileExists(swiftRes) {
		comps = append(comps, extractSwiftPackageResolved(swiftRes, logicalDir)...)
	}

	// .NET / Windows IIS: *.deps.json, packages.config, *.csproj (NuGet)
	comps = append(comps, extractNuGetDeps(accessDir, logicalDir)...)

	// Enrich npm components with SPDX licenses from node_modules/*/package.json where missing
	comps = enrichNpmNodeModulesLicenses(accessDir, comps)

	return comps
}

func extractPackageLock(lockPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(lockPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			License string `json:"license"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}

	var comps []model.CycloneDXComponent
	seen := make(map[string]bool)

	addNpm := func(name, ver, lic string) {
		if name == "" || ver == "" {
			return
		}
		k := name + "@" + ver
		if seen[k] {
			return
		}
		seen[k] = true
		comps = append(comps, model.CycloneDXComponent{
			Type:     "library",
			Name:     name,
			Version:  ver,
			PURL:     npmPURL(name, ver),
			Licenses: model.MakeLicenseChoices(normalizeLicenseString(lic)),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:scanner", Value: "native-npm"},
			},
		})
	}

	for pathKey, pkg := range lock.Packages {
		if pathKey == "" || pkg.Version == "" {
			continue
		}
		idx := strings.LastIndex(pathKey, "node_modules/")
		if idx == -1 {
			continue
		}
		name := pathKey[idx+len("node_modules/"):]
		addNpm(name, pkg.Version, pkg.License)
	}
	if len(comps) == 0 {
		for name, dep := range lock.Dependencies {
			addNpm(name, dep.Version, "")
		}
	}
	return comps
}

func extractPackageJSON(pkgPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(pkgPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for name, rawVer := range pkg.Dependencies {
		ver := strings.TrimLeft(strings.TrimSpace(rawVer), "^~>=< ")
		if ver == "" || strings.ContainsAny(ver, "*xX ") {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    name,
			Version: ver,
			PURL:    npmPURL(name, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:scanner", Value: "native-npm"},
			},
		})
	}
	return comps
}

func extractRequirementsTxt(reqPath, sourceDir string) []model.CycloneDXComponent {
	f, err := os.Open(reqPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var comps []model.CycloneDXComponent
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if m := reReqLine.FindStringSubmatch(line); len(m) == 3 {
			name := strings.ToLower(m[1])
			ver := m[2]
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    name,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:pypi/%s@%s", name, ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:source_dir", Value: sourceDir},
					{Name: "karon:ecosystem", Value: "PyPI"},
					{Name: "karon:scanner", Value: "native-pip"},
				},
			})
		}
	}
	return comps
}

func extractPomXML(pomPath, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(pomPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var pom struct {
		Dependencies []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"dependencies>dependency"`
	}
	if err := xml.Unmarshal(data, &pom); err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	for _, d := range pom.Dependencies {
		if d.GroupID == "" || d.ArtifactID == "" || d.Version == "" || strings.HasPrefix(d.Version, "${") {
			continue
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Group:   d.GroupID,
			Name:    d.GroupID + ":" + d.ArtifactID,
			Version: d.Version,
			PURL:    fmt.Sprintf("pkg:maven/%s/%s@%s", d.GroupID, d.ArtifactID, d.Version),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: sourceDir},
				{Name: "karon:ecosystem", Value: "Maven"},
				{Name: "karon:scanner", Value: "native-maven"},
			},
		})
	}
	return comps
}

func extractJarDeps(jarPath, sourceDir string) []model.CycloneDXComponent {
	r, err := zip.OpenReader(jarPath)
	if err != nil {
		return nil
	}
	defer r.Close()

	var comps []model.CycloneDXComponent
	for _, f := range r.File {
		if strings.HasPrefix(f.Name, "BOOT-INF/lib/") || strings.HasPrefix(f.Name, "WEB-INF/lib/") {
			base := filepath.Base(f.Name)
			if m := reJarFile.FindStringSubmatch(base); len(m) == 3 {
				comps = append(comps, model.CycloneDXComponent{
					Type:    "library",
					Name:    m[1],
					Version: m[2],
					PURL:    fmt.Sprintf("pkg:maven/unknown/%s@%s", m[1], m[2]),
					Properties: []model.CycloneDXProperty{
						{Name: "karon:source_dir", Value: sourceDir},
						{Name: "karon:ecosystem", Value: "Maven"},
						{Name: "karon:scanner", Value: "native-jar"},
					},
				})
			}
		}
	}
	return comps
}

func extractGoMod(gomodPath, sourceDir string) []model.CycloneDXComponent {
	f, err := os.Open(gomodPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var comps []model.CycloneDXComponent
	inRequire := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inRequire {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.HasPrefix(fields[1], "v") {
			ver := strings.TrimPrefix(fields[1], "v")
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    fields[0],
				Version: ver,
				PURL:    fmt.Sprintf("pkg:golang/%s@v%s", fields[0], ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:source_dir", Value: sourceDir},
					{Name: "karon:ecosystem", Value: "Go"},
					{Name: "karon:scanner", Value: "native-gomod"},
				},
			})
		}
	}
	return comps
}

func extractLinuxOSPackages(distro string) []model.CycloneDXComponent {
	lowDistro := strings.ToLower(strings.TrimSpace(distro))
	// In K8s DaemonSets with host /etc mounted at KARON_HOST_ETC, prefer mounted host package DBs
	// and NEVER fall through to the agent container's own Alpine /lib/apk/db/installed when the host OS isn't Alpine!
	hostEtc := strings.TrimSpace(os.Getenv("KARON_HOST_ETC"))
	if hostEtc != "" {
		if fileExists("/host/var/lib/dpkg/status") {
			return parseDpkgStatus("/host/var/lib/dpkg/status", distro)
		}
		if fileExists("/host/lib/apk/db/installed") {
			return parseApkInstalled("/host/lib/apk/db/installed")
		}
		if lowDistro != "" && lowDistro != "alpine" {
			return nil
		}
	}
	// Debian / Ubuntu dpkg
	if fileExists("/var/lib/dpkg/status") {
		return parseDpkgStatus("/var/lib/dpkg/status", distro)
	}
	// Alpine apk
	if fileExists("/lib/apk/db/installed") {
		return parseApkInstalled("/lib/apk/db/installed")
	}
	// RHEL / Rocky / Fedora / CentOS rpm
	if path, err := exec.LookPath("rpm"); err == nil {
		return parseRpmPackages(path, distro)
	}
	return nil
}

func parseDpkgStatus(path, distro string) []model.CycloneDXComponent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	if distro == "" {
		distro = "debian"
	}
	var comps []model.CycloneDXComponent
	var pkg, ver, status string
	flush := func() {
		if pkg != "" && ver != "" && strings.Contains(status, "installed") {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "operating-system",
				Name:    pkg,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:deb/%s/%s@%s", distro, pkg, url.QueryEscape(ver)),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: strings.Title(distro)},
					{Name: "karon:scanner", Value: "native-dpkg"},
				},
			})
		}
		pkg, ver, status = "", "", ""
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "Package: "):
			pkg = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
		case strings.HasPrefix(line, "Version: "):
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		case strings.HasPrefix(line, "Status: "):
			status = strings.TrimSpace(strings.TrimPrefix(line, "Status: "))
		}
	}
	flush()
	return comps
}

func parseApkInstalled(path string) []model.CycloneDXComponent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var comps []model.CycloneDXComponent
	var pkg, ver string
	flush := func() {
		if pkg != "" && ver != "" {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "operating-system",
				Name:    pkg,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:apk/alpine/%s@%s", pkg, ver),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "Alpine"},
					{Name: "karon:scanner", Value: "native-apk"},
				},
			})
		}
		pkg, ver = "", ""
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") {
			pkg = strings.TrimPrefix(line, "P:")
		} else if strings.HasPrefix(line, "V:") {
			ver = strings.TrimPrefix(line, "V:")
		}
	}
	flush()
	return comps
}

func parseRpmPackages(rpmBin, distro string) []model.CycloneDXComponent {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, rpmBin, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n").Output()
	if err != nil {
		return nil
	}
	if distro == "" {
		distro = "redhat"
	}
	var comps []model.CycloneDXComponent
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "\t", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			comps = append(comps, model.CycloneDXComponent{
				Type:    "operating-system",
				Name:    parts[0],
				Version: parts[1],
				PURL:    fmt.Sprintf("pkg:rpm/%s/%s@%s", distro, parts[0], parts[1]),
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "Red Hat"},
					{Name: "karon:scanner", Value: "native-rpm"},
				},
			})
		}
	}
	return comps
}

func npmPURL(name, ver string) string {
	if strings.HasPrefix(name, "@") {
		parts := strings.SplitN(name, "/", 2)
		if len(parts) == 2 {
			scope := strings.ReplaceAll(url.PathEscape(parts[0]), "@", "%40")
			return fmt.Sprintf("pkg:npm/%s/%s@%s", scope, parts[1], ver)
		}
	}
	return fmt.Sprintf("pkg:npm/%s@%s", name, ver)
}

func runtimePURL(rt, ver string) string {
	switch rt {
	case "go":
		return fmt.Sprintf("pkg:golang/stdlib@%s", ver)
	case "nodejs":
		return fmt.Sprintf("pkg:generic/nodejs@%s", ver)
	case "python":
		return fmt.Sprintf("pkg:generic/python@%s", ver)
	case "java":
		return fmt.Sprintf("pkg:generic/openjdk@%s", ver)
	case "kotlin":
		return fmt.Sprintf("pkg:generic/kotlin@%s", ver)
	case "scala":
		return fmt.Sprintf("pkg:generic/scala@%s", ver)
	case "rust":
		return fmt.Sprintf("pkg:generic/rust@%s", ver)
	case "cpp":
		return fmt.Sprintf("pkg:generic/cpp@%s", ver)
	case "c":
		return fmt.Sprintf("pkg:generic/c@%s", ver)
	case "swift":
		return fmt.Sprintf("pkg:generic/swift@%s", ver)
	case "elixir":
		return fmt.Sprintf("pkg:generic/elixir@%s", ver)
	case "cobol":
		return fmt.Sprintf("pkg:generic/cobol@%s", ver)
	default:
		return fmt.Sprintf("pkg:generic/%s@%s", rt, ver)
	}
}

func ecosystemFromPURL(purl string) string {
	switch {
	case strings.HasPrefix(purl, "pkg:npm/"):
		return "npm"
	case strings.HasPrefix(purl, "pkg:maven/"):
		return "Maven"
	case strings.HasPrefix(purl, "pkg:pypi/"):
		return "PyPI"
	case strings.HasPrefix(purl, "pkg:golang/"):
		return "Go"
	case strings.HasPrefix(purl, "pkg:gem/"):
		return "RubyGems"
	case strings.HasPrefix(purl, "pkg:nuget/"):
		return "NuGet"
	case strings.HasPrefix(purl, "pkg:cargo/"):
		return "crates.io"
	case strings.HasPrefix(purl, "pkg:composer/"):
		return "Packagist"
	case strings.HasPrefix(purl, "pkg:conan/"):
		return "Conan"
	case strings.HasPrefix(purl, "pkg:hex/"):
		return "Hex"
	case strings.HasPrefix(purl, "pkg:swift/"):
		return "SwiftURL"
	case strings.HasPrefix(purl, "pkg:deb/"):
		return "Debian"
	case strings.HasPrefix(purl, "pkg:apk/"):
		return "Alpine"
	case strings.HasPrefix(purl, "pkg:rpm/"):
		return "Red Hat"
	default:
		return "other"
	}
}
