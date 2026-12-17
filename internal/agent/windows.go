package agent

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

// IISSiteInfo maps an IIS Application Pool to its served physical directory, site name, ports, and CLR version.
type IISSiteInfo struct {
	SiteName              string
	AppPool               string
	PhysicalPath          string
	ManagedRuntimeVersion string // e.g. "v4.0", "" (No Managed Code / ASP.NET Core)
	Ports                 []uint32
}

var (
	reWinServerYear = regexp.MustCompile(`(?i)windows\s+server\s+(20\d{2}(?:\s*r2)?)`)
	reIISBinding    = regexp.MustCompile(`^(?:\[[^\]]*\]|[^:]*):(\d+):`)
	reWebConfigTFM  = regexp.MustCompile(`(?i)targetFramework\s*=\s*"([^"]+)"`)
	reCsprojPkgRef  = regexp.MustCompile(`(?i)<PackageReference\s+[^>]*Include\s*=\s*"([^"]+)"[^>]*Version\s*=\s*"([^"]+)"`)
)

// parseWindowsHostInfo normalizes gopsutil Windows OS metadata so Karon's EOL engine recognizes
// Windows Server 2012 R2 / 2016 / 2019 / 2022 / 2025 cycles cleanly.
func parseWindowsHostInfo(info *model.HostInfo) {
	combined := strings.TrimSpace(info.OSName + " " + info.OSVersion)
	if m := reWinServerYear.FindStringSubmatch(combined); len(m) >= 2 {
		cycle := strings.ToLower(strings.TrimSpace(m[1]))
		cycle = strings.ReplaceAll(cycle, " ", "-")
		info.OSDistro = "windows-server"
		info.OSName = "Microsoft Windows Server"
		info.OSVersion = strings.ToUpper(strings.ReplaceAll(cycle, "-", " "))
		return
	}
	if strings.Contains(strings.ToLower(combined), "windows") {
		info.OSDistro = "windows"
		if info.OSName == "" {
			info.OSName = "Microsoft Windows"
		}
	}
}

// parseIISApplicationHostConfig parses IIS applicationHost.config XML to map AppPools to physical served folders.
func parseIISApplicationHostConfig(configPath string) map[string]IISSiteInfo {
	data, err := readFileCapped(configPath, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	return parseIISApplicationHostConfigBytes(data)
}

func parseIISApplicationHostConfigBytes(data []byte) map[string]IISSiteInfo {
	var doc struct {
		AppHost struct {
			AppPools struct {
				Adds []struct {
					Name                  string `xml:"name,attr"`
					ManagedRuntimeVersion string `xml:"managedRuntimeVersion,attr"`
				} `xml:"add"`
			} `xml:"applicationPools"`
			Sites struct {
				SiteList []struct {
					Name     string `xml:"name,attr"`
					Bindings struct {
						List []struct {
							BindingInfo string `xml:"bindingInformation,attr"`
						} `xml:"binding"`
					} `xml:"bindings"`
					Applications []struct {
						Path    string `xml:"path,attr"`
						AppPool string `xml:"applicationPool,attr"`
						VDirs   []struct {
							Path         string `xml:"path,attr"`
							PhysicalPath string `xml:"physicalPath,attr"`
						} `xml:"virtualDirectory"`
					} `xml:"application"`
				} `xml:"site"`
			} `xml:"sites"`
		} `xml:"system.applicationHost"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil
	}

	poolCLR := map[string]string{}
	for _, ap := range doc.AppHost.AppPools.Adds {
		if ap.Name != "" {
			poolCLR[strings.ToLower(ap.Name)] = strings.TrimSpace(ap.ManagedRuntimeVersion)
		}
	}

	result := map[string]IISSiteInfo{}
	for _, site := range doc.AppHost.Sites.SiteList {
		var ports []uint32
		seenPort := map[uint32]bool{}
		for _, b := range site.Bindings.List {
			if m := reIISBinding.FindStringSubmatch(b.BindingInfo); len(m) == 2 {
				var p uint32
				if _, err := fmt.Sscanf(m[1], "%d", &p); err == nil && p > 0 && !seenPort[p] {
					seenPort[p] = true
					ports = append(ports, p)
				}
			}
		}

		for _, app := range site.Applications {
			pool := strings.TrimSpace(app.AppPool)
			if pool == "" {
				pool = "DefaultAppPool"
			}
			phys := ""
			for _, vd := range app.VDirs {
				if vd.Path == "/" && vd.PhysicalPath != "" {
					phys = expandWindowsPathEnv(vd.PhysicalPath)
					break
				}
				if phys == "" && vd.PhysicalPath != "" {
					phys = expandWindowsPathEnv(vd.PhysicalPath)
				}
			}
			if phys == "" {
				continue
			}
			key := strings.ToLower(pool)
			// Prefer root "/" application if multiple apps share one pool
			if _, exists := result[key]; exists && app.Path != "/" {
				continue
			}
			result[key] = IISSiteInfo{
				SiteName:              site.Name,
				AppPool:               pool,
				PhysicalPath:          phys,
				ManagedRuntimeVersion: poolCLR[key],
				Ports:                 ports,
			}
		}
	}
	return result
}

func expandWindowsPathEnv(p string) string {
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	replacer := strings.NewReplacer(
		"%SystemDrive%", sysDrive,
		"%SYSTEMDRIVE%", sysDrive,
		"%systemdrive%", sysDrive,
	)
	return replacer.Replace(strings.TrimSpace(p))
}

// inspectIISWorker enriches a Windows IIS worker process (w3wp.exe -ap "AppPoolName")
// with its exact physical served directory, .NET Framework / .NET Core version, and site metadata.
func (c *ProcessCrawler) inspectIISWorker(pi *model.ProcessInfo, args []string, iisConfigPath string) {
	poolName := extractIISAppPoolArg(args)
	pi.Entrypoint = poolName
	if pi.Entrypoint == "" {
		pi.Entrypoint = "w3wp.exe"
	}
	pi.Framework = "IIS / ASP.NET"
	pi.Runtime = "dotnet-framework"

	if iisConfigPath == "" {
		windir := os.Getenv("WINDIR")
		if windir == "" {
			windir = `C:\Windows`
		}
		iisConfigPath = filepath.Join(windir, "System32", "inetsrv", "config", "applicationHost.config")
	}

	sites := parseIISApplicationHostConfig(iisConfigPath)
	if site, ok := sites[strings.ToLower(poolName)]; ok {
		pi.ServedDir = site.PhysicalPath
		if site.SiteName != "" {
			pi.Entrypoint = site.SiteName + " (" + site.AppPool + ")"
		}
		if len(site.Ports) > 0 && len(pi.ListeningPorts) == 0 {
			pi.ListeningPorts = site.Ports
		}
		if site.ManagedRuntimeVersion != "" {
			pi.RuntimeVersion = strings.TrimPrefix(site.ManagedRuntimeVersion, "v")
			pi.RuntimeDetail = fmt.Sprintf("IIS AppPool %s (CLR %s)", site.AppPool, site.ManagedRuntimeVersion)
		}
	}

	// Refine exact .NET Framework or ASP.NET Core runtime version from files in ServedDir
	if pi.ServedDir != "" {
		if ver, fw := detectDotnetRuntimeFromDir(pi.ServedDir); ver != "" {
			if fw == "dotnet" {
				pi.Runtime = "dotnet"
				pi.Framework = "IIS / ASP.NET Core"
			} else {
				pi.Runtime = "dotnet-framework"
				pi.Framework = "IIS / ASP.NET Framework"
			}
			pi.RuntimeVersion = ver
			pi.RuntimeDetail = fmt.Sprintf("%s %s (IIS AppPool %s)", pi.Framework, ver, poolName)
		}
	}
	if pi.ServedDir == "" {
		pi.ServedDir = pi.Cwd
	}
}

func extractIISAppPoolArg(args []string) string {
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-ap") && i+1 < len(args) {
			return strings.Trim(args[i+1], `"'`)
		}
	}
	return ""
}

// detectDotnetRuntimeFromDir inspects *.runtimeconfig.json (.NET Core / 5-9) and web.config (.NET Framework 4.x)
// to determine the exact runtime version actually deployed in a served directory.
func detectDotnetRuntimeFromDir(dir string) (version string, runtimeKind string) {
	// 1. Check *.runtimeconfig.json (.NET Core / .NET 5-9)
	if matches, err := filepath.Glob(filepath.Join(dir, "*.runtimeconfig.json")); err == nil {
		for _, path := range matches {
			if data, err := readFileCapped(path, 256*1024); err == nil {
				var rc struct {
					RuntimeOptions struct {
						TFM       string `json:"tfm"`
						Framework struct {
							Name    string `json:"name"`
							Version string `json:"version"`
						} `json:"framework"`
						Frameworks []struct {
							Name    string `json:"name"`
							Version string `json:"version"`
						} `json:"frameworks"`
					} `json:"runtimeOptions"`
				}
				if json.Unmarshal(data, &rc) == nil {
					if rc.RuntimeOptions.Framework.Version != "" {
						return rc.RuntimeOptions.Framework.Version, "dotnet"
					}
					for _, fw := range rc.RuntimeOptions.Frameworks {
						if fw.Version != "" {
							return fw.Version, "dotnet"
						}
					}
					if strings.HasPrefix(strings.ToLower(rc.RuntimeOptions.TFM), "net") {
						ver := strings.TrimPrefix(strings.ToLower(rc.RuntimeOptions.TFM), "net")
						ver = strings.TrimPrefix(ver, "coreapp")
						if ver != "" {
							return ver, "dotnet"
						}
					}
				}
			}
		}
	}

	// 2. Check web.config (classic ASP.NET / .NET Framework 4.x)
	for _, name := range []string{"web.config", "Web.config"} {
		p := filepath.Join(dir, name)
		if data, err := readFileCapped(p, 512*1024); err == nil {
			if m := reWebConfigTFM.FindSubmatch(data); len(m) >= 2 {
				ver := strings.TrimSpace(string(m[1]))
				if ver != "" {
					return ver, "dotnet-framework"
				}
			}
		}
	}
	return "", ""
}

// extractNuGetDeps extracts standard CycloneDX 1.5 pkg:nuget/... components from .NET deployments:
//   - *.deps.json (.NET Core / .NET 5-9)
//   - packages.lock.json (NuGet lockfile)
//   - packages.config (legacy .NET Framework 4.x / IIS)
//   - *.csproj PackageReference fallback
func extractNuGetDeps(accessDir, logicalDir string) []model.CycloneDXComponent {
	var comps []model.CycloneDXComponent
	seen := map[string]bool{}

	addNuGet := func(name, ver, scanner string) {
		name = strings.TrimSpace(name)
		ver = strings.TrimSpace(ver)
		if name == "" || ver == "" || strings.ContainsAny(ver, "*$") {
			return
		}
		key := strings.ToLower(name) + "@" + ver
		if seen[key] {
			return
		}
		seen[key] = true
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    name,
			Version: ver,
			PURL:    fmt.Sprintf("pkg:nuget/%s@%s", name, ver),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:source_dir", Value: logicalDir},
				{Name: "karon:ecosystem", Value: "NuGet"},
				{Name: "karon:scanner", Value: scanner},
			},
		})
	}

	// 1. *.deps.json (.NET Core / .NET 5-9 published apps)
	if matches, err := filepath.Glob(filepath.Join(accessDir, "*.deps.json")); err == nil {
		for _, p := range matches {
			data, err := readFileCapped(p, maxManifestReadBytes)
			if err != nil {
				continue
			}
			var deps struct {
				Libraries map[string]struct {
					Type string `json:"type"`
				} `json:"libraries"`
			}
			if json.Unmarshal(data, &deps) != nil {
				continue
			}
			for key, lib := range deps.Libraries {
				if !strings.EqualFold(lib.Type, "package") {
					continue
				}
				parts := strings.SplitN(key, "/", 2)
				if len(parts) == 2 {
					addNuGet(parts[0], parts[1], "native-nuget-deps")
				}
			}
		}
	}

	// 1b. packages.lock.json (NuGet lockfile for .NET Core / .NET 5-9 & modern Framework)
	if data, err := readFileCapped(filepath.Join(accessDir, "packages.lock.json"), maxManifestReadBytes); err == nil {
		var lockDoc struct {
			Dependencies map[string]map[string]struct {
				Type     string `json:"type"`
				Resolved string `json:"resolved"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(data, &lockDoc) == nil {
			for _, tfmDeps := range lockDoc.Dependencies {
				for pkgName, entry := range tfmDeps {
					if strings.EqualFold(entry.Type, "Project") {
						continue
					}
					addNuGet(pkgName, entry.Resolved, "native-nuget-lock")
				}
			}
		}
	}

	// 2. packages.config (classic .NET Framework 4.x / IIS apps)
	for _, cfgName := range []string{"packages.config", "Packages.config"} {
		p := filepath.Join(accessDir, cfgName)
		if data, err := readFileCapped(p, maxManifestReadBytes); err == nil {
			var pkgCfg struct {
				Packages []struct {
					ID      string `xml:"id,attr"`
					Version string `xml:"version,attr"`
				} `xml:"package"`
			}
			if xml.Unmarshal(data, &pkgCfg) == nil {
				for _, pkg := range pkgCfg.Packages {
					addNuGet(pkg.ID, pkg.Version, "native-nuget-packages")
				}
			}
		}
	}

	// 3. *.csproj PackageReference fallback
	if len(comps) == 0 {
		if matches, err := filepath.Glob(filepath.Join(accessDir, "*.csproj")); err == nil {
			for _, p := range matches {
				data, err := readFileCapped(p, maxManifestReadBytes)
				if err != nil {
					continue
				}
				for _, m := range reCsprojPkgRef.FindAllSubmatch(data, -1) {
					if len(m) >= 3 {
						addNuGet(string(m[1]), string(m[2]), "native-nuget-csproj")
					}
				}
			}
		}
	}

	return comps
}
