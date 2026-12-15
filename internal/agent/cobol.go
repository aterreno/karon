package agent

import (
	"debug/elf"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/aterreno/karon/internal/model"
)

type cobolDetectResult struct {
	matched   bool
	framework string
	libName   string
	libVer    string
}

var reLibVer = regexp.MustCompile(`\.so\.(\d+(?:\.\d+)*)`)

// classifyCobolLibrary matches shared library names (from ELF DT_NEEDED or /proc/<pid>/maps)
// against known COBOL runtime libraries across GnuCOBOL, Micro Focus / Rocket, and IBM COBOL.
func classifyCobolLibrary(lib string) (framework string, matched bool) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(lib)))
	switch {
	case strings.HasPrefix(base, "libcobrts") || strings.HasPrefix(base, "libcobcrtn"):
		return "Micro Focus Visual COBOL", true
	case strings.HasPrefix(base, "libcob2_") || strings.HasPrefix(base, "libibmcob"):
		return "IBM COBOL for Linux", true
	case base == "libcob.so" || strings.HasPrefix(base, "libcob.so.") || strings.HasPrefix(base, "libcob."):
		return "GnuCOBOL", true
	default:
		return "", false
	}
}

// inspectELFForCobol inspects a Linux ELF binary's DT_NEEDED entries (zero-CGO via debug/elf)
// to detect compiled COBOL executables regardless of process name.
func inspectELFForCobol(exePath string) *cobolDetectResult {
	f, err := elf.Open(exePath)
	if err != nil {
		return &cobolDetectResult{matched: false}
	}
	defer f.Close()

	libs, err := f.ImportedLibraries()
	if err != nil {
		return &cobolDetectResult{matched: false}
	}
	for _, lib := range libs {
		if fw, ok := classifyCobolLibrary(lib); ok {
			ver := ""
			if m := reLibVer.FindStringSubmatch(lib); len(m) == 2 {
				ver = m[1]
			}
			return &cobolDetectResult{
				matched:   true,
				framework: fw,
				libName:   lib,
				libVer:    ver,
			}
		}
	}
	return &cobolDetectResult{matched: false}
}

// inspectProcMapsForCobol scans /proc/<pid>/maps content for loaded COBOL runtime shared libraries.
// Works even across container mount namespaces (e.g. Kubernetes hostPID DaemonSet).
func inspectProcMapsForCobol(mapsContent string) *cobolDetectResult {
	for _, line := range strings.Split(mapsContent, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		path := fields[len(fields)-1]
		if !strings.Contains(strings.ToLower(path), "cob") {
			continue
		}
		if fw, ok := classifyCobolLibrary(path); ok {
			ver := ""
			if m := reLibVer.FindStringSubmatch(path); len(m) == 2 {
				ver = m[1]
			}
			return &cobolDetectResult{
				matched:   true,
				framework: fw,
				libName:   filepath.Base(path),
				libVer:    ver,
			}
		}
	}
	return &cobolDetectResult{matched: false}
}

func (c *ProcessCrawler) detectCompiledCobol(pid int32, exe string) *cobolDetectResult {
	if cached, ok := c.cobolCache[exe]; ok && exe != "" {
		return cached
	}

	var res *cobolDetectResult
	if exe != "" {
		res = inspectELFForCobol(exe)
	}
	if (res == nil || !res.matched) && runtime.GOOS == "linux" && pid > 0 {
		// Cross-container /proc/<pid>/exe fallback (hostPID DaemonSet)
		procExe := fmt.Sprintf("/proc/%d/exe", pid)
		if r2 := inspectELFForCobol(procExe); r2.matched {
			res = r2
		} else if b, err := readFileCapped(fmt.Sprintf("/proc/%d/maps", pid), 8<<20); err == nil {
			if r3 := inspectProcMapsForCobol(string(b)); r3.matched {
				res = r3
			}
		}
	}

	if res == nil {
		res = &cobolDetectResult{matched: false}
	}
	if exe != "" {
		c.cobolCache[exe] = res
	}
	return res
}

func (c *ProcessCrawler) inspectCobolRunner(pi *model.ProcessInfo, exeBase string, args []string) {
	pi.Runtime = "cobol"
	switch {
	case exeBase == "cobcrun":
		pi.Framework = "GnuCOBOL"
		vr := c.execVersion(pi.Exe, "--version")
		pi.RuntimeVersion = vr.version
		pi.RuntimeDetail = vr.detail
	default:
		pi.Framework = "Micro Focus Visual COBOL"
		vr := c.execVersion(pi.Exe, "-V")
		pi.RuntimeVersion = vr.version
		pi.RuntimeDetail = vr.detail
	}

	for i := 1; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			continue
		}
		pi.Entrypoint = filepath.Base(arg)
		resolved := resolvePath(pi.Cwd, arg)
		if fileExists(resolved) {
			pi.ServedDir = filepath.Dir(resolved)
		}
		break
	}
	if pi.ServedDir == "" && pi.Cwd != "" {
		pi.ServedDir = pi.Cwd
	}
}

func (c *ProcessCrawler) inspectCompiledCobol(pi *model.ProcessInfo, det *cobolDetectResult) {
	pi.Runtime = "cobol"
	pi.Framework = det.framework
	pi.Entrypoint = filepath.Base(pi.Exe)
	if pi.Exe != "" {
		pi.ServedDir = filepath.Dir(pi.Exe)
	}
	if pi.ServedDir == "" || pi.ServedDir == "/usr/bin" || pi.ServedDir == "/usr/local/bin" {
		if pi.Cwd != "" {
			pi.ServedDir = pi.Cwd
		}
	}

	// Resolve exact GnuCOBOL runtime version when cobcrun / cobc is present on host
	if det.framework == "GnuCOBOL" {
		for _, bin := range []string{"cobcrun", "cobc"} {
			if path, err := exec.LookPath(bin); err == nil {
				vr := c.execVersion(path, "--version")
				if vr.version != "" {
					pi.RuntimeVersion = vr.version
					pi.RuntimeDetail = fmt.Sprintf("%s (linked %s)", vr.detail, det.libName)
					break
				}
			}
		}
	}
	if pi.RuntimeVersion == "" && det.libVer != "" {
		pi.RuntimeVersion = det.libVer
	}
	if pi.RuntimeDetail == "" {
		pi.RuntimeDetail = fmt.Sprintf("%s compiled binary (linked %s)", det.framework, det.libName)
	}
}
