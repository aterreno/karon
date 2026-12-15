package agent

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/aterreno/karon/internal/model"
)

// AuditProcessPosture performs strictly read-only runtime hardening & security misconfiguration
// checks across discovered live processes (root execution, debug ports in prod, unencrypted datastores,
// privileged container capabilities, plaintext CLI secrets, and plain HTTP listeners).
func AuditProcessPosture(host model.HostInfo, procs []model.ProcessInfo) []model.SecurityFinding {
	var findings []model.SecurityFinding
	seen := map[string]bool{}
	add := func(f model.SecurityFinding) {
		key := fmt.Sprintf("%s|%d|%s|%s", f.CheckID, f.PID, f.AppName, f.Title)
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, f)
	}

	isContainer := host.Platform == "kubernetes" || host.Platform == "docker" || host.ContainerID != ""

	for _, p := range procs {
		// 1. Application process running as root / UID 0 / SYSTEM
		userLower := strings.ToLower(strings.TrimSpace(p.User))
		if (userLower == "root" || userLower == "0" || strings.Contains(userLower, `nt authority\system`)) &&
			isAppRuntime(p.Runtime) {
			add(model.SecurityFinding{
				CheckID:     "root-process",
				Severity:    "HIGH",
				Title:       fmt.Sprintf("Application process (%s) running as privileged user %q", p.Runtime, p.User),
				Detail:      fmt.Sprintf("PID %d (%s) serving %s runs as %s — any RCE gives full host/container root access.", p.PID, p.Name, firstStr(p.ServedDir, p.Cwd), p.User),
				Remediation: "Run workload as a dedicated non-root user (USER nonroot / runAsNonRoot: true in Kubernetes).",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 2. Exposed remote debug / instrumentation ports (JDWP, Node --inspect, debugpy, delve)
		cmdLower := strings.ToLower(p.Cmdline)
		hasDebugFlag := strings.Contains(cmdLower, "-agentlib:jdwp") ||
			strings.Contains(cmdLower, "-xdebug") ||
			strings.Contains(cmdLower, "--inspect") ||
			strings.Contains(cmdLower, "debugpy") ||
			strings.Contains(cmdLower, "dlv ")
		debugPort := findMatchingPort(p.ListeningPorts, []uint32{5005, 9229, 5678, 2345})
		debugExp := portSpecificExposure(p.ListeningBindings, debugPort, p.Exposure)
		if (debugPort > 0 || hasDebugFlag) && debugExp != "loopback" && debugExp != "none" {
			portDesc := ""
			if debugPort > 0 {
				portDesc = fmt.Sprintf(" on port %d", debugPort)
			}
			add(model.SecurityFinding{
				CheckID:     "debug-port-exposed",
				Severity:    "CRITICAL",
				Title:       fmt.Sprintf("Remote debugger enabled on live %s workload%s", p.Runtime, portDesc),
				Detail:      fmt.Sprintf("PID %d (%s) exposes debugging instrumentation (%s exposure) — remote debuggers allow arbitrary code execution without authentication.", p.PID, p.Name, firstStr(debugExp, "network")),
				Remediation: "Disable JDWP / --inspect / debugpy flags in production startup scripts and firewall debug ports.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 3. Unencrypted datastore / broker exposed on all interfaces (0.0.0.0 / ::)
		dsPort := findMatchingPort(p.ListeningPorts, []uint32{6379, 27017, 11211, 9200, 5672})
		dsExp := portSpecificExposure(p.ListeningBindings, dsPort, p.Exposure)
		if dsPort > 0 && isDatastorePortExposed([]uint32{dsPort}, dsExp) {
			proto := InferServiceProtocol(dsPort)
			add(model.SecurityFinding{
				CheckID:     "unencrypted-datastore",
				Severity:    "CRITICAL",
				Title:       fmt.Sprintf("Unencrypted %s listener (port %d) exposed on %s", proto, dsPort, dsExp),
				Detail:      fmt.Sprintf("PID %d (%s) listens on plaintext %s port %d with %s reachability.", p.PID, p.Name, proto, dsPort, dsExp),
				Remediation: fmt.Sprintf("Bind %s to localhost/private VLAN and enforce TLS + authentication.", proto),
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 4. Plaintext secrets passed via process command line (count captured before redaction; secret never stored)
		if p.RedactedSecrets > 0 {
			add(model.SecurityFinding{
				CheckID:     "secret-in-cmdline",
				Severity:    "HIGH",
				Title:       fmt.Sprintf("%d plaintext secret(s) exposed in process CLI arguments", p.RedactedSecrets),
				Detail:      fmt.Sprintf("PID %d (%s) received credential/token flags in /proc/%d/cmdline (visible to local users via ps aux; scrubbed by Karon before transit).", p.PID, p.Name, p.PID),
				Remediation: "Move passwords, tokens, and API keys out of CLI flags into mounted secret files, Vault, or KMS.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}

		// 5. Linux container privileged capabilities check via read-only /proc/<pid>/status CapEff
		if runtime.GOOS == "linux" && isContainer && p.PID > 0 {
			if capHex := readLinuxCapEff(p.PID); HasPrivilegedLinuxCaps(capHex) {
				add(model.SecurityFinding{
					CheckID:     "privileged-container",
					Severity:    "CRITICAL",
					Title:       fmt.Sprintf("Privileged container capabilities (CapEff=%s) on %s", capHex, p.Name),
					Detail:      fmt.Sprintf("PID %d holds CAP_SYS_ADMIN or full effective Linux capabilities inside a container, enabling container escape.", p.PID),
					Remediation: "Set securityContext.privileged: false and capabilities.drop: [ALL] in pod/container spec.",
					PID:         p.PID,
					ProcessName: p.Name,
					AppName:     p.AppName,
					ServedDir:   p.ServedDir,
				})
			}
		}

		// 6. Plaintext HTTP :80 listener without companion TLS (:443 / :8443)
		http80Exp := portSpecificExposure(p.ListeningBindings, 80, p.Exposure)
		if http80Exp != "loopback" && http80Exp != "none" &&
			findMatchingPort(p.ListeningPorts, []uint32{80}) == 80 &&
			findMatchingPort(p.ListeningPorts, []uint32{443, 8443, 9443}) == 0 {
			add(model.SecurityFinding{
				CheckID:     "plaintext-http",
				Severity:    "MEDIUM",
				Title:       fmt.Sprintf("Plaintext HTTP (:80) exposed without TLS on %s", p.Name),
				Detail:      fmt.Sprintf("PID %d (%s) listens on port 80 (%s) with no local TLS listener observed.", p.PID, p.Name, http80Exp),
				Remediation: "Enforce HTTPS/TLS 1.2+ with HSTS or terminate TLS at an authenticated ingress gateway.",
				PID:         p.PID,
				ProcessName: p.Name,
				AppName:     p.AppName,
				ServedDir:   p.ServedDir,
			})
		}
	}

	return findings
}

func portSpecificExposure(bindings []string, port uint32, fallback string) string {
	if port == 0 || len(bindings) == 0 {
		return fallback
	}
	suffix := fmt.Sprintf(":%d", port)
	best := ""
	for _, b := range bindings {
		if strings.HasSuffix(b, suffix) {
			ip := strings.Trim(strings.TrimSuffix(b, suffix), "[]")
			exp := classifyBindExposure(ip)
			if exposureRank(exp) > exposureRank(best) {
				best = exp
			}
		}
	}
	if best == "" {
		return fallback
	}
	return best
}

func isAppRuntime(rt string) bool {
	switch strings.ToLower(rt) {
	case "java", "kotlin", "scala", "nodejs", "bun", "deno", "python", "go", "rust",
		"dotnet", "dotnet-framework", "php", "ruby", "swift", "elixir", "cobol", "cpp":
		return true
	default:
		return false
	}
}

func findMatchingPort(ports []uint32, candidates []uint32) uint32 {
	for _, p := range ports {
		for _, c := range candidates {
			if p == c {
				return p
			}
		}
	}
	return 0
}

func isDatastorePortExposed(ports []uint32, exposure string) bool {
	if exposure == "" || exposure == "loopback" || exposure == "none" {
		return false
	}
	return findMatchingPort(ports, []uint32{6379, 27017, 11211, 9200, 5672}) > 0
}

func readLinuxCapEff(pid int32) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		}
	}
	return ""
}

// HasPrivilegedLinuxCaps inspects a Linux hex CapEff bitmask from /proc/<pid>/status
// and returns true if CAP_SYS_ADMIN (bit 21) or CAP_SYS_PTRACE+CAP_SYS_MODULE are enabled.
func HasPrivilegedLinuxCaps(capHex string) bool {
	clean := strings.TrimSpace(capHex)
	if clean == "" {
		return false
	}
	val, err := strconv.ParseUint(clean, 16, 64)
	if err != nil {
		return false
	}
	const capSysAdmin = uint64(1) << 21
	const capSysModule = uint64(1) << 16
	return (val&capSysAdmin) != 0 || (val&capSysModule) != 0
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
