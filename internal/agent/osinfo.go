package agent

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/karon-sh/karon/internal/model"
)

// CollectHostInfo inspects the host OS, kernel, hardware, network, and hosting platform.
func CollectHostInfo() model.HostInfo {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}

	info := model.HostInfo{
		Hostname: hostname,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUs:     runtime.NumCPU(),
	}

	if hi, err := host.Info(); err == nil {
		info.MachineID = hi.HostID
		info.KernelVersion = hi.KernelVersion
		info.OSName = hi.Platform
		info.OSVersion = hi.PlatformVersion
		info.OSDistro = strings.ToLower(hi.Platform)
	}

	if count, err := cpu.Counts(true); err == nil && count > 0 {
		info.CPUs = count
	}
	if vm, err := mem.VirtualMemory(); err == nil {
		info.MemoryMB = vm.Total / (1024 * 1024)
	}

	// Refine OS details on Linux via /etc/os-release, macOS via sw_vers, IBM AIX via oslevel, or Windows Server version
	if runtime.GOOS == "linux" {
		parseLinuxOSRelease(&info)
	} else if runtime.GOOS == "darwin" {
		parseMacOSInfo(&info)
	} else if runtime.GOOS == "aix" {
		parseAIXInfo(&info)
	} else if runtime.GOOS == "windows" {
		parseWindowsHostInfo(&info)
	}

	// Detect runtime environment (Kubernetes, Docker, VMware, Cloud, Bare Metal, macOS)
	detectPlatform(&info)

	// In Docker/Kubernetes containers, gopsutil's HostID may reflect the shared hypervisor/host VM UUID.
	// When running as a K8s DaemonSet (NODE_NAME set), key MachineID by NODE_NAME so pod restarts don't create ghost host records!
	if info.Platform == "docker" || info.Platform == "kubernetes" {
		if info.K8sNode != "" {
			info.MachineID = "k8s-node/" + info.K8sNode
			info.Hostname = info.K8sNode
		} else if info.K8sPod != "" {
			info.MachineID = info.K8sNamespace + "/" + info.K8sPod
		} else if info.ContainerID != "" {
			info.MachineID = info.ContainerID
		} else {
			info.MachineID = info.Hostname
		}
	}

	// Collect non-loopback IPv4 addresses
	info.IPAddresses = collectIPAddresses()

	if info.MachineID == "" {
		info.MachineID = info.Hostname
	}

	return info
}

func parseLinuxOSRelease(info *model.HostInfo) {
	paths := []string{"/etc/os-release", "/usr/lib/os-release"}
	if hostEtc := strings.TrimSpace(os.Getenv("KARON_HOST_ETC")); hostEtc != "" {
		paths = append([]string{hostEtc + "/os-release"}, paths...)
	}
	for _, p := range paths {
		if parseLinuxOSReleaseFile(p, info) {
			return
		}
	}
}

func parseLinuxOSReleaseFile(p string, info *model.HostInfo) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()

	kv := map[string]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			kv[parts[0]] = strings.Trim(parts[1], `"'`)
		}
	}
	if v := kv["PRETTY_NAME"]; v != "" {
		info.OSName = v
	} else if v := kv["NAME"]; v != "" {
		info.OSName = v
	}
	if v := kv["VERSION_ID"]; v != "" {
		info.OSVersion = v
	}
	if v := kv["ID"]; v != "" {
		info.OSDistro = strings.ToLower(v)
	}
	return true
}

func parseMacOSInfo(info *model.HostInfo) {
	info.OSDistro = "macos"
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
	if out, err := exec.CommandContext(ctx1, "sw_vers", "-productName").Output(); err == nil {
		info.OSName = strings.TrimSpace(string(out))
	}
	cancel1()
	if info.OSName == "" {
		info.OSName = "macOS"
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	if out, err := exec.CommandContext(ctx2, "sw_vers", "-productVersion").Output(); err == nil {
		info.OSVersion = strings.TrimSpace(string(out))
	}
	cancel2()
	if info.KernelVersion == "" {
		ctx3, cancel3 := context.WithTimeout(context.Background(), 3*time.Second)
		if out, err := exec.CommandContext(ctx3, "uname", "-r").Output(); err == nil {
			info.KernelVersion = strings.TrimSpace(string(out))
		}
		cancel3()
	}
}

func detectPlatform(info *model.HostInfo) {
	// Optional explicit operator override (useful for custom hypervisors or mainframe LPAR labels)
	if forced := strings.TrimSpace(os.Getenv("KARON_PLATFORM")); forced != "" {
		info.Platform = strings.ToLower(forced)
		if info.Platform == "docker" || info.Platform == "kubernetes" {
			info.ContainerID = detectContainerID()
		}
		return
	}

	// 1. Kubernetes detection
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		info.Platform = "kubernetes"
		info.K8sPod = os.Getenv("POD_NAME")
		if info.K8sPod == "" {
			info.K8sPod = info.Hostname
		}
		info.K8sNamespace = os.Getenv("POD_NAMESPACE")
		if info.K8sNamespace == "" {
			if ns, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
				info.K8sNamespace = strings.TrimSpace(string(ns))
			}
		}
		info.K8sNode = os.Getenv("NODE_NAME")
		info.ContainerID = detectContainerID()
		return
	}

	// 2. Docker / container detection
	if _, err := os.Stat("/.dockerenv"); err == nil {
		info.Platform = "docker"
		info.ContainerID = detectContainerID()
		return
	}
	if cid := detectContainerID(); cid != "" {
		info.Platform = "docker"
		info.ContainerID = cid
		return
	}

	if runtime.GOOS == "darwin" {
		info.Platform = "macos"
		return
	}
	if runtime.GOOS == "aix" {
		info.Platform = "aix"
		return
	}

	// 3. IBM Z / LinuxONE / z/VM detection via /proc/sysinfo (s390x does not expose /sys/class/dmi)
	if runtime.GOARCH == "s390x" {
		if b, err := os.ReadFile("/proc/sysinfo"); err == nil {
			if plat := parseS390xSysinfo(string(b)); plat != "" {
				info.Platform = plat
				return
			}
		}
		info.Platform = "ibm-z"
		return
	}
	if runtime.GOARCH == "ppc64le" || runtime.GOARCH == "ppc64" {
		info.Platform = "ibm-power"
		return
	}

	// 4. VMware / Cloud / Hypervisor via DMI sysfs (Linux) or BIOS registry keys (Windows)
	var combined strings.Builder
	if runtime.GOOS == "windows" {
		ctxReg, cancelReg := context.WithTimeout(context.Background(), 2*time.Second)
		if out, err := exec.CommandContext(ctxReg, "reg", "query", `HKLM\HARDWARE\DESCRIPTION\System\BIOS`).Output(); err == nil {
			combined.WriteString(strings.ToLower(string(out)))
			combined.WriteString(" ")
		}
		cancelReg()
	} else {
		dmiFiles := []string{
			"/sys/class/dmi/id/sys_vendor",
			"/sys/class/dmi/id/product_name",
			"/sys/class/dmi/id/board_vendor",
		}
		for _, f := range dmiFiles {
			if b, err := os.ReadFile(f); err == nil {
				combined.WriteString(strings.ToLower(string(b)))
				combined.WriteString(" ")
			}
		}
	}
	info.Platform = classifyDMIPlatform(combined.String())
}

// classifyDMIPlatform maps Linux DMI / Windows BIOS vendor strings to Karon's standard platform label.
func classifyDMIPlatform(raw string) string {
	dmi := strings.ToLower(raw)
	switch {
	case strings.Contains(dmi, "vmware"):
		return "vmware"
	case strings.Contains(dmi, "amazon") || strings.Contains(dmi, "ec2"):
		return "aws"
	case strings.Contains(dmi, "google"):
		return "gcp"
	case strings.Contains(dmi, "microsoft") && (strings.Contains(dmi, "virtual") || strings.Contains(dmi, "hyper-v") || strings.Contains(dmi, "azure")):
		return "azure"
	case strings.Contains(dmi, "hyper-v") || strings.Contains(dmi, "azure"):
		return "azure"
	case strings.Contains(dmi, "kvm") || strings.Contains(dmi, "qemu") || strings.Contains(dmi, "xen") || strings.Contains(dmi, "virtualbox"):
		return "vm"
	default:
		return "bare-metal"
	}
}

// parseS390xSysinfo inspects Linux on IBM Z /proc/sysinfo to distinguish z/VM guests from bare LPAR / LinuxONE.
func parseS390xSysinfo(content string) string {
	lower := strings.ToLower(content)
	if strings.Contains(lower, "z/vm") {
		return "ibm-zvm"
	}
	if strings.Contains(lower, "kvm") {
		return "ibm-z"
	}
	if strings.Contains(lower, "lpar name") || strings.Contains(lower, "manufacturer:         ibm") || strings.Contains(lower, "manufacturer: ibm") {
		return "ibm-z"
	}
	return ""
}

func detectContainerID() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "docker") || strings.Contains(line, "containerd") || strings.Contains(line, "kubepods") || strings.Contains(line, "crio") {
			parts := strings.Split(line, "/")
			last := strings.TrimSpace(parts[len(parts)-1])
			last = strings.TrimPrefix(last, "docker-")
			last = strings.TrimPrefix(last, "cri-containerd-")
			last = strings.TrimSuffix(last, ".scope")
			if len(last) >= 12 {
				if len(last) > 12 {
					return last[:12]
				}
				return last
			}
		}
	}
	return ""
}

func collectIPAddresses() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP.IsLoopback() {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				ips = append(ips, ip4.String())
			}
		}
	}
	return ips
}
