package agent

import (
	"bufio"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxConntrackBytes   = 4 << 20 // 4 MiB hard cap so large NAT tables never spike agent RSS
	maxConntrackEntries = 100     // cap deduplicated short-lived flows per sweep
)

// CollectConntrackOutbound passively inspects Linux netfilter conntrack (/proc/net/nf_conntrack)
// when explicitly enabled via --net-conntrack / scan.net_conntrack. It captures bursty short-lived
// outbound TCP flows (including TIME_WAIT / FIN_WAIT / CLOSE_WAIT / SYN_SENT) that close between
// /proc/net/tcp polling intervals while preserving strict read-only, zero-CGO resource bounds.
// Returns nil cleanly on non-Linux hosts or when /proc/net/nf_conntrack is unavailable.
func CollectConntrackOutbound(localIPs []string) []model.OutboundConnection {
	if runtime.GOOS != "linux" {
		return nil
	}
	var f *os.File
	var err error
	for _, candidate := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		f, err = os.Open(candidate)
		if err == nil {
			break
		}
	}
	if f == nil {
		return nil
	}
	defer f.Close()

	ipSet := make(map[string]bool, len(localIPs))
	for _, ip := range localIPs {
		if clean := strings.TrimSpace(ip); clean != "" {
			ipSet[clean] = true
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxConntrackBytes))
	if err != nil || len(raw) == 0 {
		return nil
	}
	return ParseConntrackTable(string(raw), ipSet, maxConntrackEntries)
}

// ParseConntrackTable parses Linux /proc/net/nf_conntrack lines into deduplicated outbound service connections.
// Example line:
//
//	ipv4 2 tcp 6 118 TIME_WAIT src=10.77.1.50 dst=10.96.14.22 sport=49122 dport=5432 src=10.96.14.22 dst=10.77.1.50 sport=5432 dport=49122 [ASSURED]
func ParseConntrackTable(raw string, localIPs map[string]bool, maxEntries int) []model.OutboundConnection {
	if maxEntries <= 0 {
		maxEntries = maxConntrackEntries
	}
	var out []model.OutboundConnection
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		if len(out) >= maxEntries {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.Contains(line, " tcp ") {
			continue
		}
		fields := strings.Fields(line)
		var state, origSrc, origDst string
		var origDPort uint32

		// Only read the FIRST src=/dst=/dport= tuple (original direction, not the reply tuple).
		for _, tok := range fields {
			switch {
			case state == "" && (tok == "ESTABLISHED" || tok == "TIME_WAIT" || tok == "FIN_WAIT" || tok == "CLOSE_WAIT" || tok == "SYN_SENT" || tok == "SYN_RECV" || tok == "LAST_ACK"):
				state = tok
			case origSrc == "" && strings.HasPrefix(tok, "src="):
				origSrc = strings.TrimPrefix(tok, "src=")
			case origDst == "" && strings.HasPrefix(tok, "dst="):
				origDst = strings.TrimPrefix(tok, "dst=")
			case origDPort == 0 && strings.HasPrefix(tok, "dport="):
				if p, err := strconv.ParseUint(strings.TrimPrefix(tok, "dport="), 10, 32); err == nil {
					origDPort = uint32(p)
				}
			}
			if origSrc != "" && origDst != "" && origDPort > 0 && state != "" {
				break
			}
		}
		if origSrc == "" || origDst == "" || origDPort == 0 {
			continue
		}
		// Only record outbound traffic originating from this host when localIPs are known.
		if len(localIPs) > 0 && !localIPs[origSrc] {
			continue
		}
		// Skip loopback and high ephemeral destination ports (keep DB2 50000 & gRPC 50051).
		if parsed := net.ParseIP(origDst); parsed == nil || parsed.IsLoopback() || parsed.IsUnspecified() {
			continue
		}
		if origDPort >= 32768 && origDPort != 50000 && origDPort != 50051 {
			continue
		}
		key := origDst + ":" + strconv.FormatUint(uint64(origDPort), 10)
		if seen[key] {
			continue
		}
		seen[key] = true
		if state == "" {
			state = "CONNTRACK"
		}
		out = append(out, model.OutboundConnection{
			RemoteIP:   origDst,
			RemotePort: origDPort,
			Protocol:   InferServiceProtocol(origDPort),
			State:      "CONNTRACK:" + state,
		})
	}
	return out
}
