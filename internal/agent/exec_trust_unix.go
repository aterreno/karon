//go:build !windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var trustedUnixExecPrefixes = []string{
	"/usr/bin/",
	"/bin/",
	"/usr/sbin/",
	"/sbin/",
	"/usr/local/bin/",
	"/usr/local/sbin/",
	"/usr/lib/",
	"/usr/lib64/",
	"/usr/libexec/",
	"/usr/java",
	"/usr/opt/",
	"/opt/homebrew/",
	"/opt/freeware/",
	"/opt/java/",
	"/opt/dotnet/",
	"/Library/",
	"/System/",
	"/nix/store/",
}

// isTrustedExecutable verifies that exe is a regular, non-world-writable binary
// inside an immutable system prefix owned by root (or the current unprivileged user).
// It explicitly rejects /proc/<pid>/exe and user-writable paths like /tmp to prevent
// local privilege escalation / container escape when karon-agent runs as root or in hostPID DaemonSets.
func isTrustedExecutable(exe string) (string, string, bool) {
	if exe == "" || strings.HasPrefix(exe, "/proc/") {
		return "", "", false
	}
	realPath, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", "", false
	}
	realPath = filepath.Clean(realPath)
	if strings.HasPrefix(realPath, "/proc/") {
		return "", "", false
	}
	trustedPrefix := false
	for _, p := range trustedUnixExecPrefixes {
		if strings.HasPrefix(realPath, p) {
			trustedPrefix = true
			break
		}
	}
	if !trustedPrefix {
		return "", "", false
	}
	st, err := os.Stat(realPath)
	if err != nil || !st.Mode().IsRegular() {
		return "", "", false
	}
	// Never execute world-writable binaries or setuid/setgid executables
	if st.Mode().Perm()&0o002 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return "", "", false
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		euid := os.Geteuid()
		if euid == 0 {
			// Running as root: ONLY execute root-owned binaries (never another user's binary!)
			if sys.Uid != 0 {
				return "", "", false
			}
		} else {
			if sys.Uid != 0 && int(sys.Uid) != euid {
				return "", "", false
			}
		}
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", realPath, st.ModTime().UnixNano(), st.Size())
	return realPath, cacheKey, true
}
