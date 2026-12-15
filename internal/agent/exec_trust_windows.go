//go:build windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var trustedWindowsExecPrefixes = []string{
	`c:\program files\`,
	`c:\program files (x86)\`,
	`c:\windows\system32\`,
	`c:\windows\syswow64\`,
	`c:\windows\microsoft.net\`,
}

// isTrustedExecutable restricts Windows version-probe execution to regular binaries inside
// protected system directories (never C:\Users\Public, C:\Temp, etc.) to prevent SYSTEM LPE.
func isTrustedExecutable(exe string) (string, string, bool) {
	if exe == "" {
		return "", "", false
	}
	realPath, err := filepath.EvalSymlinks(exe)
	if err != nil {
		realPath = exe
	}
	realPath = filepath.Clean(realPath)
	low := strings.ToLower(realPath)
	trusted := false
	for _, p := range trustedWindowsExecPrefixes {
		if strings.HasPrefix(low, p) {
			trusted = true
			break
		}
	}
	if !trusted {
		return "", "", false
	}
	st, err := os.Stat(realPath)
	if err != nil || !st.Mode().IsRegular() {
		return "", "", false
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", realPath, st.ModTime().UnixNano(), st.Size())
	return realPath, cacheKey, true
}
