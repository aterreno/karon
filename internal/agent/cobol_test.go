package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestClassifyCobolLibraryAndProcMaps(t *testing.T) {
	cases := []struct {
		lib     string
		wantOK  bool
		wantFW  string
	}{
		{"libcob.so.4", true, "GnuCOBOL"},
		{"/usr/lib/s390x-linux-gnu/libcob.so.4.1.0", true, "GnuCOBOL"},
		{"libcobrts64.so", true, "Micro Focus Visual COBOL"},
		{"libcobcrtn64.so", true, "Micro Focus Visual COBOL"},
		{"libcob2_64r.so", true, "IBM COBOL for Linux"},
		{"libc.so.6", false, ""},
		{"libssl.so.3", false, ""},
	}
	for _, tc := range cases {
		fw, ok := classifyCobolLibrary(tc.lib)
		if ok != tc.wantOK || fw != tc.wantFW {
			t.Errorf("classifyCobolLibrary(%q) = (%q, %v), want (%q, %v)", tc.lib, fw, ok, tc.wantFW, tc.wantOK)
		}
	}

	mapsSample := `2aa00000000-2aa00004000 r-xp 00000000 fe:01 12345 /opt/zlinux-ledger-cobol/ledger-daemon
3ff9a200000-3ff9a258000 r-xp 00000000 fe:01 67890 /usr/lib/s390x-linux-gnu/libcob.so.4.1.0
3ff9a400000-3ff9a590000 r-xp 00000000 fe:01 11111 /usr/lib/s390x-linux-gnu/libc.so.6
`
	det := inspectProcMapsForCobol(mapsSample)
	if !det.matched {
		t.Fatalf("expected inspectProcMapsForCobol to match libcob.so.4.1.0")
	}
	if det.framework != "GnuCOBOL" {
		t.Errorf("framework = %q, want GnuCOBOL", det.framework)
	}
	if det.libVer != "4.1.0" {
		t.Errorf("libVer = %q, want 4.1.0", det.libVer)
	}
}

func TestInspectCobolRunnersAndCompiledBinary(t *testing.T) {
	tmp := t.TempDir()
	gntFile := filepath.Join(tmp, "PAYROLL.gnt")
	if err := os.WriteFile(gntFile, []byte("mock-gnt"), 0o644); err != nil {
		t.Fatal(err)
	}

	crawler := NewProcessCrawler(DefaultConfig())

	// Micro Focus cobrun runner
	pi := crawler.classifyProcess(2001, "cobrun", "/opt/microfocus/bin/cobrun", []string{"cobrun", gntFile}, "cobrun "+gntFile, tmp)
	if pi == nil {
		t.Fatalf("expected cobrun process to be classified")
	}
	if pi.Runtime != "cobol" || pi.Framework != "Micro Focus Visual COBOL" {
		t.Errorf("got runtime=%q framework=%q, want cobol / Micro Focus Visual COBOL", pi.Runtime, pi.Framework)
	}
	if pi.ServedDir != tmp || pi.Entrypoint != "PAYROLL.gnt" {
		t.Errorf("got served_dir=%q entrypoint=%q, want %q / PAYROLL.gnt", pi.ServedDir, pi.Entrypoint, tmp)
	}

	// Compiled GnuCOBOL ELF binary
	compiled := &model.ProcessInfo{
		PID:  2002,
		Name: "ledger-daemon",
		Exe:  filepath.Join(tmp, "ledger-daemon"),
		Cwd:  tmp,
	}
	crawler.inspectCompiledCobol(compiled, &cobolDetectResult{
		matched:   true,
		framework: "GnuCOBOL",
		libName:   "libcob.so.4",
		libVer:    "4.1.0",
	})
	if compiled.Runtime != "cobol" || compiled.Framework != "GnuCOBOL" {
		t.Errorf("got runtime=%q framework=%q, want cobol / GnuCOBOL", compiled.Runtime, compiled.Framework)
	}
	if compiled.ServedDir != tmp || compiled.Entrypoint != "ledger-daemon" {
		t.Errorf("got served_dir=%q entrypoint=%q", compiled.ServedDir, compiled.Entrypoint)
	}
	if compiled.RuntimeVersion == "" {
		t.Errorf("expected non-empty RuntimeVersion for compiled COBOL")
	}
}
