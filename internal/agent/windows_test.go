package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestParseWindowsHostInfo(t *testing.T) {
	cases := []struct {
		osName, osVer   string
		wantDistro      string
		wantVersionPart string
	}{
		{"Microsoft Windows Server 2016 Standard", "10.0.14393", "windows-server", "2016"},
		{"Microsoft Windows Server 2012 R2 Datacenter", "6.3.9600", "windows-server", "2012 R2"},
		{"Microsoft Windows Server 2022 Standard", "10.0.20348", "windows-server", "2022"},
		{"Microsoft Windows 11 Enterprise", "10.0.22631", "windows", "10.0.22631"},
	}

	for _, tc := range cases {
		info := model.HostInfo{OS: "windows", OSName: tc.osName, OSVersion: tc.osVer}
		parseWindowsHostInfo(&info)
		if info.OSDistro != tc.wantDistro {
			t.Errorf("%q: got distro=%q want %q", tc.osName, info.OSDistro, tc.wantDistro)
		}
		if info.OSVersion != tc.wantVersionPart {
			t.Errorf("%q: got version=%q want %q", tc.osName, info.OSVersion, tc.wantVersionPart)
		}
	}
}

func TestIISApplicationHostConfigAndWorkerInspection(t *testing.T) {
	tmp := t.TempDir()
	siteDir := filepath.Join(tmp, "inetpub", "orders-legacy")
	coreDir := filepath.Join(tmp, "inetpub", "checkout-core")
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(coreDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Legacy ASP.NET Framework 4.6.1 web.config + packages.config
	_ = os.WriteFile(filepath.Join(siteDir, "web.config"), []byte(`<?xml version="1.0"?>
<configuration>
  <system.web>
    <compilation targetFramework="4.6.1" />
    <httpRuntime targetFramework="4.6.1" />
  </system.web>
</configuration>`), 0o600)
	_ = os.WriteFile(filepath.Join(siteDir, "packages.config"), []byte(`<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="12.0.3" targetFramework="net461" />
  <package id="System.Text.Encodings.Web" version="4.5.0" targetFramework="net461" />
</packages>`), 0o600)

	// Modern ASP.NET Core 8.0 hosted in IIS + *.runtimeconfig.json + *.deps.json
	_ = os.WriteFile(filepath.Join(coreDir, "CheckoutApi.runtimeconfig.json"), []byte(`{
  "runtimeOptions": {
    "tfm": "net8.0",
    "framework": { "name": "Microsoft.AspNetCore.App", "version": "8.0.11" }
  }
}`), 0o600)
	_ = os.WriteFile(filepath.Join(coreDir, "CheckoutApi.deps.json"), []byte(`{
  "libraries": {
    "CheckoutApi/1.0.0": { "type": "project" },
    "Serilog.AspNetCore/8.0.1": { "type": "package" },
    "Azure.Identity/1.10.4": { "type": "package" }
  }
}`), 0o600)

	appHostXML := `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="OrdersLegacyPool" managedRuntimeVersion="v4.0" />
      <add name="CheckoutCorePool" managedRuntimeVersion="" />
    </applicationPools>
    <sites>
      <site name="OrdersLegacySite" id="2">
        <application path="/" applicationPool="OrdersLegacyPool">
          <virtualDirectory path="/" physicalPath="` + siteDir + `" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:8080:" />
          <binding protocol="https" bindingInformation="*:8443:orders.corp.internal" />
        </bindings>
      </site>
      <site name="CheckoutCoreSite" id="3">
        <application path="/" applicationPool="CheckoutCorePool">
          <virtualDirectory path="/" physicalPath="` + coreDir + `" />
        </application>
        <bindings>
          <binding protocol="https" bindingInformation="*:443:checkout.corp.internal" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
</configuration>`

	cfgPath := filepath.Join(tmp, "applicationHost.config")
	_ = os.WriteFile(cfgPath, []byte(appHostXML), 0o600)

	crawler := NewProcessCrawler(DefaultConfig())

	// 1. Inspect legacy w3wp.exe running .NET Framework 4.6.1
	piLegacy := &model.ProcessInfo{PID: 4012, Name: "w3wp.exe", Exe: `C:\Windows\System32\inetsrv\w3wp.exe`}
	crawler.inspectIISWorker(piLegacy, []string{"w3wp.exe", "-ap", "OrdersLegacyPool", "-v", "v4.0"}, cfgPath)

	if piLegacy.Runtime != "dotnet-framework" || piLegacy.RuntimeVersion != "4.6.1" {
		t.Fatalf("expected dotnet-framework 4.6.1, got %s %s", piLegacy.Runtime, piLegacy.RuntimeVersion)
	}
	if piLegacy.ServedDir != siteDir {
		t.Fatalf("expected ServedDir=%q, got %q", siteDir, piLegacy.ServedDir)
	}
	if len(piLegacy.ListeningPorts) != 2 {
		t.Fatalf("expected 2 IIS binding ports (8080, 8443), got %v", piLegacy.ListeningPorts)
	}

	// 2. Inspect ASP.NET Core 8.0 hosted inside IIS w3wp.exe
	piCore := &model.ProcessInfo{PID: 4099, Name: "w3wp.exe", Exe: `C:\Windows\System32\inetsrv\w3wp.exe`}
	crawler.inspectIISWorker(piCore, []string{"w3wp.exe", "-ap", "CheckoutCorePool"}, cfgPath)

	if piCore.Runtime != "dotnet" || piCore.RuntimeVersion != "8.0.11" {
		t.Fatalf("expected dotnet 8.0.11, got %s %s", piCore.Runtime, piCore.RuntimeVersion)
	}
	if piCore.ServedDir != coreDir {
		t.Fatalf("expected ServedDir=%q, got %q", coreDir, piCore.ServedDir)
	}

	// 3. Verify NuGet SBOM extraction for both packages.config & *.deps.json
	legacyDeps := extractNuGetDeps(siteDir, siteDir)
	if len(legacyDeps) != 2 {
		t.Fatalf("expected 2 NuGet deps from packages.config, got %d: %+v", len(legacyDeps), legacyDeps)
	}
	foundEncodings := false
	for _, c := range legacyDeps {
		if c.PURL == "pkg:nuget/System.Text.Encodings.Web@4.5.0" && c.GetProperty("karon:ecosystem") == "NuGet" {
			foundEncodings = true
		}
	}
	if !foundEncodings {
		t.Fatalf("expected pkg:nuget/System.Text.Encodings.Web@4.5.0 in %+v", legacyDeps)
	}

	coreDeps := extractNuGetDeps(coreDir, coreDir)
	if len(coreDeps) != 2 {
		t.Fatalf("expected 2 NuGet package deps from *.deps.json (excluding type=project), got %d: %+v", len(coreDeps), coreDeps)
	}

	// 4. Verify NuGet packages.lock.json extraction
	lockDir := t.TempDir()
	lockJSON := `{
		"version": 1,
		"dependencies": {
			"net8.0": {
				"Newtonsoft.Json": { "type": "Direct", "resolved": "12.0.1" },
				"LocalProject": { "type": "Project", "resolved": "1.0.0" }
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(lockDir, "packages.lock.json"), []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	lockDeps := extractNuGetDeps(lockDir, lockDir)
	if len(lockDeps) != 1 || lockDeps[0].PURL != "pkg:nuget/Newtonsoft.Json@12.0.1" {
		t.Fatalf("unexpected packages.lock.json deps: %+v", lockDeps)
	}

	// 5. Verify cross-platform cloud DMI / Windows BIOS classification
	if got := classifyDMIPlatform("SystemManufacturer REG_SZ Amazon EC2"); got != "aws" {
		t.Fatalf("expected aws for EC2 Windows BIOS, got %q", got)
	}
	if got := classifyDMIPlatform("SystemManufacturer REG_SZ Google\nSystemProductName REG_SZ Google Compute Engine"); got != "gcp" {
		t.Fatalf("expected gcp for GCE Windows BIOS, got %q", got)
	}
	if got := classifyDMIPlatform("SystemManufacturer REG_SZ Microsoft Corporation\nSystemProductName REG_SZ Virtual Machine"); got != "azure" {
		t.Fatalf("expected azure for Azure Windows BIOS, got %q", got)
	}
}
