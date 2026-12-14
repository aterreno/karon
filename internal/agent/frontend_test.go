package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFrontendBundleCDNAndLockfileExtractors(t *testing.T) {
	tmp := t.TempDir()

	// 1. Static SPA directory with versioned asset, minified banner, and CDN HTML tags
	assetsDir := filepath.Join(tmp, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "jquery-3.4.1.min.js"), []byte("/*! jQuery v3.4.1 | (c) JS Foundation */"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "vendor.bundle.js"), []byte("/*! Bootstrap v4.6.0 (https://getbootstrap.com/) */\n/*! AngularJS v1.8.2 */\n/*! DOMPurify 2.3.8 */"), 0o644); err != nil {
		t.Fatal(err)
	}
	html := `<!doctype html><html><head>
		<script src="https://cdn.jsdelivr.net/npm/vue@2.7.14/dist/vue.min.js"></script>
		<script src="https://unpkg.com/@tanstack/react-query@4.36.1/build/umd/index.production.js"></script>
		<script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.20/lodash.min.js"></script>
		<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
	</head><body></body></html>`
	if err := os.WriteFile(filepath.Join(tmp, "index.html"), []byte(html), 0o644); err != nil {
		t.Fatal(err)
	}

	comps := extractFrontendBundleDeps(tmp)
	found := map[string]bool{}
	for _, c := range comps {
		found[c.PURL] = true
	}

	for _, want := range []string{
		"pkg:npm/jquery@3.4.1",
		"pkg:npm/jquery@1.12.4",
		"pkg:npm/bootstrap@4.6.0",
		"pkg:npm/angular@1.8.2",
		"pkg:npm/dompurify@2.3.8",
		"pkg:npm/vue@2.7.14",
		"pkg:npm/%40tanstack/react-query@4.36.1",
		"pkg:npm/lodash@4.17.20",
	} {
		if !found[want] {
			t.Errorf("missing expected frontend PURL %q; got %v", want, found)
		}
	}

	// 2. yarn.lock parser
	yarnPath := filepath.Join(tmp, "yarn.lock")
	yarnContent := `# yarn lockfile v1
"react@^18.2.0":
  version "18.2.0"
  resolved "https://registry.yarnpkg.com/react/-/react-18.2.0.tgz"

"@angular/core@^17.3.0":
  version "17.3.12"
`
	if err := os.WriteFile(yarnPath, []byte(yarnContent), 0o644); err != nil {
		t.Fatal(err)
	}
	yarnComps := parseYarnLock(yarnPath, tmp)
	yarnFound := map[string]bool{}
	for _, c := range yarnComps {
		yarnFound[c.PURL] = true
	}
	if !yarnFound["pkg:npm/react@18.2.0"] || !yarnFound["pkg:npm/%40angular/core@17.3.12"] {
		t.Errorf("unexpected yarn.lock PURLs: %v", yarnFound)
	}

	// 3. pnpm-lock.yaml parser
	pnpmPath := filepath.Join(tmp, "pnpm-lock.yaml")
	pnpmContent := `lockfileVersion: '9.0'
packages:
  react-dom@18.3.1:
    resolution: {integrity: sha512-abc}
  '@vue/runtime-core@3.4.21':
    resolution: {integrity: sha512-def}
`
	if err := os.WriteFile(pnpmPath, []byte(pnpmContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pnpmComps := parsePnpmLock(pnpmPath, tmp)
	pnpmFound := map[string]bool{}
	for _, c := range pnpmComps {
		pnpmFound[c.PURL] = true
	}
	if !pnpmFound["pkg:npm/react-dom@18.3.1"] || !pnpmFound["pkg:npm/%40vue/runtime-core@3.4.21"] {
		t.Errorf("unexpected pnpm-lock.yaml PURLs: %v", pnpmFound)
	}

	// 4. Nginx & Apache root config parsing
	nginxConf := `server {
		listen 80;
		root /var/www/partner-portal/dist;
		index index.html;
	}`
	if got := parseNginxRootFromConfig(nginxConf); got != "/var/www/partner-portal/dist" {
		t.Errorf("parseNginxRootFromConfig = %q", got)
	}
	apacheConf := `<VirtualHost *:80>
		DocumentRoot "/srv/www/storefront-spa"
	</VirtualHost>`
	if got := parseApacheDocRootFromConfig(apacheConf); got != "/srv/www/storefront-spa" {
		t.Errorf("parseApacheDocRootFromConfig = %q", got)
	}
}
