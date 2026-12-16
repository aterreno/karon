package agent

import (
	"bufio"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxFrontendFiles       = 150
	maxFrontendBannerBytes = 16 * 1024  // 16 KB header scan per JS/CSS bundle
	maxFrontendHTMLBytes   = 512 * 1024 // 512 KB cap per HTML document
)

type frontendPattern struct {
	pkg string
	re  *regexp.Regexp
}

var (
	// Versioned static asset filenames (e.g. jquery-3.4.1.min.js, bootstrap-4.6.2.min.css, angular-1.8.2.js)
	reFrontendFile = regexp.MustCompile(
		`(?i)^(jquery|bootstrap|angular|angularjs|vue|react|react-dom|lodash|moment|axios|dompurify|chart|d3|handlebars|datatables|backbone|underscore|svelte|alpinejs|htmx)[.\-_]v?(\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.]+)?)(?:[.\-_](?:min|prod|production|umd|esm|global|bundle))*\.(?:js|mjs|css)$`,
	)

	// Inline license / version banners inside JS & CSS bundles
	frontendBannerPatterns = []frontendPattern{
		{pkg: "jquery", re: regexp.MustCompile(`(?i)jQuery(?:\s+JavaScript\s+Library)?\s+v(\d+\.\d+\.\d+)`)},
		{pkg: "bootstrap", re: regexp.MustCompile(`(?i)Bootstrap\s+v(\d+\.\d+\.\d+)`)},
		{pkg: "angular", re: regexp.MustCompile(`(?i)AngularJS\s+v(\d+\.\d+\.\d+)`)},
		{pkg: "vue", re: regexp.MustCompile(`(?i)Vue\.js\s+v(\d+\.\d+\.\d+)`)},
		{pkg: "react", re: regexp.MustCompile(`(?i)(?:React\s+v|react(?:\.production\.min)?\.js\s+v?)(\d+\.\d+\.\d+)`)},
		{pkg: "lodash", re: regexp.MustCompile(`(?i)@license[\s\S]{0,120}?Lodash\s+(\d+\.\d+\.\d+)`)},
		{pkg: "moment", re: regexp.MustCompile(`(?i)moment\.js[\s\S]{0,120}?version\s*[:=]\s*['"]?(\d+\.\d+\.\d+)`)},
		{pkg: "dompurify", re: regexp.MustCompile(`(?i)DOMPurify\s+v?(\d+\.\d+\.\d+)`)},
		{pkg: "chart.js", re: regexp.MustCompile(`(?i)Chart\.js\s+v(\d+\.\d+\.\d+)`)},
		{pkg: "handlebars", re: regexp.MustCompile(`(?i)handlebars\s+v(\d+\.\d+\.\d+)`)},
		{pkg: "datatables.net", re: regexp.MustCompile(`(?i)DataTables\s+(\d+\.\d+\.\d+)`)},
		{pkg: "axios", re: regexp.MustCompile(`(?i)axios\s+v(\d+\.\d+\.\d+)`)},
	}

	// HTML <script src="..."> / <link href="..."> CDN library references
	reCDNJsDelivr = regexp.MustCompile(`(?i)cdn\.jsdelivr\.net/npm/((?:@[a-z0-9_.\-]+/)?[a-z0-9_.\-]+)@(\d+\.\d+(?:\.\d+)?(?:-[a-z0-9.]+)?)`)
	reCDNUnpkg    = regexp.MustCompile(`(?i)unpkg\.com/((?:@[a-z0-9_.\-]+/)?[a-z0-9_.\-]+)@(\d+\.\d+(?:\.\d+)?(?:-[a-z0-9.]+)?)`)
	reCDNCdnjs    = regexp.MustCompile(`(?i)cdnjs\.cloudflare\.com/ajax/libs/([a-z0-9_.\-]+)/(\d+\.\d+(?:\.\d+)?(?:-[a-z0-9.]+)?)`)
	reCDNGoogle   = regexp.MustCompile(`(?i)ajax\.googleapis\.com/ajax/libs/([a-z0-9_.\-]+)/(\d+\.\d+(?:\.\d+)?)`)
	reCDNJQuery   = regexp.MustCompile(`(?i)code\.jquery\.com/jquery-(\d+\.\d+\.\d+)`)

	// Lockfile regexes
	reYarnV1Header = regexp.MustCompile(`^"?(@?[A-Za-z0-9_.\-/]+)@[^":]+`)
	reYarnVersion  = regexp.MustCompile(`^\s+version[:\s]+"?([^"\s]+)"?`)
	rePnpmPkgKey   = regexp.MustCompile(`^\s{2}['"]?/?(@?[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?)[/@](\d+\.\d+\.\d+[^'"(\s:]*)`)

	// Web server root directives
	reNginxRoot     = regexp.MustCompile(`(?m)^\s*root\s+([^;\s]+)\s*;`)
	reApacheDocRoot = regexp.MustCompile(`(?im)^\s*DocumentRoot\s+"?([^"\s]+)"?`)
)

// extractFrontendBundleDeps scans a served web/SPA directory for static frontend JS/CSS libraries
// (versioned filenames, JS/CSS header banners, and HTML CDN <script>/<link> tags) and emits CycloneDX 1.5 npm PURLs.
func extractFrontendBundleDeps(dir string) []model.CycloneDXComponent {
	if !dirExists(dir) {
		return nil
	}

	var comps []model.CycloneDXComponent
	seen := make(map[string]bool)
	addFrontendComp := func(rawPkg, ver, scanner string) {
		pkg := normalizeFrontendPkgName(rawPkg)
		ver = strings.TrimSpace(strings.TrimPrefix(ver, "v"))
		if pkg == "" || ver == "" {
			return
		}
		key := pkg + "@" + ver
		if seen[key] {
			return
		}
		seen[key] = true
		purl := npmPURL(pkg, ver)
		comps = append(comps, model.CycloneDXComponent{
			BOMRef:  purl,
			Type:    "library",
			Name:    pkg,
			Version: ver,
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:source_dir", Value: dir},
				{Name: "karon:scanner", Value: scanner},
			},
		})
	}

	baseDepth := strings.Count(filepath.Clean(dir), string(os.PathSeparator))
	filesScanned := 0
	entriesVisited := 0
	const maxVisitedEntries = 4000

	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		entriesVisited++
		if entriesVisited > maxVisitedEntries {
			return filepath.SkipAll
		}
		if d.IsDir() {
			name := d.Name()
			if p != dir && (name == "node_modules" || name == ".git" || name == "vendor") {
				return filepath.SkipDir
			}
			depth := strings.Count(filepath.Clean(p), string(os.PathSeparator)) - baseDepth
			if depth > 4 {
				return filepath.SkipDir
			}
			return nil
		}
		// Never open FIFOs, sockets, or device nodes inside served directories
		if !d.Type().IsRegular() {
			return nil
		}
		if filesScanned >= maxFrontendFiles {
			return filepath.SkipAll
		}

		ext := strings.ToLower(filepath.Ext(d.Name()))
		switch ext {
		case ".js", ".mjs", ".css":
			filesScanned++
			if m := reFrontendFile.FindStringSubmatch(d.Name()); len(m) == 3 {
				addFrontendComp(m[1], m[2], "native-frontend-file")
			}
			if head, err := readHeadCapped(p, maxFrontendBannerBytes); err == nil && len(head) > 0 {
				text := string(head)
				for _, pat := range frontendBannerPatterns {
					if m := pat.re.FindStringSubmatch(text); len(m) == 2 {
						addFrontendComp(pat.pkg, m[1], "native-frontend-banner")
					}
				}
			}
		case ".html", ".htm":
			filesScanned++
			if data, err := readHeadCapped(p, maxFrontendHTMLBytes); err == nil && len(data) > 0 {
				text := string(data)
				for _, m := range reCDNJsDelivr.FindAllStringSubmatch(text, -1) {
					addFrontendComp(m[1], m[2], "native-frontend-cdn")
				}
				for _, m := range reCDNUnpkg.FindAllStringSubmatch(text, -1) {
					addFrontendComp(m[1], m[2], "native-frontend-cdn")
				}
				for _, m := range reCDNCdnjs.FindAllStringSubmatch(text, -1) {
					addFrontendComp(m[1], m[2], "native-frontend-cdn")
				}
				for _, m := range reCDNGoogle.FindAllStringSubmatch(text, -1) {
					addFrontendComp(m[1], m[2], "native-frontend-cdn")
				}
				for _, m := range reCDNJQuery.FindAllStringSubmatch(text, -1) {
					addFrontendComp("jquery", m[1], "native-frontend-cdn")
				}
			}
		}
		return nil
	})

	return comps
}

func normalizeFrontendPkgName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "angularjs", "angular.js":
		return "angular"
	case "lodash.js":
		return "lodash"
	case "moment.js":
		return "moment"
	case "chart", "chartjs":
		return "chart.js"
	case "datatables":
		return "datatables.net"
	case "twitter-bootstrap":
		return "bootstrap"
	default:
		return s
	}
}

func readHeadCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// parseYarnLock parses yarn.lock (v1 Classic & v2+ Berry) into CycloneDX npm components.
func parseYarnLock(path, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(path, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	seen := make(map[string]bool)
	var curPkg string

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			curPkg = ""
			if m := reYarnV1Header.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
				curPkg = m[1]
			}
			continue
		}
		if curPkg != "" {
			if m := reYarnVersion.FindStringSubmatch(line); len(m) == 2 {
				ver := strings.TrimSpace(m[1])
				key := curPkg + "@" + ver
				if ver != "" && !seen[key] {
					seen[key] = true
					purl := npmPURL(curPkg, ver)
					comps = append(comps, model.CycloneDXComponent{
						BOMRef:  purl,
						Type:    "library",
						Name:    curPkg,
						Version: ver,
						PURL:    purl,
						Properties: []model.CycloneDXProperty{
							{Name: "karon:ecosystem", Value: "npm"},
							{Name: "karon:source_dir", Value: sourceDir},
							{Name: "karon:scanner", Value: "native-yarn"},
						},
					})
				}
				curPkg = ""
			}
		}
	}
	return comps
}

// parsePnpmLock parses pnpm-lock.yaml (v6 & v9) packages section into CycloneDX npm components.
func parsePnpmLock(path, sourceDir string) []model.CycloneDXComponent {
	data, err := readFileCapped(path, maxManifestReadBytes)
	if err != nil {
		return nil
	}
	var comps []model.CycloneDXComponent
	seen := make(map[string]bool)
	inPackages := false

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inPackages = strings.HasPrefix(strings.TrimSpace(line), "packages:")
			continue
		}
		if !inPackages {
			continue
		}
		if m := rePnpmPkgKey.FindStringSubmatch(line); len(m) == 3 {
			pkg, ver := m[1], m[2]
			if idx := strings.Index(ver, "_"); idx > 0 {
				ver = ver[:idx]
			}
			key := pkg + "@" + ver
			if !seen[key] {
				seen[key] = true
				purl := npmPURL(pkg, ver)
				comps = append(comps, model.CycloneDXComponent{
					BOMRef:  purl,
					Type:    "library",
					Name:    pkg,
					Version: ver,
					PURL:    purl,
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: sourceDir},
						{Name: "karon:scanner", Value: "native-pnpm"},
					},
				})
			}
		}
	}
	return comps
}

func isAbsAnyOS(dir string) bool {
	if filepath.IsAbs(dir) || strings.HasPrefix(dir, "/") {
		return true
	}
	return len(dir) >= 3 && ((dir[0] >= 'A' && dir[0] <= 'Z') || (dir[0] >= 'a' && dir[0] <= 'z')) && dir[1] == ':' && (dir[2] == '\\' || dir[2] == '/')
}

// parseNginxRootFromConfig extracts the first served `root <dir>;` directory from nginx config text.
func parseNginxRootFromConfig(content string) string {
	for _, m := range reNginxRoot.FindAllStringSubmatch(content, -1) {
		dir := strings.Trim(strings.TrimSpace(m[1]), `"'`)
		if dir != "" && isAbsAnyOS(dir) {
			return dir
		}
	}
	return ""
}

// parseApacheDocRootFromConfig extracts the first `DocumentRoot <dir>` directory from Apache httpd config text.
func parseApacheDocRootFromConfig(content string) string {
	for _, m := range reApacheDocRoot.FindAllStringSubmatch(content, -1) {
		dir := strings.Trim(strings.TrimSpace(m[1]), `"'`)
		if dir != "" && isAbsAnyOS(dir) {
			return dir
		}
	}
	return ""
}

// detectWebServerRoot inspects standard Nginx or Apache config paths (or -c <conf> flag) to discover the served static frontend directory.
func detectWebServerRoot(kind string, args []string) string {
	var confFiles []string
	for i := 1; i < len(args)-1; i++ {
		if args[i] == "-c" || args[i] == "-f" {
			confFiles = append(confFiles, args[i+1])
		}
	}

	switch kind {
	case "nginx":
		confFiles = append(confFiles, "/etc/nginx/nginx.conf")
		for _, glob := range []string{"/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"} {
			if matches, err := filepath.Glob(glob); err == nil {
				confFiles = append(confFiles, matches...)
			}
		}
		for _, cf := range confFiles {
			if data, err := readHeadCapped(cf, 256*1024); err == nil {
				if root := parseNginxRootFromConfig(string(data)); root != "" && dirExists(root) {
					return root
				}
			}
		}
		for _, fallback := range []string{"/usr/share/nginx/html", "/var/www/html"} {
			if dirExists(fallback) {
				return fallback
			}
		}
	case "apache":
		confFiles = append(confFiles, "/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf")
		for _, glob := range []string{"/etc/apache2/sites-enabled/*.conf", "/etc/httpd/conf.d/*.conf"} {
			if matches, err := filepath.Glob(glob); err == nil {
				confFiles = append(confFiles, matches...)
			}
		}
		for _, cf := range confFiles {
			if data, err := readHeadCapped(cf, 256*1024); err == nil {
				if root := parseApacheDocRootFromConfig(string(data)); root != "" && dirExists(root) {
					return root
				}
			}
		}
		for _, fallback := range []string{"/var/www/html", "/srv/www/htdocs"} {
			if dirExists(fallback) {
				return fallback
			}
		}
	}
	return ""
}
