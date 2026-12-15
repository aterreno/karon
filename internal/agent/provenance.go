package agent

import (
	"archive/zip"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/aterreno/karon/internal/model"
)

// DetectProcessProvenance passively extracts Git repository URL, commit SHA, and container image
// metadata from compiled binaries, JAR manifests, served project files, or .git metadata —
// always stripping embedded URL credentials so no tokens ever leave the host.
func DetectProcessProvenance(pi *model.ProcessInfo, goBI *buildinfo.BuildInfo, envs []string) {
	if pi == nil {
		return
	}

	// 1. Go compiled binary debug/buildinfo (vcs.revision + main module path)
	if goBI != nil {
		if pi.GitRepo == "" && goBI.Main.Path != "" && looksLikeRepoHost(goBI.Main.Path) {
			pi.GitRepo = "https://" + goBI.Main.Path
		}
		for _, s := range goBI.Settings {
			switch s.Key {
			case "vcs.revision":
				if pi.GitCommit == "" {
					pi.GitCommit = shortCommit(s.Value)
				}
			}
		}
	}

	// 2. JVM JAR git.properties & META-INF/MANIFEST.MF
	if (pi.Runtime == "java" || pi.Runtime == "kotlin" || pi.Runtime == "scala") &&
		pi.ServedDir != "" && strings.HasSuffix(strings.ToLower(pi.Entrypoint), ".jar") {
		jarPath := filepath.Join(pi.ServedDir, pi.Entrypoint)
		if repo, commit := readJarProvenance(jarPath); repo != "" || commit != "" {
			if pi.GitRepo == "" && repo != "" {
				pi.GitRepo = SanitizeRepoURL(repo)
			}
			if pi.GitCommit == "" && commit != "" {
				pi.GitCommit = shortCommit(commit)
			}
		}
	}

	// 3. Served directory manifests (package.json, Cargo.toml, pyproject.toml, .git/)
	if pi.ServedDir != "" {
		accessDir := resolveAccessibleDir(pi.PID, pi.ServedDir)
		if accessDir == "" {
			accessDir = pi.ServedDir
		}

		// .git/HEAD and .git/config (common on VM / legacy git-pull deployments)
		if repo, commit := readGitDirProvenance(accessDir); repo != "" || commit != "" {
			if pi.GitRepo == "" && repo != "" {
				pi.GitRepo = SanitizeRepoURL(repo)
			}
			if pi.GitCommit == "" && commit != "" {
				pi.GitCommit = shortCommit(commit)
			}
		}

		// package.json repository
		if pi.GitRepo == "" {
			if repo := readPackageJSONRepo(filepath.Join(accessDir, "package.json")); repo != "" {
				pi.GitRepo = SanitizeRepoURL(repo)
			}
		}

		// Cargo.toml repository
		if pi.GitRepo == "" {
			if repo := readTOMLRepoField(filepath.Join(accessDir, "Cargo.toml"), "repository"); repo != "" {
				pi.GitRepo = SanitizeRepoURL(repo)
			}
		}

		// pyproject.toml Repository / Source URL
		if pi.GitRepo == "" {
			if repo := readTOMLRepoField(filepath.Join(accessDir, "pyproject.toml"), "Repository"); repo != "" {
				pi.GitRepo = SanitizeRepoURL(repo)
			}
		}
	}

	// 4. Process environment variables (container / CI build metadata)
	if len(envs) > 0 {
		applyEnvProvenance(pi, envs)
	}
}

func applyEnvProvenance(pi *model.ProcessInfo, envs []string) {
	for _, entry := range envs {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "GIT_REPO", "GIT_REPOSITORY", "SOURCE_REPO", "OCI_SOURCE":
			if pi.GitRepo == "" {
				pi.GitRepo = SanitizeRepoURL(v)
			}
		case "GIT_COMMIT", "GIT_SHA", "SOURCE_COMMIT", "COMMIT_SHA", "VCS_REF":
			if pi.GitCommit == "" {
				pi.GitCommit = shortCommit(v)
			}
		case "OCI_IMAGE", "CONTAINER_IMAGE", "IMAGE_REF", "APP_IMAGE":
			if pi.ImageRef == "" {
				pi.ImageRef = truncate(v, 256)
			}
		}
	}
}

func readJarProvenance(jarPath string) (repo, commit string) {
	r, err := zip.OpenReader(jarPath)
	if err != nil {
		return "", ""
	}
	defer r.Close()

	for _, f := range r.File {
		low := strings.ToLower(f.Name)
		if strings.HasSuffix(low, "git.properties") || low == "meta-inf/manifest.mf" {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			data, _ := io.ReadAll(io.LimitReader(rc, 128*1024))
			rc.Close()

			scanner := bufio.NewScanner(bytes.NewReader(data))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				var key, val string
				if strings.HasSuffix(low, "git.properties") {
					var ok bool
					key, val, ok = strings.Cut(line, "=")
					if !ok {
						continue
					}
				} else {
					var ok bool
					key, val, ok = strings.Cut(line, ":")
					if !ok {
						continue
					}
				}
				key = strings.ToLower(strings.TrimSpace(key))
				val = strings.TrimSpace(val)
				if val == "" {
					continue
				}
				switch key {
				case "git.remote.origin.url", "scm-url", "implementation-url":
					if repo == "" {
						repo = val
					}
				case "git.commit.id.abbrev", "git.commit.id", "git-commit", "build-revision", "scm-revision":
					if commit == "" {
						commit = val
					}
				}
			}
		}
	}
	return repo, commit
}

func readGitDirProvenance(startDir string) (repo, commit string) {
	gitDir := ""
	dir := startDir
	for i := 0; i < 4 && dir != "" && dir != "/" && dir != "."; i++ {
		candidate := filepath.Join(dir, ".git")
		if dirExists(candidate) {
			gitDir = candidate
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if gitDir == "" {
		return "", ""
	}

	// Read .git/HEAD -> ref or detached commit SHA
	if headBytes, err := readFileCapped(filepath.Join(gitDir, "HEAD"), 4096); err == nil {
		head := strings.TrimSpace(string(headBytes))
		if strings.HasPrefix(head, "ref:") {
			refRel := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
			refClean := filepath.Clean(refRel)
			if !strings.HasPrefix(refClean, "..") && !filepath.IsAbs(refClean) {
				if shaBytes, err := readFileCapped(filepath.Join(gitDir, refClean), 4096); err == nil {
					commit = strings.TrimSpace(string(shaBytes))
				}
			}
		} else if len(head) >= 7 {
			commit = head
		}
	}

	// Read [remote "origin"] url from .git/config
	if cfgBytes, err := readFileCapped(filepath.Join(gitDir, "config"), 64*1024); err == nil {
		inOrigin := false
		scanner := bufio.NewScanner(bytes.NewReader(cfgBytes))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "[") {
				inOrigin = strings.EqualFold(line, `[remote "origin"]`)
				continue
			}
			if inOrigin && strings.HasPrefix(strings.ToLower(line), "url") {
				if _, val, ok := strings.Cut(line, "="); ok {
					repo = strings.TrimSpace(val)
					break
				}
			}
		}
	}

	return repo, commit
}

func readPackageJSONRepo(path string) string {
	data, err := readFileCapped(path, 2<<20)
	if err != nil {
		return ""
	}
	var pkg struct {
		Repository json.RawMessage `json:"repository"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil || len(pkg.Repository) == 0 {
		return ""
	}
	var strRepo string
	if json.Unmarshal(pkg.Repository, &strRepo) == nil && strRepo != "" {
		return strRepo
	}
	var objRepo struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(pkg.Repository, &objRepo) == nil {
		return objRepo.URL
	}
	return ""
}

func readTOMLRepoField(path, fieldName string) string {
	data, err := readFileCapped(path, 1<<20)
	if err != nil {
		return ""
	}
	target := strings.ToLower(fieldName)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(k)) == target {
			return parseTOMLStringVal(line)
		}
	}
	return ""
}

// SanitizeRepoURL normalizes git+https / ssh URLs and strips any embedded username/password/token.
func SanitizeRepoURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "git+")
	s = strings.TrimSuffix(s, ".git")

	// Shorthand "github:owner/repo"
	if strings.HasPrefix(s, "github:") {
		return "https://github.com/" + strings.TrimPrefix(s, "github:")
	}
	// SCP-style [user[:pass]@]host:org/repo (strip any embedded token/password before @)
	if !strings.Contains(s, "://") && strings.Contains(s, "@") {
		if _, afterAt, ok := strings.Cut(s, "@"); ok {
			if host, path, ok2 := strings.Cut(afterAt, ":"); ok2 && host != "" {
				path = strings.Split(path, "?")[0]
				path = strings.Split(path, "#")[0]
				return "https://" + host + "/" + strings.TrimPrefix(strings.TrimSuffix(path, ".git"), "/")
			}
		}
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.User = nil     // never leak PATs or passwords!
		u.RawQuery = ""  // never leak ?access_token=... or SAS tokens!
		u.Fragment = ""
		if u.Scheme == "ssh" || u.Scheme == "git" {
			u.Scheme = "https"
		}
		return strings.TrimSuffix(u.String(), ".git")
	}
	return truncate(RedactCmdline(s), 256)
}

func looksLikeRepoHost(modPath string) bool {
	low := strings.ToLower(modPath)
	return strings.HasPrefix(low, "github.com/") ||
		strings.HasPrefix(low, "gitlab.com/") ||
		strings.HasPrefix(low, "bitbucket.org/") ||
		strings.HasPrefix(low, "dev.azure.com/")
}

func shortCommit(sha string) string {
	sha = strings.TrimSpace(sha)
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
