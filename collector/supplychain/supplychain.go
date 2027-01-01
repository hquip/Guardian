package supplychain

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	Part            = "供应链依赖投毒"
	maxDepth        = 5
	maxEntries      = 100000
	maxArtifactSize = 8 << 20
)

type audit struct {
	src                  model.SourceScope
	items                []model.PersistenceItem
	seen                 map[artifactSource]bool
	requirementIncludes  int
	reportedIncludeLimit bool
}

// CollectSupplyChain performs local, read-only inspection; it never runs package managers or scripts.
func CollectSupplyChain() []model.PersistenceItem {
	a := newAudit()
	var roots, homes []string
	var homeParents []string
	if runtime.GOOS == "windows" {
		if drive := os.Getenv("SystemDrive"); drive != "" {
			homeParents = append(homeParents, drive+`\Users`)
			roots = append(roots, drive+`\app`, drive+`\workspace`)
		}
		roots = append(roots, envPath("LOCALAPPDATA", "Programs/Python"), envPath("APPDATA", "Python"),
			envPath("ProgramFiles", "Python"), envPath("ProgramFiles", "Apache/Maven"))
		a.inspect(envPath("APPDATA", "pip/pip.ini"), pipConfig)
		a.inspect(envPath("ProgramData", "pip/pip.ini"), pipConfig)
		a.inspect(envPath("ProgramFiles", "nodejs/node_modules/npm/npmrc"), npmConfig)
	} else {
		homes = append(homes, "/root")
		homeParents = append(homeParents, "/home", "/Users")
		roots = append(roots, "/srv", "/opt", "/var/www", "/app", "/workspace")
		a.inspect("/etc/npmrc", npmConfig)
		a.inspect("/etc/pip.conf", pipConfig)
		a.inspect("/etc/xdg/pip/pip.conf", pipConfig)
		a.inspect("/etc/maven/settings.xml", mavenSettings)
		a.inspect("/usr/share/maven/conf/settings.xml", mavenSettings)
		roots = append(roots, "/Library/Frameworks/Python.framework/Versions")
		for _, base := range []string{"/usr/lib", "/usr/local/lib", "/opt/homebrew/lib", "/Library/Python"} {
			roots = append(roots, a.pythonRoots(base)...)
		}
	}
	for _, parent := range homeParents {
		homes = append(homes, a.childDirs(parent, func(name string) bool { return !strings.HasPrefix(name, ".") })...)
	}
	if home, err := os.UserHomeDir(); err == nil {
		homes = append(homes, home)
	}
	for _, home := range homes {
		a.inspect(filepath.Join(home, ".npmrc"), npmConfig)
		a.inspect(filepath.Join(home, ".pip", "pip.conf"), pipConfig)
		a.inspect(filepath.Join(home, ".config", "pip", "pip.conf"), pipConfig)
		a.inspect(filepath.Join(home, "pip", "pip.ini"), pipConfig)
		a.inspect(filepath.Join(home, ".m2", "settings.xml"), mavenSettings)
		roots = append(roots, a.pythonRoots(filepath.Join(home, ".local", "lib"))...)
		if runtime.GOOS == "windows" {
			a.inspect(filepath.Join(home, "AppData", "Roaming", "pip", "pip.ini"), pipConfig)
			roots = append(roots, filepath.Join(home, "AppData", "Local", "Programs", "Python"),
				filepath.Join(home, "AppData", "Roaming", "Python"))
		}
	}
	a.inspect(envPath("XDG_CONFIG_HOME", "pip/pip.conf"), pipConfig)
	a.inspect(envPath("MAVEN_HOME", "conf/settings.xml"), mavenSettings)
	a.inspect(envPath("M2_HOME", "conf/settings.xml"), mavenSettings)
	roots = append(roots, os.Getenv("VIRTUAL_ENV"), os.Getenv("CONDA_PREFIX"))
	if cwd, err := os.Getwd(); err == nil {
		roots = append(roots, cwd)
	}
	a.walkRoots(append(roots, homes...))
	return a.items
}

// CollectSupplyChainInRoots inspects only the supplied directories.
func CollectSupplyChainInRoots(roots []string) []model.PersistenceItem {
	a := newAudit()
	a.walkRoots(roots)
	return a.items
}

func newAudit() *audit {
	return &audit{src: shared.SourceFor(model.DimPersistence, Part), seen: make(map[artifactSource]bool)}
}

func envPath(key, relative string) string {
	if dir := os.Getenv(key); dir != "" {
		return filepath.Join(dir, filepath.FromSlash(relative))
	}
	return ""
}

func excludedPath(path string) bool {
	path = strings.ReplaceAll(path, `\`, "/")
	if runtime.GOOS == "windows" {
		return strings.HasPrefix(path, "//")
	}
	for _, dir := range []string{"/proc", "/sys", "/dev", "/run", "/snap"} {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			return true
		}
	}
	return false
}

func (a *audit) fileError(path string, err error) {
	if !a.src.RecordFileErr(path, err, "无法读取供应链来源") {
		a.src.Unavailable(path, "无法读取供应链来源")
	}
}

func (a *audit) childDirs(path string, match func(string) bool) []string {
	if shared.ScanAborted() || excludedPath(path) {
		return nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		a.fileError(path, err)
	}
	var dirs []string
	for _, entry := range entries {
		if shared.ScanAborted() {
			break
		}
		if entry.IsDir() && match(entry.Name()) {
			dirs = append(dirs, filepath.Join(path, entry.Name()))
		}
	}
	return dirs
}

var pythonVersion = regexp.MustCompile(`^(?:python[0-9]+(?:\.[0-9]+)?|[0-9]+\.[0-9]+)$`)

func (a *audit) pythonRoots(base string) []string {
	var roots []string
	for _, dir := range a.childDirs(base, pythonVersion.MatchString) {
		roots = append(roots, filepath.Join(dir, "site-packages"), filepath.Join(dir, "dist-packages"))
	}
	return roots
}

func (a *audit) walkRoots(roots []string) {
	seen := make(map[string]bool)
	remaining := maxEntries
	for _, root := range roots {
		if shared.ScanAborted() || remaining == 0 {
			break
		}
		if root == "" {
			continue
		}
		path, err := filepath.Abs(root)
		if err != nil {
			a.fileError(root, err)
			continue
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		if excludedPath(path) || filepath.Dir(path) == path {
			a.src.Unavailable(path, "不扫描系统根目录、设备或网络路径")
			continue
		}
		before := len(a.items)
		limited := false
		a.walk(path, path, 0, &remaining, &limited)
		if limited {
			a.src.HitLimit(path, len(a.items)-before, "达到供应链目录深度或条目扫描上限")
		}
	}
}

type artifactKind int

const (
	unknown artifactKind = iota
	npmManifest
	npmScript
	npmJSONLock
	yarnLock
	pnpmLock
	npmConfig
	pythonPTH
	pythonStartup
	pythonBuild
	pipConfig
	requirements
	mavenPOM
	mavenSettings
	mavenJVM
)

func classify(path string) artifactKind {
	dir, name := filepath.Dir(path), strings.ToLower(filepath.Base(path))
	parent := strings.ToLower(filepath.Base(dir))
	switch name {
	case "package.json":
		return npmManifest
	case "package-lock.json", "npm-shrinkwrap.json":
		return npmJSONLock
	case "yarn.lock":
		return yarnLock
	case "pnpm-lock.yaml":
		return pnpmLock
	case ".npmrc":
		return npmConfig
	case "sitecustomize.py", "usercustomize.py":
		return pythonStartup
	case "setup.py", "pyproject.toml":
		return pythonBuild
	case "pip.conf", "pip.ini":
		return pipConfig
	case "pom.xml":
		return mavenPOM
	case "settings.xml":
		if parent == ".m2" || parent == ".mvn" || parent == "maven" ||
			parent == "conf" && strings.Contains(strings.ToLower(filepath.Base(filepath.Dir(dir))), "maven") {
			return mavenSettings
		}
	case "jvm.config":
		if parent == ".mvn" {
			return mavenJVM
		}
	}
	if strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") {
		return requirements
	}
	if strings.HasSuffix(name, ".pth") && (parent == "site-packages" || parent == "dist-packages") {
		return pythonPTH
	}
	return unknown
}

func (a *audit) walk(root, path string, depth int, remaining *int, limited *bool) {
	if shared.ScanAborted() {
		return
	}
	if *remaining == 0 {
		*limited = true
		return
	}
	*remaining--
	info, err := os.Lstat(path)
	if err != nil {
		a.fileError(path, err)
		return
	}
	if !info.IsDir() {
		if kind := classify(path); kind != unknown {
			a.inspect(path, kind)
		} else if info.Mode()&fs.ModeSymlink != 0 && (depth == 0 || isPackageDir(info.Name())) {
			a.src.Unavailable(path, "不跟随符号链接目录")
		}
		return
	}
	name := strings.ToLower(info.Name())
	if depth > maxDepth && !isPackageDir(name) {
		*limited = true
		return
	}
	directory, err := os.Open(path)
	if err != nil {
		a.fileError(path, err)
		return
	}
	defer directory.Close()
	for *remaining > 0 && !shared.ScanAborted() {
		entries, err := directory.ReadDir(128)
		for _, entry := range entries {
			if *remaining == 0 || shared.ScanAborted() {
				break
			}
			child := filepath.Join(path, entry.Name())
			if name == "node_modules" && (entry.IsDir() || entry.Type()&fs.ModeSymlink != 0) && !strings.HasPrefix(entry.Name(), ".") {
				*remaining--
				a.nodePackage(root, path, child, strings.HasPrefix(entry.Name(), "@"), remaining, limited)
				continue
			}
			if !entry.IsDir() {
				if kind := classify(child); kind != unknown {
					a.inspect(child, kind)
				} else if isPackageDir(entry.Name()) && entry.Type()&fs.ModeSymlink != 0 {
					a.src.Unavailable(child, "不跟随符号链接目录")
				}
				*remaining--
				continue
			}
			if isPackageDir(name) || excludedPath(child) {
				*remaining--
				continue
			}
			switch strings.ToLower(entry.Name()) {
			case ".git", ".hg", ".svn", ".cache":
				*remaining--
				continue
			}
			a.walk(root, child, depth+1, remaining, limited)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				a.fileError(path, err)
			}
			break
		}
	}
	if *remaining == 0 {
		*limited = true
	}
}

func isPackageDir(name string) bool {
	switch strings.ToLower(name) {
	case "node_modules", "site-packages", "dist-packages":
		return true
	}
	return false
}

func (a *audit) nodePackage(root, modules, path string, scope bool, remaining *int, limited *bool) {
	if shared.ScanAborted() {
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		a.fileError(path, err)
		return
	}
	if !info.IsDir() {
		if scope || info.Mode()&fs.ModeSymlink == 0 {
			a.src.Unavailable(path, "不跟随符号链接包目录")
			return
		}
		var ok bool
		path, ok = a.pnpmPackage(root, modules, path)
		if !ok {
			return
		}
	}
	if !scope {
		a.inspect(filepath.Join(path, "package.json"), npmManifest)
		return
	}
	dir, err := os.Open(path)
	if err != nil {
		a.fileError(path, err)
		return
	}
	defer dir.Close()
	for *remaining > 0 && !shared.ScanAborted() {
		entries, err := dir.ReadDir(128)
		for _, entry := range entries {
			if *remaining == 0 || shared.ScanAborted() {
				break
			}
			*remaining--
			if entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 {
				a.nodePackage(root, modules, filepath.Join(path, entry.Name()), false, remaining, limited)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				a.fileError(path, err)
			}
			break
		}
	}
	if *remaining == 0 {
		*limited = true
	}
}

func (a *audit) pnpmPackage(root, modules, link string) (string, bool) {
	target, err := os.Readlink(link)
	if err != nil {
		a.fileError(link, err)
		return "", false
	}
	if !filepath.IsAbs(target) {
		if target == "" || filepath.VolumeName(target) != "" || os.IsPathSeparator(target[0]) {
			a.src.Unavailable(link, "包链接不是本地 pnpm 存储目录")
			return "", false
		}
		target = filepath.Join(filepath.Dir(link), target)
	}
	if !inPNPMStore(root, modules, target) {
		a.src.Unavailable(link, "包链接不在项目的 pnpm 存储目录内")
		return "", false
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		a.src.Unavailable(link, "pnpm 包链接超出扫描目录")
		return "", false
	}
	// Check each component without following a second link, including the store itself.
	path := root
	for component := range strings.SplitSeq(rel, string(filepath.Separator)) {
		path = filepath.Join(path, component)
		entry, err := os.Lstat(path)
		if err != nil {
			a.fileError(path, err)
			return "", false
		}
		if !entry.IsDir() {
			a.src.Unavailable(link, "pnpm 存储路径包含非目录或符号链接")
			return "", false
		}
	}
	return path, true
}

func inPNPMStore(root, modules, target string) bool {
	for {
		rel, err := filepath.Rel(filepath.Join(modules, ".pnpm"), target)
		if err == nil && filepath.IsLocal(rel) && rel != "." {
			return true
		}
		project := filepath.Dir(modules)
		if modules == root || project == root || filepath.Dir(project) == project {
			return false
		}
		modules = filepath.Join(filepath.Dir(project), "node_modules")
	}
}

type artifactSource struct {
	path string
	kind artifactKind
}

func (a *audit) inspect(path string, kind artifactKind) {
	a.inspectAtDepth(path, kind, 0)
}

func (a *audit) inspectAtDepth(path string, kind artifactKind, depth int) {
	if path == "" || shared.ScanAborted() {
		return
	}
	path = filepath.Clean(path)
	source := artifactSource{path, kind}
	if a.seen[source] {
		return
	}
	if depth > 0 {
		if a.requirementIncludes >= maxRequirementIncludes {
			if !a.reportedIncludeLimit {
				a.src.HitLimit(path, 0, "达到 pip 依赖文件引用数量上限")
				a.reportedIncludeLimit = true
			}
			return
		}
		a.requirementIncludes++
	}
	if depth > maxRequirementDepth {
		a.src.HitLimit(path, 0, "达到 pip 依赖文件引用深度上限")
		return
	}
	a.seen[source] = true
	if excludedPath(path) {
		a.src.Unavailable(path, "不读取设备或网络路径")
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		a.fileError(path, err)
		return
	}
	if !info.Mode().IsRegular() {
		a.src.Unavailable(path, "不是常规文件或为符号链接")
		return
	}
	if info.Size() > maxArtifactSize {
		a.src.HitLimit(path, 0, "达到供应链文件大小上限")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		a.fileError(path, err)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxArtifactSize+1))
	if err != nil {
		a.fileError(path, err)
		return
	}
	if len(data) > maxArtifactSize {
		a.src.HitLimit(path, 0, "达到供应链文件大小上限")
		return
	}
	before := len(a.items)
	if err := a.analyze(path, kind, data, depth); err != nil {
		a.src.Unavailable(path, "供应链文件格式解析失败")
		return
	}
	a.src.Read(path, len(a.items)-before, "")
}

func (a *audit) finding(path, name string, score int, reason string) {
	var risk shared.RiskAccumulator
	risk.Add(score, reason)
	a.items = append(a.items, shared.ScoredPersistence(Part, name, "", path, risk))
}
