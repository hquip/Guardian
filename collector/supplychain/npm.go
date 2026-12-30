package supplychain

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"guardian/collector/shared"

	"gopkg.in/yaml.v3"
)

var lifecycle = []string{"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "preuninstall", "postuninstall"}

var (
	scriptFile      = regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\b(?:start|exec)\s+(?:/b\s+)?)(?:node(?:\.exe)?|(?:ba)?sh)\s+("[^"\r\n]+\.(?:js|cjs|mjs|sh)"|'[^'\r\n]+\.(?:js|cjs|mjs|sh)'|[\w./\\-]+\.(?:js|cjs|mjs|sh))`)
	directShellFile = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)("\.[/\\][^"\r\n]+\.sh"|'\.[/\\][^'\r\n]+\.sh'|\.[/\\][\w./\\-]+\.sh)`)
)

func npmScriptPaths(script string) []string {
	script = strings.TrimSpace(script)
	var paths []string
	for _, pattern := range []*regexp.Regexp{scriptFile, directShellFile} {
		for _, match := range pattern.FindAllStringSubmatchIndex(script, -1) {
			end := match[3]
			if end < len(script) && !strings.ContainsRune(" \t\r\n;&|", rune(script[end])) {
				continue
			}
			path := strings.Trim(script[match[2]:end], `"'`)
			paths = append(paths, filepath.FromSlash(strings.ReplaceAll(path, `\`, "/")))
		}
	}
	return paths
}

func (a *audit) npmManifest(path, text string) error {
	var pkg *struct {
		Scripts map[string]string
	}
	if err := json.Unmarshal([]byte(text), &pkg); err != nil || pkg == nil {
		return errors.New("invalid package manifest")
	}
	for _, event := range lifecycle {
		script := pkg.Scripts[event]
		if score, reason := scriptRisk(script, true); score > 0 {
			a.finding(path, "npm "+event, score, reason)
		}
		for _, relative := range npmScriptPaths(script) {
			if !filepath.IsLocal(relative) || len(relative) >= 2 && relative[1] == ':' {
				a.src.Unavailable(path, "npm 生命周期脚本引用包目录外的文件")
				continue
			}
			base := filepath.Dir(path)
			target := filepath.Join(base, relative)
			if filepath.Dir(target) != base {
				resolved, err := filepath.EvalSymlinks(filepath.Dir(target))
				if err != nil {
					a.fileError(target, err)
					continue
				}
				resolvedBase, err := filepath.EvalSymlinks(base)
				if err != nil {
					a.fileError(target, err)
					continue
				}
				if filepath.Join(resolvedBase, filepath.Dir(relative)) != resolved {
					a.src.Unavailable(target, "不跟随 npm 脚本目录符号链接")
					continue
				}
			}
			a.inspect(target, npmScript)
		}
	}
	return nil
}

func (a *audit) npmConfig(path, text string) error {
	var customRegistry, withoutTLS bool
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = configValue(value)
		switch {
		case key == "registry" || strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry"):
			u, err := analyzeEndpoint(value)
			if err != nil {
				return err
			}
			if u != nil && unsafeEndpoint(u) {
				a.finding(path, "npm registry", shared.RiskHighMin, "注册表使用明文 HTTP 或 IP 地址")
			}
			customRegistry = customRegistry || u != nil && !officialNPM(u.Hostname())
		case key == "strict-ssl":
			withoutTLS = strings.EqualFold(value, "false")
		case key == "onload-script" && value != "":
			a.finding(path, "npm onload-script", shared.RiskHighMin, "配置在 npm 加载时运行外部脚本")
		}
	}
	if customRegistry && withoutTLS {
		a.finding(path, "npm strict-ssl", shared.RiskHighMin, "自定义注册表禁用了 TLS 证书验证")
	}
	return nil
}

func officialNPM(host string) bool {
	switch strings.TrimSuffix(strings.ToLower(host), ".") {
	case "registry.npmjs.org", "registry.yarnpkg.com":
		return true
	}
	return false
}

type lockEntry struct {
	Resolved  string
	Integrity string
	Link      bool
}

type npmLegacyDependency struct {
	lockEntry
	Dependencies map[string]npmLegacyDependency
}

type npmPackageLock struct {
	Version      int `json:"lockfileVersion"`
	Packages     map[string]lockEntry
	Dependencies map[string]npmLegacyDependency
}

type resolution struct {
	Tarball   string
	Integrity string
	Repo      string
}

func (a *audit) npmLock(path string, kind artifactKind, text string) error {
	report := lockSignals{}
	var err error
	switch kind {
	case npmJSONLock:
		err = readJSONLock([]byte(text), report.add)
	case yarnLock:
		if strings.Contains(text, "\n__metadata:") || strings.HasPrefix(text, "__metadata:") {
			err = readYarnBerry(text, report.add)
		} else {
			err = readYarnClassic(text, report.add)
		}
	case pnpmLock:
		err = readPNPM(text, report.add)
	}
	for _, signal := range []struct {
		count  int
		score  int
		reason string
	}{
		{report.insecure, shared.RiskHighMin, "远程依赖使用明文 HTTP 或 IP 地址"},
		{report.custom, shared.RiskMediumMin, "依赖使用非 npm/Yarn 公共注册表的 URL，需核对来源"},
		{report.unsigned, shared.RiskMediumMin, "远程依赖缺少完整性校验字段"},
	} {
		if signal.count > 0 {
			a.finding(path, "npm 锁文件", signal.score, fmt.Sprintf("%s（%d 条）", signal.reason, signal.count))
		}
	}
	return err
}

type lockSignals struct {
	insecure, custom, unsigned int
}

func (s *lockSignals) add(entry lockEntry) error {
	if entry.Link || entry.Resolved == "" {
		return nil
	}
	u, err := analyzeEndpoint(entry.Resolved)
	if err != nil || u == nil {
		return err
	}
	if unsafeEndpoint(u) {
		s.insecure++
	} else if !officialNPM(u.Hostname()) {
		s.custom++
	}
	if entry.Integrity == "" {
		s.unsigned++
	}
	return nil
}

func readJSONLock(data []byte, check func(lockEntry) error) error {
	var parsed *npmPackageLock
	if err := json.Unmarshal(data, &parsed); err != nil || parsed == nil || parsed.Version < 1 {
		return errors.New("invalid npm lockfile")
	}
	if parsed.Packages != nil {
		for _, entry := range parsed.Packages {
			if err := check(entry); err != nil {
				return err
			}
		}
		return nil
	}
	var visit func(map[string]npmLegacyDependency) error
	visit = func(dependencies map[string]npmLegacyDependency) error {
		for _, entry := range dependencies {
			if err := check(entry.lockEntry); err != nil {
				return err
			}
			if err := visit(entry.Dependencies); err != nil {
				return err
			}
		}
		return nil
	}
	return visit(parsed.Dependencies)
}

func readYarnClassic(text string, check func(lockEntry) error) error {
	var entry lockEntry
	inEntry := false
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimRight(line, "\r \t")
		fields := strings.TrimSpace(line)
		if fields == "" || strings.HasPrefix(fields, "#") {
			continue
		}
		switch {
		case fields == line:
			if !strings.HasSuffix(line, ":") {
				return errors.New("invalid Yarn lock entry")
			}
			if err := check(entry); err != nil {
				return err
			}
			entry, inEntry = lockEntry{}, true
		case !inEntry:
			return errors.New("missing Yarn lock entry")
		case len(line) > 2 && strings.HasPrefix(line, "  ") && line[2] != ' ':
			key, value, ok := strings.Cut(fields, " ")
			if key != "resolved" && key != "integrity" {
				continue
			}
			value = strings.TrimSpace(value)
			if !ok || value == "" {
				return errors.New("missing Yarn lock value")
			}
			if strings.HasPrefix(value, `"`) {
				decoded, err := strconv.Unquote(value)
				if err != nil {
					return err
				}
				value = decoded
			}
			if key == "resolved" {
				entry.Resolved = value
			} else {
				entry.Integrity = value
			}
		}
	}
	return check(entry)
}

func readYAML(text string, out any) error {
	decoder := yaml.NewDecoder(strings.NewReader(text))
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("invalid trailing lockfile document")
	}
	return nil
}

func readYarnBerry(text string, check func(lockEntry) error) error {
	var entries map[string]struct {
		Resolution string
		Checksum   string
	}
	if err := readYAML(text, &entries); err != nil {
		return err
	}
	for _, entry := range entries {
		if err := check(lockEntry{Resolved: entry.Resolution, Integrity: entry.Checksum}); err != nil {
			return err
		}
	}
	return nil
}

func readPNPM(text string, check func(lockEntry) error) error {
	var lock struct {
		Version  string `yaml:"lockfileVersion"`
		Packages map[string]struct{ Resolution resolution }
	}
	if err := readYAML(text, &lock); err != nil {
		return err
	}
	if lock.Version == "" {
		return errors.New("missing pnpm lockfile version")
	}
	for key, entry := range lock.Packages {
		resolved := entry.Resolution.Tarball
		if resolved == "" {
			resolved = entry.Resolution.Repo
		}
		if resolved == "" {
			resolved = key
		}
		if err := check(lockEntry{Resolved: resolved, Integrity: entry.Resolution.Integrity}); err != nil {
			return err
		}
	}
	return nil
}
