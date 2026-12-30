package devops

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	Part        = "研发与运维平台安全排查"
	configLimit = 1 << 20
	logLimit    = 2 << 20
	pathLimit   = 128
	dirLimit    = 4096
	high        = shared.RiskHighMin
	medium      = shared.RiskMediumMin
)

type devopsCheck struct {
	src      model.SourceScope
	platform string
	items    []model.PersistenceItem
	found    map[[2]string]int
}

func CollectDevOpsCompromise() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, Part)
	procs := devopsProcesses(src)
	var out []model.PersistenceItem
	for _, check := range []func(model.SourceScope, []devopsProcess) []model.PersistenceItem{
		collectJenkins, collectGitLab, collectNacos, collectXXLJob, collectZabbix, collectGrafana,
	} {
		out = append(out, check(src, procs)...)
	}
	return out
}

func (d *devopsCheck) finding(path, name, reason string, score int) {
	key := [2]string{path, name}
	index, exists := d.found[key]
	if exists && d.items[index].RiskScore >= score {
		return
	}
	var risk shared.RiskAccumulator
	risk.Add(score, reason)
	level, score, reasons := risk.Result()
	if exists {
		item := &d.items[index]
		item.RiskLevel, item.RiskScore, item.RiskReasons = level, score, reasons
		return
	}
	if d.found == nil {
		d.found = make(map[[2]string]int)
	}
	d.found[key] = len(d.items)
	d.items = append(d.items, model.PersistenceItem{
		Category: Part, Name: d.platform + " " + name, Location: path,
		RiskLevel: level, RiskScore: score, RiskReasons: reasons,
	})
}

func (d *devopsCheck) fileError(path string, err error) {
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if !d.src.RecordFileErr(path, err, "无法读取平台来源") {
		d.src.NoPermission(path, "平台来源读取失败")
	}
}

func (d *devopsCheck) local(path string) bool {
	if runtime.GOOS == "windows" && strings.HasPrefix(strings.ReplaceAll(path, "\\", "/"), "//") {
		d.src.NoPermission(d.platform+" 文件发现", "不读取网络或设备路径")
		return false
	}
	return true
}

func (d *devopsCheck) resolve(path string) (string, bool) {
	if !d.local(path) {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		d.fileError(path, err)
		return "", false
	}
	return resolved, d.local(resolved)
}

func (d *devopsCheck) read(path string, limit int64, tail bool) (string, os.FileMode, bool) {
	resolved, ok := d.resolve(path)
	if !ok {
		return "", 0, false
	}
	st, err := os.Stat(resolved)
	if err != nil {
		d.fileError(path, err)
		return "", 0, false
	}
	if !st.Mode().IsRegular() {
		d.src.NoPermission(path, "不是可读取的常规文件")
		return "", 0, false
	}
	f, err := openDevOpsFile(resolved)
	if err != nil {
		d.fileError(path, err)
		return "", 0, false
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil {
		d.fileError(path, err)
		return "", 0, false
	}
	if !st.Mode().IsRegular() {
		d.src.NoPermission(path, "不是可读取的常规文件")
		return "", 0, false
	}
	start := int64(0)
	if tail && st.Size() > limit {
		start = st.Size() - limit - 1
		if _, err = f.Seek(start, io.SeekStart); err != nil {
			d.fileError(path, err)
			return "", 0, false
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		d.fileError(path, err)
		return "", 0, false
	}
	if int64(len(b)) > limit || start > 0 {
		d.src.HitLimit(path, len(b), "达到平台文件读取字节上限")
		if tail {
			_, b, _ = bytes.Cut(b, []byte("\n"))
		} else {
			return "", st.Mode(), false
		}
	} else {
		d.src.Read(path, len(b), "")
	}
	return strings.TrimPrefix(string(b), "\ufeff"), st.Mode(), true
}

func (d *devopsCheck) entries(path string) []os.DirEntry {
	resolved, ok := d.resolve(path)
	if !ok {
		return nil
	}
	st, err := os.Stat(resolved)
	if err != nil {
		d.fileError(path, err)
		return nil
	}
	if !st.IsDir() {
		d.src.NoPermission(path, "不是可读取的目录")
		return nil
	}
	f, err := openDevOpsFile(resolved)
	if err != nil {
		d.fileError(path, err)
		return nil
	}
	defer f.Close()
	entries, err := f.ReadDir(dirLimit + 1)
	if err != nil && err != io.EOF {
		d.fileError(path, err)
	}
	if len(entries) > dirLimit {
		d.src.HitLimit(path, dirLimit, "达到平台目录条目上限")
		entries = entries[:dirLimit]
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries
}

func (d *devopsCheck) paths(patterns ...string) []string {
	seen := make(map[string]bool)
	var out []string
	budget := dirLimit
	var expand func(string)
	expand = func(pattern string) {
		if budget == 0 || len(out) == pathLimit {
			return
		}
		i := strings.IndexAny(pattern, "*?[")
		if i < 0 {
			path := filepath.Clean(pattern)
			key := path
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if !seen[key] {
				seen[key] = true
				out = append(out, path)
			}
			return
		}
		start := strings.LastIndexByte(pattern[:i], filepath.Separator) + 1
		root, segment, rest := filepath.Dir(pattern[:start]), pattern[start:], ""
		if j := strings.IndexByte(segment, filepath.Separator); j >= 0 {
			segment, rest = segment[:j], segment[j+1:]
		}
		budget--
		matches := d.entries(root)
		for _, entry := range matches {
			if budget == 0 || len(out) == pathLimit {
				break
			}
			if match, _ := filepath.Match(segment, entry.Name()); match {
				if rest == "" {
					expand(filepath.Join(root, entry.Name()))
				} else if entry.IsDir() {
					expand(filepath.Join(root, entry.Name(), rest))
				}
			}
		}
	}
	for _, pattern := range patterns {
		if pattern != "" && d.local(pattern) {
			expand(pattern)
		}
	}
	if len(out) == pathLimit || budget == 0 {
		d.src.HitLimit(d.platform+" 文件发现", len(out), "达到平台来源路径数或目录数上限")
	}
	return out
}

func (d *devopsCheck) walk(root string, visit func(string, os.DirEntry) bool) {
	d.walkOrdered(root, nil, visit)
}

func (d *devopsCheck) walkOrdered(root string, newer func(os.DirEntry, os.DirEntry) bool, visit func(string, os.DirEntry) bool) {
	budget := dirLimit
	var descend func(string, int)
	descend = func(path string, depth int) {
		if depth == 0 {
			d.src.HitLimit(path, 0, "达到平台目录深度上限")
			return
		}
		entries := d.entries(path)
		if newer != nil {
			sort.Slice(entries, func(i, j int) bool { return newer(entries[i], entries[j]) })
		}
		for _, entry := range entries {
			if budget == 0 {
				return
			}
			budget--
			child := filepath.Join(path, entry.Name())
			if visit(child, entry) && entry.IsDir() {
				descend(child, depth-1)
			}
		}
	}
	descend(root, 16)
	if budget == 0 {
		d.src.HitLimit(root, dirLimit, "达到平台递归目录条目上限")
	}
}

func (d *devopsCheck) logs(patterns []string, inspect func(string, string)) {
	for _, path := range d.paths(patterns...) {
		if content, _, ok := d.read(path, logLimit, true); ok {
			inspect(path, content)
		}
	}
}

func (d *devopsCheck) worldReadable(path string, mode os.FileMode) bool {
	if runtime.GOOS == "windows" || mode.Perm()&0004 == 0 {
		return false
	}
	resolved, ok := d.resolve(path)
	if !ok {
		return false
	}
	path, err := filepath.Abs(path)
	if err != nil {
		d.fileError(path, err)
		return false
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		d.fileError(path, err)
		return false
	}
	return d.worldTraversable(path) && (path == resolved || d.worldTraversable(resolved))
}

func (d *devopsCheck) worldTraversable(path string) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, err := os.Stat(dir)
		if err != nil {
			d.fileError(dir, err)
			return false
		}
		if st.Mode().Perm()&0001 == 0 {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

func configValue(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		return value[1 : len(value)-1]
	}
	return value
}

func properties(content string) map[string]string {
	const whitespace = " \t\f"
	out := make(map[string]string)
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimLeft(strings.TrimSuffix(line, "\r"), whitespace)
		if line == "" || strings.ContainsRune("#;!", rune(line[0])) {
			continue
		}
		end, escaped := len(line), false
		for i, c := range line {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if strings.ContainsRune(whitespace+"=:", c) {
				end = i
				break
			}
		}
		value := strings.TrimLeft(line[end:], whitespace)
		if value != "" && (value[0] == '=' || value[0] == ':') {
			value = value[1:]
		}
		out[line[:end]] = configValue(value)
	}
	return out
}

var (
	payload     = regexp.MustCompile(`(?i)(/dev/tcp/|\b(?:bash|sh)\s+-[^\s]*i\b|\b(?:nc|ncat|netcat)\b[^\n;]{0,100}\s-(?:e|c)\s|\b(?:curl|wget)\b[^\n|]{0,1000}\|\s*(?:(?:/usr)?/bin/)?(?:ba)?sh\b|\bbase64\s+(?:-d|--decode)(?:\s|\|)[^\n|]{0,500}\|\s*(?:ba)?sh\b|\bxmrig\b|/etc/shadow\b|\b(?:curl|wget|scp|rsync)\b[^\n;]{0,500}(?:master\.key|hudson\.util\.Secret|credentials\.xml)\b|\b(?:master\.key|hudson\.util\.Secret|credentials\.xml)\b[^\n;]{0,500}\|\s*(?:curl|nc)\b)`)
	runtimeExec = regexp.MustCompile(`(?i)(Runtime\s*\.\s*getRuntime\s*\(|\bProcessBuilder\s*\(|\.execute\s*\(|\bURLClassLoader\b)`)
)

func suspiciousScript(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "//") &&
			!strings.HasPrefix(line, "--") && (payload.MatchString(line) || runtimeExec.MatchString(line)) {
			return true
		}
	}
	return false
}

func containsAny(content string, candidates ...string) bool {
	for _, candidate := range candidates {
		if strings.Contains(content, candidate) {
			return true
		}
	}
	return false
}

func authBurst(content string, failure func(string) bool) bool {
	const window, threshold = 200, 10
	var ring [window]bool
	count := 0
	lineNo := 0
	for line := range strings.SplitSeq(content, "\n") {
		slot := lineNo % window
		if ring[slot] {
			count--
		}
		ring[slot] = failure(strings.ToLower(line))
		if ring[slot] {
			count++
		}
		if count >= threshold {
			return true
		}
		lineNo++
	}
	return false
}

type devopsProcess struct {
	args []string
	cwd  string
}

func (p devopsProcess) arg(key string) string {
	for i, arg := range p.args[1:] {
		if name, v, ok := strings.Cut(arg, "="); ok && name == key {
			return v
		}
		if arg == key && i+2 < len(p.args) {
			return p.args[i+2]
		}
	}
	return ""
}

func (p devopsProcess) path(path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	if p.cwd == "" {
		return ""
	}
	return filepath.Join(p.cwd, path)
}

func (p devopsProcess) executable() string {
	return strings.TrimSuffix(strings.ToLower(filepath.Base(p.args[0])), ".exe")
}

func (p devopsProcess) javaPackage(names ...string) string {
	if p.executable() != "java" {
		return ""
	}
	for _, arg := range p.args[1:] {
		for _, name := range names {
			if strings.Contains(strings.ToLower(filepath.Base(arg)), name) && !strings.HasPrefix(arg, "-") {
				return arg
			}
		}
	}
	return ""
}

func under(roots []string, paths ...string) []string {
	var out []string
	for _, root := range roots {
		if root == "" {
			continue
		}
		if filepath.VolumeName(root) == root {
			root += string(filepath.Separator)
		}
		for _, path := range paths {
			out = append(out, filepath.Join(root, filepath.FromSlash(path)))
		}
	}
	return out
}
