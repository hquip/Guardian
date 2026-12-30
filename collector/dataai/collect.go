package dataai

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/shirou/gopsutil/v3/process"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	Part        = "消息队列/大数据/AI安全排查"
	configLimit = 1 << 20
	logLimit    = 2 << 20
	pathLimit   = 64
)

type service struct {
	name                  string
	configs, logs, extras []string
	kafkaConnectConfigs   map[string]bool
}

type check struct {
	src     model.SourceScope
	name    string
	items   []model.PersistenceItem
	probe   func(string) (probeResult, bool)
	journal func() ([]byte, bool)
}

// CollectDataAICompromise 检查本地消息队列、大数据和 AI 服务的配置与入侵痕迹。
func CollectDataAICompromise() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, Part)
	all := servicePaths()
	p := check{src: src, name: "进程发现"}
	p.discoverProcesses(all)
	var items []model.PersistenceItem
	for i, inspect := range []func(*check, service){
		activeMQ, rabbitMQ, rocketMQ, kafka, elasticsearch, hadoop, jupyter, ollama,
	} {
		c := check{src: src, name: all[i].name}
		c.probe = c.probeLocal
		if i == ollamaID && runtime.GOOS == "linux" {
			c.journal = c.ollamaJournal
		}
		inspect(&c, all[i])
		items = append(items, c.items...)
	}
	return append(items, p.items...)
}

func (c *check) finding(path, name, reason string, score int) {
	var risk shared.RiskAccumulator
	risk.Add(score, reason)
	level, score, reasons := risk.Result()
	c.items = append(c.items, model.PersistenceItem{
		Category: Part, Name: c.name + " " + name, Location: path,
		RiskLevel: level, RiskScore: score, RiskReasons: reasons,
	})
}

const (
	high   = shared.RiskHighMin
	medium = shared.RiskMediumMin
)

func (c *check) fileError(path string, err error) {
	if !c.src.RecordFileErr(path, err, "无法读取服务来源") {
		c.src.Unavailable(path, "服务来源读取失败")
	}
}

func localPath(path string) bool {
	return filepath.IsAbs(path) && !strings.HasPrefix(strings.ReplaceAll(path, `\`, "/"), "//")
}

func (c *check) paths(patterns []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(path string) bool {
		if seen[path] {
			return true
		}
		if len(out) >= pathLimit {
			c.src.HitLimit(c.name+" 文件发现", len(out), "达到服务来源路径数上限")
			return false
		}
		seen[path] = true
		out = append(out, path)
		return true
	}
	for _, pattern := range patterns {
		if !localPath(pattern) {
			c.src.NoPermission(c.name+" 文件发现", "不读取相对路径、网络或设备路径")
			continue
		}
		pattern = filepath.Clean(pattern)
		if !strings.ContainsAny(pattern, "*?[") {
			if !add(pattern) {
				break
			}
			continue
		}
		visits := 0
		found, complete := c.glob(pattern, &visits, add)
		if !complete {
			if len(out) >= pathLimit {
				break
			}
			continue
		}
		if !found {
			c.src.NotFound(pattern, "未发现匹配的服务来源")
		}
	}
	return out
}

func (c *check) glob(pattern string, visits *int, add func(string) bool) (found, complete bool) {
	i := strings.IndexAny(pattern, "*?[")
	if i < 0 {
		if _, err := os.Lstat(pattern); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, true
			}
			c.fileError(pattern, err)
			return false, false
		}
		return true, add(pattern)
	}
	start := strings.LastIndexByte(pattern[:i], filepath.Separator) + 1
	dir := pattern[:start]
	part, rest, _ := strings.Cut(pattern[start:], string(filepath.Separator))
	f, err := os.Open(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, true
		}
		c.fileError(dir, err)
		return false, false
	}
	defer f.Close()
	for {
		names, err := f.Readdirnames(64)
		for _, name := range names {
			(*visits)++
			if *visits > 4096 {
				c.src.HitLimit(dir, *visits-1, "达到服务目录遍历上限")
				return found, false
			}
			matches, matchErr := filepath.Match(part, name)
			if matchErr != nil {
				c.fileError(pattern, matchErr)
				return found, false
			}
			if matches {
				path := filepath.Join(dir, name)
				if rest == "" {
					if !add(path) {
						return true, false
					}
					found = true
				} else {
					st, statErr := os.Stat(path)
					if statErr != nil {
						c.fileError(path, statErr)
						return found, false
					}
					if st.IsDir() {
						childFound, ok := c.glob(filepath.Join(path, rest), visits, add)
						found = found || childFound
						if !ok {
							return found, false
						}
					}
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return found, true
		}
		if err != nil {
			c.fileError(dir, err)
			return found, false
		}
	}
}

func (c *check) read(path string, limit int64, tail bool) ([]byte, os.FileInfo, bool) {
	st, err := os.Stat(path)
	if err != nil {
		c.fileError(path, err)
		return nil, nil, false
	}
	if !st.Mode().IsRegular() {
		c.src.NoPermission(path, "不是常规文件")
		return nil, nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		c.fileError(path, err)
		return nil, st, false
	}
	defer f.Close()
	offset := st.Size() - limit
	if tail && offset > 0 {
		if _, err := f.Seek(offset-1, io.SeekStart); err != nil {
			c.fileError(path, err)
			return nil, st, false
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		c.fileError(path, err)
		return nil, st, false
	}
	if tail && offset > 0 {
		c.src.HitLimit(path, len(b), "仅读取日志尾部")
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			return b[i+1:], st, true
		}
		return nil, st, true
	}
	if int64(len(b)) > limit {
		c.src.HitLimit(path, len(b), "达到服务文件读取字节上限")
		return nil, st, false
	}
	c.src.Read(path, len(b), "")
	return bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf}), st, true
}

func (c *check) configs(s service, inspect func(string, []byte)) {
	for _, path := range c.paths(s.configs) {
		if b, _, ok := c.read(path, configLimit, false); ok {
			inspect(path, b)
		}
	}
}

type signal struct {
	re    *regexp.Regexp
	label string
	score int
}

func sig(pattern, label string, score int) signal {
	return signal{regexp.MustCompile("(?i)" + pattern), label, score}
}

func (c *check) logs(patterns []string, signals []signal, auth *regexp.Regexp) {
	for _, path := range c.paths(patterns) {
		b, _, ok := c.read(path, logLimit, true)
		if !ok {
			continue
		}
		c.matchLog(path, b, signals, auth)
	}
}

func (c *check) matchLog(path string, b []byte, signals []signal, auth *regexp.Regexp) {
	for _, s := range signals {
		if s.re.Match(b) {
			c.finding(path, s.label, "日志存在相关迹象，需结合业务和审计上下文确认", s.score)
		}
	}
	if auth != nil && authBurst(string(b), auth) {
		c.finding(path, "集中认证失败", "200 行日志内至少有 10 条认证失败记录", high)
	}
}

func authBurst(content string, re *regexp.Regexp) bool {
	var hits [10]int
	n, line := 0, 0
	for entry := range strings.SplitSeq(content, "\n") {
		if re.MatchString(entry) {
			i := n % len(hits)
			if n >= len(hits)-1 && line-hits[(i+1)%len(hits)] < 200 {
				return true
			}
			hits[i] = line
			n++
		}
		line++
	}
	return false
}

func pidSource(p *process.Process) string { return fmt.Sprintf("PID %d", p.Pid) }
