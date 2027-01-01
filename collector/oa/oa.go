package oa

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/model"
)

const (
	Part        = "OA/财务系统安全排查"
	maxEntries  = 20000
	maxDepth    = 8
	maxConfigs  = 256
	maxLogs     = 32
	maxFindings = 200
	configBytes = 1 << 20
	scriptBytes = 64 << 10
)

type oaCheck struct {
	src       model.SourceScope
	items     []model.PersistenceItem
	seen      map[string]bool
	entries   int
	configs   int
	logs      int
	logCutoff time.Time
}

func CollectOACompromise() []model.PersistenceItem {
	return CollectOACompromiseWithin(0)
}

func CollectOACompromiseWithin(days int) []model.PersistenceItem {
	c := newCheck(shared.SourceFor(model.DimPersistence, Part))
	if days := shared.EffectiveDays(days, 0); days > 0 {
		c.logCutoff = time.Now().AddDate(0, 0, -days)
	}
	c.collect(discoverDefault(c))
	return c.items
}

func newCheck(src model.SourceScope) *oaCheck {
	return &oaCheck{src: src, seen: make(map[string]bool)}
}

func (c *oaCheck) collect(installs []installation) {
	for _, app := range installs {
		if shared.ScanAborted() {
			return
		}
		if f, err := os.Open(app.root); err != nil {
			c.fileError(app.root, err)
		} else {
			_, err := f.Readdirnames(1)
			f.Close()
			if err != nil && err != io.EOF {
				c.fileError(app.root, err)
			} else {
				c.src.Read(app.root, 1, app.product.name+" 安装目录")
			}
		}
		for _, rel := range app.product.configs {
			path := join(app.root, rel)
			if !c.once(app, path) || !c.exists(app, path) {
				continue
			}
			if c.configs >= maxConfigs {
				c.src.HitLimit("OA 配置文件", c.configs, "达到配置读取数量上限")
				break
			}
			c.configs++
			if data, ok := c.read(app, path, configBytes); ok {
				c.auditConfig(app, path, data)
			}
		}
		for _, rel := range app.product.logDirs {
			root := join(app.root, rel)
			if c.once(app, root) && c.exists(app, root) {
				c.walk(root, 0, func(path string) {
					if !accessLogName(filepath.Base(path)) || !c.once(app, path) || !c.contained(app, path) {
						return
					}
					if c.logs >= maxLogs {
						c.src.HitLimit("OA 访问日志", c.logs, "达到日志文件数上限")
						return
					}
					c.logs++
					fi, err := os.Stat(path)
					switch {
					case err != nil:
						c.fileError(path, err)
					case !fi.Mode().IsRegular():
						c.src.NoPermission(path, "不是可读取的常规日志文件")
					default:
						for _, hit := range middleware.ScanOAAccessLogSince(path, app.product.name, c.src, c.logCutoff) {
							c.finding(app, path, "敏感端点访问", "请求命中 "+hit.Path+"；HTTP 状态不代表入侵成功", hit.Score)
						}
					}
				})
			}
		}
		for _, rel := range app.product.dataDirs {
			root := join(app.root, rel)
			if c.once(app, root) && c.exists(app, root) {
				c.walk(root, 0, func(path string) {
					ext := strings.ToLower(filepath.Ext(path))
					if !strings.Contains(" "+app.product.extensions+" ", " "+ext+" ") || !c.once(app, path) {
						return
					}
					data, ok := c.read(app, path, scriptBytes)
					if !ok {
						return
					}
					score := 75
					switch {
					case suspiciousScript(strings.ToLower(data)):
						c.finding(app, path, "疑似 Webshell 或后门", "脚本含命令执行或动态类加载特征", 90)
						return
					case rel == "common" || rel == "apps_res" || rel == "webroot/static" || strings.HasSuffix(rel, "images") || ext == ".class":
						score = 35
					}
					c.finding(app, path, "可疑可执行文件", "上传、附件或资源目录中存在服务端可执行文件；请与同版本基线核对", score)
				})
			}
		}
	}
}

func (c *oaCheck) once(app installation, path string) bool {
	key := app.product.name + "\x00" + shared.PathKey(path)
	if c.seen[key] {
		return false
	}
	c.seen[key] = true
	return true
}

func (c *oaCheck) exists(app installation, path string) bool {
	if _, err := os.Lstat(path); err != nil {
		if !os.IsNotExist(err) {
			c.fileError(path, err)
		}
		return false
	}
	return c.contained(app, path)
}

func (c *oaCheck) contained(app installation, path string) bool {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		c.fileError(path, err)
		return false
	}
	rel, err := filepath.Rel(app.root, real)
	if err != nil || !localPath(real) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		c.src.NoPermission(path, "不读取安装目录外的链接")
		return false
	}
	return true
}

func (c *oaCheck) fileError(path string, err error) {
	if !c.src.RecordFileErr(path, err, "无法读取 OA 来源") {
		c.src.NoPermission(path, "OA 来源读取失败")
	}
}

func (c *oaCheck) read(app installation, path string, limit int64) (string, bool) {
	if !c.contained(app, path) {
		return "", false
	}
	fi, err := os.Stat(path)
	if err != nil {
		c.fileError(path, err)
		return "", false
	}
	if !fi.Mode().IsRegular() {
		c.src.NoPermission(path, "不是可读取的常规文件")
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		c.fileError(path, err)
		return "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		c.fileError(path, err)
		return "", false
	}
	if int64(len(data)) > limit {
		c.src.HitLimit(path, int(limit), "达到 OA 文件读取字节上限")
		return string(data[:limit]), true
	}
	c.src.Read(path, len(data), "OA 文件已读取")
	return string(data), true
}

func (c *oaCheck) walk(root string, depth int, visit func(string)) {
	if shared.ScanAborted() {
		return
	}
	if c.entries >= maxEntries || depth >= maxDepth {
		c.src.HitLimit(root, c.entries, "达到 OA 目录遍历深度或条目上限")
		return
	}
	fi, err := os.Stat(root)
	if err != nil {
		c.fileError(root, err)
		return
	}
	if !fi.IsDir() {
		c.src.NoPermission(root, "不是可读取的目录")
		return
	}
	dir, err := os.Open(root)
	if err != nil {
		c.fileError(root, err)
		return
	}
	defer dir.Close()
	count := 0
	for !shared.ScanAborted() {
		entries, err := dir.ReadDir(min(128, maxEntries-c.entries+1))
		for _, e := range entries {
			if c.entries >= maxEntries {
				c.src.HitLimit(root, count, "达到 OA 目录遍历条目上限")
				return
			}
			c.entries++
			count++
			path := filepath.Join(root, e.Name())
			switch {
			case e.Type()&os.ModeSymlink != 0:
				c.src.NoPermission(path, "未遍历 OA 目录中的链接")
			case e.IsDir():
				c.walk(path, depth+1, visit)
			default:
				visit(path)
			}
		}
		if err == io.EOF {
			c.src.Read(root, count, "OA 目录已读取")
			return
		}
		if err != nil {
			c.fileError(root, err)
			return
		}
	}
}

func (c *oaCheck) finding(app installation, path, name, reason string, score int) {
	if len(c.items) >= maxFindings {
		c.src.HitLimit(Part, maxFindings, "达到 OA 风险条目上限")
		return
	}
	var risk shared.RiskAccumulator
	risk.Add(score, reason)
	level, score, reasons := risk.Result()
	c.items = append(c.items, model.PersistenceItem{
		Category: Part, Name: app.product.name + " " + name, Location: path,
		RiskLevel: level, RiskScore: score, RiskReasons: reasons,
	})
}

func suspiciousScript(low string) bool {
	_, found := shared.MatchAny(low, words("runtime.getruntime java/lang/runtime java.lang.runtime processbuilder system.diagnostics.process wscript.shell shell_exec( passthru( proc_open( eval(($_"))
	return found
}

func accessLogName(name string) bool {
	name = strings.ToLower(name)
	name = strings.TrimSuffix(name, ".gz")
	switch {
	case strings.HasPrefix(name, "u_ex") && strings.HasSuffix(name, ".log"):
		return true
	case strings.Contains(name, "access"):
		return strings.Contains(name, ".log") || strings.HasSuffix(name, ".txt") || strings.Contains(name, "access_log")
	case strings.Contains(name, "request") && strings.Contains(name, ".log"):
		return true
	}
	return false
}
