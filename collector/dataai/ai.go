package dataai

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var jupyterPy = regexp.MustCompile(`(?m)^\s*c\.(?:NotebookApp|ServerApp|IdentityProvider|PasswordIdentityProvider|JupyterHub)\.(\w+)\s*=\s*([^\r\n]+)`)
var notebookSignal = regexp.MustCompile(`(?im)^\s*!\s*(?:curl|wget)\b|\bos\.system\s*\(|\bsubprocess\.Popen\s*\(|/dev/tcp/|\bxmrig\b|\bbase64\.b64decode\b`)
var notebookHigh = regexp.MustCompile(`(?i)/dev/tcp/|\bxmrig\b`)
var jupyterSignals = []signal{
	sig(`\b(?:kernel|terminal|notebook)\b[^\r\n]*(?:/dev/tcp/|\bxmrig\b|\bbash\s+-i\b)`, "Jupyter 终端或内核异常", high),
}
var jupyterAuth = regexp.MustCompile(`(?i)invalid (?:token|credentials)|\b(?:401|403)\s+POST\s+/[^\s]*login\b`)

func jupyter(c *check, s service) {
	extras := s.extras
	c.configs(s, func(path string, b []byte) {
		cfg := c.jupyterConfig(path, b)
		c.jupyterSettings(path, cfg)
		extras = append(extras, jupyterNotebookPatterns(cfg, func(root string) string {
			if filepath.IsAbs(root) {
				return root
			}
			return filepath.Join(filepath.Dir(path), root)
		})...)
	})
	for _, path := range c.paths(extras) {
		switch filepath.Ext(path) {
		case ".ipynb":
			c.notebook(path)
		case ".json":
			c.jupyterRuntime(path)
		}
	}
	c.logs(s.logs, jupyterSignals, jupyterAuth)
}

func (c *check) jupyterConfig(path string, b []byte) map[string]string {
	cfg := make(map[string]string)
	switch filepath.Ext(path) {
	case ".py":
		for _, match := range jupyterPy.FindAllSubmatch(b, -1) {
			cfg[string(match[1])] = setting(string(match[2]))
		}
	case ".json":
		var sections map[string]map[string]json.RawMessage
		if json.Unmarshal(b, &sections) != nil {
			c.src.Unavailable(path, "无法解析 Jupyter JSON 配置")
			return nil
		}
		for _, name := range []string{"NotebookApp", "ServerApp", "JupyterHub", "IdentityProvider", "PasswordIdentityProvider"} {
			for key, raw := range sections[name] {
				var value string
				if json.Unmarshal(raw, &value) == nil {
					cfg[key] = value
				} else if (key != "password" && key != "hashed_password") && (string(raw) == "true" || string(raw) == "false") {
					cfg[key] = string(raw)
				}
			}
		}
	}
	return cfg
}

func jupyterNotebookPatterns(cfg map[string]string, resolve func(string) string) []string {
	var roots []string
	for _, key := range []string{"root_dir", "notebook_dir"} {
		if root := cfg[key]; root != "" {
			roots = append(roots, resolve(root))
		}
	}
	return joinPatterns(roots, "*.ipynb")
}

func jupyterPositionalRoot(args []string) string {
	for i, arg := range args {
		name := strings.TrimSuffix(strings.ToLower(filepath.Base(arg)), ".exe")
		switch name {
		case "jupyter", "jupyter-notebook", "jupyter-lab", "jupyter-server", "notebook", "jupyterlab", "jupyter_server":
			args = args[i+1:]
			if name == "jupyter" && len(args) > 0 {
				switch args[0] {
				case "notebook", "lab", "server":
					args = args[1:]
				}
			}
			for i := 0; i < len(args); i++ {
				arg := args[i]
				switch {
				case arg == "--":
					if i+1 < len(args) {
						return args[i+1]
					}
				case arg == "--no-browser", arg == "--allow-root", arg == "--debug", arg == "--generate-config", arg == "-y":
				case strings.HasPrefix(arg, "-"):
					if !strings.Contains(arg, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
						i++
					}
				default:
					return arg
				}
			}
			return ""
		}
	}
	return ""
}

func jupyterArgs(args []string) map[string]string {
	cfg := make(map[string]string)
	for i, arg := range args {
		if !strings.HasPrefix(arg, "--") {
			continue
		}
		key, value, explicit := strings.Cut(arg[2:], "=")
		if idx := strings.LastIndexByte(key, '.'); idx >= 0 {
			key = key[idx+1:]
		}
		if !explicit {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				value = args[i+1]
			} else if key == "allow-root" || key == "allow_root" || key == "disable_check_xsrf" {
				value = "true"
			} else {
				continue
			}
		}
		if key == "allow-root" {
			key = "allow_root"
		}
		if key == "notebook-dir" {
			key = "notebook_dir"
		}
		cfg[key] = setting(value)
	}
	return cfg
}

func (c *check) jupyterSettings(path string, cfg map[string]string) {
	if value, present := cfg["token"]; present && value == "" && cfg["password"] == "" && cfg["hashed_password"] == "" && !is(cfg["password_required"], "true") {
		c.finding(path, "认证令牌为空", "配置显式清空令牌且未设置密码", high)
	}
	if is(cfg["allow_root"], "true") && wildcard(cfg["ip"]) {
		c.finding(path, "允许 root 且通配监听", "Jupyter 配置允许 root 运行并在通配地址监听", high)
	}
	if is(cfg["disable_check_xsrf"], "true") {
		c.finding(path, "XSRF 检查已关闭", "Jupyter 配置关闭跨站请求伪造防护", high)
	}
}

func (c *check) jupyterRuntime(path string) {
	b, _, ok := c.read(path, configLimit, false)
	if !ok {
		return
	}
	var meta struct {
		Token    *string
		URL      string
		Password bool
	}
	if json.Unmarshal(b, &meta) != nil {
		c.src.Unavailable(path, "无法解析 Jupyter 运行时信息")
		return
	}
	u, err := url.Parse(meta.URL)
	if err == nil && u.Hostname() != "" && !loopback(u.Hostname()) && meta.Token != nil && *meta.Token == "" && !meta.Password {
		c.finding(path, "运行时未要求认证", "Jupyter 运行时元数据表明服务使用非回环地址且无令牌或密码", high)
	}
}

func (c *check) notebook(path string) {
	b, st, ok := c.read(path, configLimit, false)
	if !ok || time.Since(st.ModTime()) > 7*24*time.Hour {
		return
	}
	var notebook struct {
		Cells []struct {
			CellType string          `json:"cell_type"`
			Source   json.RawMessage `json:"source"`
		}
	}
	if json.Unmarshal(b, &notebook) != nil {
		c.src.Unavailable(path, "无法解析 Jupyter Notebook")
		return
	}
	suspicious := false
	for _, cell := range notebook.Cells {
		if cell.CellType != "code" {
			continue
		}
		var code string
		if json.Unmarshal(cell.Source, &code) != nil {
			var lines []string
			if json.Unmarshal(cell.Source, &lines) != nil {
				continue
			}
			code = strings.Join(lines, "\n")
		}
		if notebookSignal.MatchString(code) {
			if notebookHigh.MatchString(code) {
				c.finding(path, "最近更新的 Notebook 包含可疑代码", "Notebook 代码单元存在回连或挖矿迹象", high)
				return
			}
			suspicious = true
		}
	}
	if suspicious {
		c.finding(path, "最近更新的 Notebook 包含可疑代码", "Notebook 代码单元存在外部下载、命令执行或混淆迹象，需结合内容确认", medium)
	}
}

var ollamaAssignment = regexp.MustCompile(`(?:^|[\s"'])(OLLAMA_HOST|OLLAMA_ORIGINS)=(?:"([^"]*)"|'([^']*)'|([^\s"']*))`)
var systemdEnv = regexp.MustCompile(`(?m)^[ \t]*Environment[ \t]*=[ \t]*([^\r\n]*)`)
var ollamaTraversal = regexp.MustCompile(`(?i)(?:/api/(?:pull|blobs)\b|\bdigest\b)[^\r\n]*(?:\.\.(?:[/\\]|%2f|%5c)|%2e%2e|/etc/passwd)`)
var ollamaSignals = []signal{{ollamaTraversal, "CVE-2024-37032 相关日志", high}}
var ollamaRequest = regexp.MustCompile(`(?i)\|\s*(\S+)\s*\|\s*(?:POST|DELETE)\s+"?/api/(?:pull|create|delete|push)\b`)

func ollama(c *check, s service) {
	exposed := len(s.extras) > 0
	c.configs(s, func(path string, b []byte) {
		cfg := make(map[string]string)
		for _, line := range systemdEnv.FindAllSubmatch(b, -1) {
			for _, match := range ollamaAssignment.FindAllSubmatch(line[1], -1) {
				cfg[string(match[1])] = string(bytes.Join(match[2:], nil))
			}
		}
		exposed = c.ollamaSettings(path, cfg) || exposed
	})
	for _, path := range c.paths(s.logs) {
		b, _, ok := c.read(path, logLimit, true)
		if !ok {
			continue
		}
		c.matchOllamaLog(path, b)
	}
	if c.journal != nil {
		if b, ok := c.journal(); ok {
			c.matchOllamaLog(ollamaJournalSource, b)
		}
	}
	if exposed {
		if data, ok := c.probe(ollamaEndpoint); ok {
			c.ollamaResponse(data.body)
		}
	}
}

func (c *check) matchOllamaLog(path string, b []byte) {
	c.matchLog(path, b, ollamaSignals, nil)
	for _, m := range ollamaRequest.FindAllSubmatch(b, -1) {
		if !loopback(string(m[1])) {
			c.finding(path, "远程模型变更请求", "非回环来源发出模型拉取、创建、删除或推送请求", medium)
			break
		}
	}
}

func (c *check) ollamaSettings(path string, cfg map[string]string) bool {
	if strings.Contains(","+strings.ReplaceAll(cfg["OLLAMA_ORIGINS"], " ", "")+",", ",*,") {
		c.finding(path, "允许任意跨域来源", "Ollama 配置使用通配 CORS 来源", high)
	}
	host := strings.TrimSpace(cfg["OLLAMA_HOST"])
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil || u.Host == "" {
			return false
		}
		host = u.Host
	}
	if wildcard(host) || strings.HasPrefix(host, ":") && !strings.Contains(host[1:], ":") {
		c.finding(path, "未认证接口在通配地址监听", "Ollama 配置将无内建认证的 API 绑定到通配地址", high)
		return true
	}
	if host != "" && !loopback(host) {
		c.finding(path, "未认证接口在非回环地址监听", "Ollama 配置将无内建认证的 API 绑定到非回环地址", high)
		return true
	}
	return false
}

func (c *check) ollamaResponse(b []byte) {
	var response struct {
		Models *[]json.RawMessage
	}
	if json.Unmarshal(b, &response) != nil || response.Models == nil {
		c.src.Unavailable(ollamaEndpoint, "响应不是 Ollama 模型列表")
		return
	}
	c.src.Read(ollamaEndpoint, len(b), "")
	c.finding(ollamaEndpoint, "匿名读取模型列表", "已配置网络监听的 Ollama 在本机接受未认证的 API 请求", high)
}
