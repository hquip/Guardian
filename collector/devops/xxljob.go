package devops

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"guardian/model"

	"go.yaml.in/yaml/v3"
)

func collectXXLJob(src model.SourceScope, procs []devopsProcess) []model.PersistenceItem {
	d := devopsCheck{src: src, platform: "XXL-JOB"}
	homes := []string{"/opt/xxl-job*", "/usr/local/xxl-job*", "/data/xxl-job*"}
	logHomes := []string{"/var/log/xxl-job*", "/data/applogs/xxl-job"}
	var configs []string
	for _, p := range procs {
		jar := p.javaPackage("xxl-job-admin", "xxl-job-executor")
		if jar == "" {
			continue
		}
		homes = append(homes, p.cwd)
		if path := p.path(jar); path != "" {
			homes = append(homes, filepath.Dir(path))
		}
		for _, arg := range []string{"--spring.config.location", "--spring.config.additional-location", "-Dspring.config.location"} {
			for _, value := range strings.Split(p.arg(arg), ",") {
				value = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(value), "optional:"), "file:")
				if value == "" || strings.Contains(value, "://") || strings.HasPrefix(value, "classpath:") {
					continue
				}
				path := p.path(value)
				if path == "" {
					continue
				}
				switch filepath.Ext(path) {
				case ".properties", ".yml", ".yaml":
					configs = append(configs, path)
				default:
					homes = append(homes, path)
				}
			}
		}
	}
	d.xxlJob(homes, configs, logHomes)
	return d.items
}

func (d *devopsCheck) xxlJob(homes, configs, logHomes []string) {
	for _, path := range d.paths(append(configs, under(homes, "application.properties", "application.yml", "application.yaml",
		"config/application.properties", "config/application.yml", "config/application.yaml",
		"conf/application.properties", "conf/application.yml", "conf/application.yaml")...)...) {
		content, _, ok := d.read(path, configLimit, false)
		if !ok {
			continue
		}
		cfg := properties(content)
		if ext := filepath.Ext(path); ext == ".yml" || ext == ".yaml" {
			cfg, ok = yamlSettings(content)
			if !ok {
				d.src.Unavailable(path, "无法解析 XXL-JOB YAML 配置")
				continue
			}
		}
		for _, key := range []string{"xxl.job.accessToken", "xxl.job.access-token", "accessToken"} {
			if token, exists := cfg[key]; exists {
				switch token {
				case "":
					d.finding(path, "执行器令牌为空", "配置明确将 XXL-JOB 访问令牌留空", high)
				case "default_token":
					d.finding(path, "执行器使用默认令牌", "配置使用官方样例的默认令牌，需更换", medium)
				}
			}
		}
		if cfg["xxl.job.executor.logpath"] != "" {
			logRoot := cfg["xxl.job.executor.logpath"]
			if filepath.IsAbs(logRoot) {
				logHomes = append(logHomes, logRoot)
			}
		}
	}
	d.logs(append(under(logHomes, "xxl-job-admin.log", "xxl-job-executor.log"),
		under(homes, "xxl-job-admin.log", "xxl-job-executor.log", "logs/xxl-job-admin.log", "logs/xxl-job-executor.log")...), d.xxlJobLog)
	count := 0
	jobRoots := append(under(append(homes, logHomes...), "jobhandler", "logs/jobhandler"), logHomes...)
	for _, root := range d.paths(jobRoots...) {
		d.walkOrdered(root, newerXXLJobEntry, func(path string, entry os.DirEntry) bool {
			if entry.IsDir() {
				return true
			}
			if !entry.Type().IsRegular() || filepath.Ext(path) != ".log" || count == pathLimit {
				return false
			}
			count++
			if content, _, ok := d.read(path, logLimit, true); ok {
				d.xxlJobLog(path, content)
			}
			return false
		})
		if count == pathLimit {
			d.src.HitLimit(root, count, "达到 XXL-JOB 任务日志读取上限")
			break
		}
	}
}

func newerXXLJobEntry(a, b os.DirEntry) bool {
	if a.IsDir() != b.IsDir() {
		return a.IsDir()
	}
	if !a.IsDir() {
		ai, ae := strconv.ParseUint(strings.TrimSuffix(a.Name(), ".log"), 10, 64)
		bi, be := strconv.ParseUint(strings.TrimSuffix(b.Name(), ".log"), 10, 64)
		if (ae == nil) != (be == nil) {
			return ae == nil
		}
		if ae == nil && ai != bi {
			return ai > bi
		}
	}
	return a.Name() > b.Name()
}

func (d *devopsCheck) xxlJobLog(path, content string) {
	var glueAt, runAt, bodyAt, payloadAt = -20, -20, -20, -20
	lineNo := 0
	for line := range strings.SplitSeq(content, "\n") {
		lower := strings.ToLower(line)
		if containsAny(lower, "glue_groovy", "glue_shell", "glue_python", "glue_powershell", "glue_nodejs", "glue_php") {
			glueAt = lineNo
		}
		if containsAny(lower, "post /run ", `"path":"/run"`, `"path": "/run"`, `uri=/run`) {
			runAt = lineNo
		}
		if strings.Contains(lower, "gluetype") && strings.Contains(lower, "gluesource") {
			bodyAt = lineNo
		}
		if suspiciousScript(line) {
			payloadAt = lineNo
		}
		if lineNo-glueAt < 8 && lineNo-payloadAt < 8 {
			d.finding(path, "可疑 GLUE 任务", "任务日志同时记录 GLUE 脚本类型与可疑命令", high)
		}
		if lineNo-runAt < 8 && lineNo-bodyAt < 8 {
			score := medium
			if lineNo-payloadAt < 8 || containsAny(lower, "unauthenticated", "no token") {
				score = high
			}
			d.finding(path, "可疑执行器 /run 请求", "执行器请求携带 GLUE 脚本字段，需核对调用者与任务执行结果", score)
		}
		lineNo++
	}
}

func yamlSettings(content string) (map[string]string, bool) {
	var y yaml.Node
	if err := yaml.Unmarshal([]byte(content), &y); err != nil {
		return nil, false
	}
	values := make(map[string]string)
	var visit func(*yaml.Node, string, int)
	visit = func(node *yaml.Node, prefix string, depth int) {
		if depth == 0 {
			return
		}
		switch node.Kind {
		case yaml.DocumentNode:
			for _, child := range node.Content {
				visit(child, prefix, depth-1)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				key := node.Content[i].Value
				if prefix != "" {
					key = prefix + "." + key
				}
				visit(node.Content[i+1], key, depth-1)
			}
		case yaml.ScalarNode:
			if node.Tag == "!!null" {
				values[prefix] = ""
			} else {
				values[prefix] = node.Value
			}
		}
	}
	visit(&y, "", 24)
	return values, true
}
