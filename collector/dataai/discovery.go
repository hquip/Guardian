package dataai

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/shirou/gopsutil/v3/process"
)

const (
	activeID = iota
	rabbitID
	rocketID
	kafkaID
	elasticID
	hadoopID
	jupyterID
	ollamaID
)

func joinPatterns(roots []string, suffixes ...string) []string {
	var patterns []string
	for _, root := range roots {
		if localPath(root) {
			for _, suffix := range suffixes {
				patterns = append(patterns, filepath.Join(root, filepath.FromSlash(suffix)))
			}
		}
	}
	return patterns
}

func servicePaths() []service {
	home, _ := os.UserHomeDir()
	homes := []string{home, "/root", "/home/*"}
	active := service{name: "ActiveMQ", logs: []string{"/var/log/activemq/*.log"}}
	for _, root := range []string{"/opt/activemq*", "/opt/apache-activemq*", "/usr/local/activemq*", "/var/lib/activemq", "/var/lib/artemis-instance", os.Getenv("ACTIVEMQ_HOME"), os.Getenv("ACTIVEMQ_BASE"), os.Getenv("ARTEMIS_INSTANCE")} {
		addActiveRoot(&active, root)
	}
	active.configs = append(active.configs, activeConfigs([]string{"/etc/activemq", "/etc/activemq/conf", "/etc/artemis"})...)
	rabbit := service{
		name: "RabbitMQ", configs: joinPatterns([]string{"/etc/rabbitmq"}, "rabbitmq.conf", "rabbitmq.config", "advanced.config", "enabled_plugins", "conf.d/*.conf"),
		logs: []string{"/var/log/rabbitmq/*.log", "/var/log/rabbitmq/log/*.log"}, extras: []string{"/var/lib/rabbitmq/.erlang.cookie"},
	}
	rocket := service{name: "RocketMQ", logs: append([]string{"/var/log/rocketmq/*.log"}, joinPatterns(homes, "logs/rocketmqlogs/*.log")...)}
	for _, root := range []string{"/opt/rocketmq*", "/usr/local/rocketmq*", os.Getenv("ROCKETMQ_HOME")} {
		rocket.configs = append(rocket.configs, joinPatterns([]string{root}, "conf/broker.conf", "conf/plain_acl.yml")...)
	}
	rocket.configs = append(rocket.configs, joinPatterns([]string{"/etc/rocketmq"}, "broker.conf", "plain_acl.yml")...)
	kafka := service{
		name: "Kafka", configs: joinPatterns([]string{"/etc/kafka", "/opt/kafka*/config", "/usr/local/kafka*/config", filepath.Join(os.Getenv("KAFKA_HOME"), "config")},
			"server.properties", "kraft/server.properties", "connect-distributed.properties", "connect-standalone.properties"),
		logs: []string{"/var/log/kafka/*.log", "/opt/kafka*/logs/*.log", "/usr/local/kafka*/logs/*.log"},
	}
	elastic := service{
		name: "Elasticsearch", configs: joinPatterns([]string{"/etc/elasticsearch", "/opt/elasticsearch*/config", "/usr/share/elasticsearch/config", os.Getenv("ES_PATH_CONF")}, "elasticsearch.yml"),
		logs: []string{"/var/log/elasticsearch/*.log", "/opt/elasticsearch*/logs/*.log"},
	}
	hadoopRoots := []string{"/etc/hadoop/conf", "/opt/hadoop*/etc/hadoop", "/usr/local/hadoop*/etc/hadoop", os.Getenv("HADOOP_CONF_DIR")}
	hadoopRoots = append(hadoopRoots, joinPatterns([]string{os.Getenv("HADOOP_HOME")}, "etc/hadoop")...)
	hadoop := service{
		name: "Hadoop", configs: joinPatterns(hadoopRoots, "core-site.xml", "yarn-site.xml"),
		logs: []string{"/var/log/hadoop*/*.log", "/opt/hadoop*/logs/*.log"},
	}
	jupyter := service{name: "Jupyter", logs: []string{"/var/log/jupyter*.log"}}
	jupyterDirs := append([]string{"/etc/jupyter", os.Getenv("JUPYTER_CONFIG_DIR")}, joinPatterns(homes, ".jupyter")...)
	jupyter.configs = joinPatterns(jupyterDirs, "jupyter*_config.py", "jupyter*_config.json")
	jupyter.extras = append(joinPatterns(jupyterDirs, "*.ipynb"), joinPatterns(homes, ".local/share/jupyter/runtime/nbserver-*.json", ".local/share/jupyter/runtime/jpserver-*.json")...)
	jupyter.extras = append(jupyter.extras, joinPatterns([]string{os.Getenv("JUPYTER_RUNTIME_DIR")}, "nbserver-*.json", "jpserver-*.json")...)
	ollama := service{
		name: "Ollama", configs: []string{"/etc/systemd/system/ollama.service", "/etc/systemd/system/ollama.service.d/*.conf", "/usr/lib/systemd/system/ollama.service"},
		logs: append([]string{"/var/log/ollama*.log", "/usr/share/ollama/.ollama/logs/server.log"}, joinPatterns(homes, ".ollama/logs/server.log")...),
	}
	return []service{active, rabbit, rocket, kafka, elastic, hadoop, jupyter, ollama}
}

func activeConfigs(dirs []string) []string {
	return joinPatterns(dirs, "jetty-realm.properties", "users.properties", "jetty.xml", "activemq.xml", "artemis-users.properties", "broker.xml")
}

func addActiveRoot(s *service, root string) {
	s.configs = append(s.configs, activeConfigs(joinPatterns([]string{root}, "conf", "etc"))...)
	s.logs = append(s.logs, joinPatterns([]string{root}, "data/activemq.log", "data/audit.log", "log/activemq.log", "log/artemis.log", "log/audit.log")...)
	s.extras = append(s.extras, joinPatterns([]string{root}, "webapps")...)
}

func identify(args []string) int {
	if len(args) == 0 {
		return -1
	}
	exe := strings.TrimSuffix(strings.ToLower(filepath.Base(args[0])), ".exe")
	switch exe {
	case "beam.smp":
		for _, arg := range args[1:] {
			if strings.Contains(strings.ToLower(arg), "rabbit") {
				return rabbitID
			}
		}
	case "jupyter-notebook", "jupyter-lab", "jupyterhub", "jupyter-server", "jupyter":
		return jupyterID
	case "ollama":
		for _, arg := range args[1:] {
			if arg == "serve" || arg == "server" {
				return ollamaID
			}
		}
	}
	for _, arg := range args[1:] {
		switch {
		case strings.HasPrefix(arg, "-Dactivemq.home="), strings.HasPrefix(arg, "-Dactivemq.base="),
			strings.HasPrefix(arg, "-Dartemis.instance="), arg == "org.apache.activemq.artemis.boot.Artemis":
			return activeID
		case arg == "org.apache.rocketmq.namesrv.NamesrvStartup", arg == "org.apache.rocketmq.broker.BrokerStartup":
			return rocketID
		case arg == "kafka.Kafka", kafkaConnectClass(arg):
			return kafkaID
		case arg == "org.elasticsearch.bootstrap.Elasticsearch", arg == "org.elasticsearch.server/org.elasticsearch.bootstrap.Elasticsearch":
			return elasticID
		case arg == "org.apache.hadoop.yarn.server.resourcemanager.ResourceManager", arg == "org.apache.hadoop.hdfs.server.namenode.NameNode", arg == "org.apache.hadoop.yarn.server.nodemanager.NodeManager":
			return hadoopID
		case strings.HasPrefix(exe, "python"):
			script := filepath.Base(arg)
			if script == "jupyter-lab" || script == "jupyter-notebook" || script == "jupyterhub" || script == "jupyter-server" ||
				arg == "jupyterlab" || arg == "notebook" || arg == "jupyter_server" {
				return jupyterID
			}
		}
	}
	return -1
}

func (c *check) discoverProcesses(all []service) {
	const source = "服务进程发现"
	ps, err := process.Processes()
	if err != nil {
		c.fileError(source, err)
		return
	}
	count := 0
	for i, p := range ps {
		if i == 4096 {
			c.src.HitLimit(source, i, "达到服务进程数上限")
			return
		}
		args, err := p.CmdlineSlice()
		if err != nil {
			if !os.IsNotExist(err) {
				c.fileError(pidSource(p), err)
			}
			continue
		}
		if len(args) == 0 {
			continue
		}
		count++
		id := identify(args)
		if id < 0 {
			continue
		}
		env := map[string]string{}
		entries, err := p.Environ()
		if err != nil {
			c.fileError(pidSource(p)+" 环境", err)
		} else {
			for _, entry := range entries {
				key, value, ok := strings.Cut(entry, "=")
				if ok {
					env[key] = value
				}
			}
			c.src.Read(pidSource(p)+" 环境", 1, "")
		}
		target := check{src: c.src, name: all[id].name}
		target.processConfig(id, &all[id], args, env, pidSource(p), p.Cwd)
		c.items = append(c.items, target.items...)
		c.src.Read(pidSource(p)+" 命令行", 1, "")
	}
	c.src.Read(source, count, "")
}

func (c *check) processConfig(id int, s *service, args []string, env map[string]string, source string, cwd func() (string, error)) {
	workDir := func() string {
		if cwd == nil {
			return ""
		}
		dir, err := cwd()
		if err != nil {
			c.fileError(source+" 工作目录", err)
			return ""
		}
		if !localPath(dir) {
			return ""
		}
		return dir
	}
	resolve := func(path string) string {
		if path == "" || filepath.IsAbs(path) {
			return path
		}
		dir := workDir()
		if dir == "" {
			return ""
		}
		return filepath.Join(dir, path)
	}
	kv := func(prefix string) []string {
		var out []string
		for i, arg := range args {
			if value, ok := strings.CutPrefix(arg, prefix+"="); ok {
				out = append(out, resolve(value))
			} else if arg == prefix && i+1 < len(args) {
				out = append(out, resolve(args[i+1]))
			}
		}
		return out
	}
	switch id {
	case activeID:
		for _, key := range []string{"ACTIVEMQ_HOME", "ACTIVEMQ_BASE", "ARTEMIS_INSTANCE"} {
			addActiveRoot(s, resolve(env[key]))
		}
		for _, key := range []string{"-Dactivemq.home", "-Dactivemq.base", "-Dartemis.instance"} {
			for _, root := range kv(key) {
				addActiveRoot(s, root)
			}
		}
	case rabbitID:
		for _, path := range append(kv("-config"), resolve(env["RABBITMQ_CONFIG_FILE"]), resolve(env["RABBITMQ_ADVANCED_CONFIG_FILE"]), resolve(env["RABBITMQ_ENABLED_PLUGINS_FILE"])) {
			if localPath(path) {
				if filepath.Ext(path) == "" && filepath.Base(path) != "enabled_plugins" {
					s.configs = append(s.configs, path+".config", path+".conf")
				} else {
					s.configs = append(s.configs, path)
				}
			}
		}
		s.configs = append(s.configs, joinPatterns([]string{resolve(env["RABBITMQ_CONFIG_FILES"])}, "*.conf")...)
		s.extras = append(s.extras, joinPatterns([]string{env["HOME"]}, ".erlang.cookie")...)
		s.logs = append(s.logs, joinPatterns([]string{env["RABBITMQ_LOG_BASE"]}, "*.log")...)
	case rocketID:
		s.configs = append(s.configs, joinPatterns([]string{env["ROCKETMQ_HOME"]}, "conf/broker.conf", "conf/plain_acl.yml")...)
		for _, path := range kv("-c") {
			if localPath(path) {
				for _, arg := range args {
					if arg == "org.apache.rocketmq.broker.BrokerStartup" {
						s.configs = append(s.configs, path, filepath.Join(filepath.Dir(path), "plain_acl.yml"))
						break
					}
				}
			}
		}
		s.logs = append(s.logs, joinPatterns([]string{env["HOME"]}, "logs/rocketmqlogs/*.log")...)
	case kafkaID:
		for i, arg := range args {
			connect := kafkaConnectClass(arg)
			if (arg == "kafka.Kafka" || connect) && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				if path := resolve(args[i+1]); localPath(path) && (connect || strings.HasSuffix(path, ".properties")) {
					if connect {
						if s.kafkaConnectConfigs == nil {
							s.kafkaConnectConfigs = make(map[string]bool)
						}
						s.kafkaConnectConfigs[filepath.Clean(path)] = true
					}
					s.configs = append(s.configs, path)
				}
			}
		}
	case elasticID:
		roots := append(kv("-Des.path.conf"), resolve(env["ES_PATH_CONF"]))
		s.configs = append(s.configs, joinPatterns(roots, "elasticsearch.yml")...)
		keys := []string{"xpack.security.enabled", "http.host", "network.host", "script.inline", "script.dynamic", "script.groovy.sandbox.enabled"}
		overrides := make(map[string]string)
		for _, key := range keys {
			if value, ok := env[key]; ok {
				overrides[key] = value
			}
			dockerKey := "ES_SETTING_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
			if value, ok := env[dockerKey]; ok {
				overrides[key] = value
			}
		}
		for i, arg := range args {
			if arg == "-E" && i+1 < len(args) {
				arg += args[i+1]
			}
			if raw, ok := strings.CutPrefix(arg, "-E"); ok {
				if key, value, ok := strings.Cut(raw, "="); ok {
					overrides[key] = value
				}
			}
		}
		if len(overrides) > 0 {
			cfg := make(map[string]string)
			paths := joinPatterns(roots, "elasticsearch.yml")
			if len(paths) == 0 {
				paths = joinPatterns(append(append(kv("-Des.path.home"), env["ES_HOME"]), "/usr/share/elasticsearch"), "config/elasticsearch.yml")
			}
			for _, path := range paths {
				if b, _, ok := c.read(path, configLimit, false); ok {
					cfg = settings(b, ":")
					break
				}
			}
			for key, value := range overrides {
				cfg[key] = value
			}
			c.elasticSettings(source, cfg)
		}
	case hadoopID:
		roots := append(kv("--config"), resolve(env["HADOOP_CONF_DIR"]))
		roots = append(roots, joinPatterns([]string{env["HADOOP_HOME"]}, "etc/hadoop")...)
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-classpath" || args[i] == "-cp" {
				for _, path := range filepath.SplitList(args[i+1]) {
					if strings.HasSuffix(filepath.ToSlash(path), "/etc/hadoop") || strings.HasSuffix(filepath.ToSlash(path), "/hadoop/conf") {
						roots = append(roots, resolve(path))
					}
				}
			}
		}
		s.configs = append(s.configs, joinPatterns(roots, "core-site.xml", "yarn-site.xml")...)
		s.logs = append(s.logs, joinPatterns([]string{env["HADOOP_LOG_DIR"]}, "*.log")...)
	case jupyterID:
		homeConfig := filepath.Join(env["HOME"], ".jupyter")
		userConfig := resolve(env["JUPYTER_CONFIG_DIR"])
		if userConfig == "" {
			userConfig = homeConfig
		}
		patterns := joinPatterns([]string{userConfig}, "jupyter*_config.py", "jupyter*_config.json")
		processConfigs := append(joinPatterns([]string{"/etc/jupyter"}, "jupyter*_config.py", "jupyter*_config.json"), patterns...)
		if paths := kv("--config"); len(paths) > 0 {
			processConfigs = nil
			path := paths[len(paths)-1]
			if localPath(path) {
				processConfigs = []string{path}
				s.configs = append(s.configs, path)
			}
		} else {
			s.configs = append(s.configs, patterns...)
		}
		s.extras = append(s.extras, joinPatterns([]string{env["JUPYTER_RUNTIME_DIR"], filepath.Join(env["HOME"], ".local", "share", "jupyter", "runtime")}, "nbserver-*.json", "jpserver-*.json")...)
		cli := jupyterArgs(args)
		s.extras = append(s.extras, joinPatterns([]string{workDir(), resolve(jupyterPositionalRoot(args))}, "*.ipynb")...)
		s.extras = append(s.extras, jupyterNotebookPatterns(cli, resolve)...)
		passwords := make(map[string]string)
		c.configs(service{configs: processConfigs}, func(path string, b []byte) {
			cfg := c.jupyterConfig(path, b)
			s.extras = append(s.extras, jupyterNotebookPatterns(cfg, resolve)...)
			for _, key := range []string{"password", "hashed_password"} {
				if value, present := cfg[key]; present {
					passwords[key] = value
				}
			}
		})
		for key, value := range passwords {
			if _, set := cli[key]; !set {
				cli[key] = value
			}
		}
		c.jupyterSettings(source, cli)
	case ollamaID:
		s.logs = append(s.logs, joinPatterns([]string{env["HOME"]}, ".ollama/logs/server.log")...)
		if c.ollamaSettings(source, env) {
			s.extras = append(s.extras, source)
		}
	}
}
