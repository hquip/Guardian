package forensics

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	logConfigPath            = regexp.MustCompile("\"(/[^\"\n]+)\"|'(/[^'\n]+)'|(/[^\\s{};,]+)")
	rsyslogFile              = regexp.MustCompile("\\bfile\\s*=\\s*[\"']([^\"']+)[\"']")
	rsyslogAction            = regexp.MustCompile("(?i)\\baction\\s*\\(")
	syslogNGFile             = regexp.MustCompile("\\bfile\\s*\\(\\s*[\"']([^\"']+)[\"']")
	rsyslogAuth              = regexp.MustCompile("(?i)\\bauth(?:priv)?\\b")
	syslogNGAuthDestination  = regexp.MustCompile("(?is)\\bdestination\\s+(\\w*auth\\w*)\\s*\\{[^}]*\\}")
	syslogNGDestination      = regexp.MustCompile("(?is)\\bdestination\\s+(\\w+)\\s*\\{([^}]*)\\}")
	syslogNGRoute            = regexp.MustCompile("(?is)\\blog\\s*\\{([^}]*)\\}")
	syslogNGRouteDestination = regexp.MustCompile("(?i)\\bdestination\\s*\\(\\s*(\\w+)\\s*\\)")
	syslogNGFilter           = regexp.MustCompile("(?is)\\bfilter\\s+(\\w+)\\s*\\{([^}]*)\\}")
	syslogNGRouteFilter      = regexp.MustCompile("(?i)\\bfilter\\s*\\(\\s*(\\w+)\\s*\\)")
)

func configLogLines(config string) []string {
	var lines []string
	for raw := range strings.SplitSeq(config, "\n") {
		var quote rune
	line:
		for i, ch := range raw {
			switch {
			case ch == quote:
				quote = 0
			case quote == 0 && (ch == '\'' || ch == '"'):
				quote = ch
			case quote == 0 && ch == '#':
				raw = raw[:i]
				break line
			}
		}
		if line := strings.TrimSpace(raw); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func logConfigValue(value string) string {
	return strings.Trim(strings.TrimSpace(value), "\"'")
}

func addConfigLog(logs []DiscoveredLog, path, origin, hint string) []DiscoveredLog {
	if filepath.IsAbs(path) && !strings.ContainsAny(path, "\x00\r\n") {
		return append(logs, DiscoveredLog{Path: path, Origin: origin, Hint: hint})
	}
	return logs
}

func parseAuditdLogConfig(config, origin string) []DiscoveredLog {
	var logs []DiscoveredLog
	for _, line := range configLogLines(config) {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "log_file") {
			logs = addConfigLog(nil, logConfigValue(value), origin, "auditd")
		}
	}
	return logs
}

func parseRsyslogLogConfig(config, origin string) []DiscoveredLog {
	var logs []DiscoveredLog
	var action string
	authBlock := false
	addAction := func(rule string) {
		// Ignore forwarding actions and other modules with a "file" parameter.
		if !strings.Contains(strings.ToLower(rule), "omfile") {
			return
		}
		hint := "unknown"
		if start := rsyslogAction.FindStringIndex(rule); authBlock || (start != nil && rsyslogAuth.MatchString(rule[:start[0]])) {
			hint = "auth"
		}
		for _, m := range rsyslogFile.FindAllStringSubmatch(rule, -1) {
			logs = addConfigLog(logs, m[1], origin, hint)
		}
	}
	for _, line := range configLogLines(config) {
		if strings.HasPrefix(line, "if ") && strings.HasSuffix(line, "{") {
			authBlock = rsyslogAuth.MatchString(line)
		} else if strings.HasPrefix(line, "}") {
			authBlock = false
		}
		if action != "" || rsyslogAction.MatchString(line) {
			action += " " + line
			start := rsyslogAction.FindStringIndex(action)
			if strings.Contains(action[start[1]:], ")") {
				addAction(action)
				action = ""
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.Contains(fields[0], ".") || strings.HasPrefix(fields[0], "$") {
			continue
		}
		hint := "unknown"
		if rsyslogAuth.MatchString(fields[0]) {
			hint = "auth"
		}
		_, target, _ := strings.Cut(line, fields[0])
		target = strings.TrimPrefix(strings.TrimSpace(target), "-")
		if m := logConfigPath.FindStringSubmatch(target); m != nil && strings.HasPrefix(target, m[0]) {
			logs = addConfigLog(logs, firstLogPath(m), origin, hint)
		}
	}
	return logs
}

func firstLogPath(match []string) string {
	for _, value := range match[1:] {
		if value != "" {
			return value
		}
	}
	return ""
}

func parseSyslogNGLogConfig(config, origin string) []DiscoveredLog {
	return syslogNGConfigLogs(config, origin, syslogNGAuthPaths(config))
}

func syslogNGAuthPaths(config string) map[string]bool {
	config = strings.Join(configLogLines(config), "\n")
	authFilters, authDestinations := map[string]bool{}, map[string]bool{}
	for _, m := range syslogNGAuthDestination.FindAllStringSubmatch(config, -1) {
		authDestinations[m[1]] = true
	}
	for _, m := range syslogNGFilter.FindAllStringSubmatch(config, -1) {
		if rsyslogAuth.MatchString(m[2]) {
			authFilters[m[1]] = true
		}
	}
	for _, route := range syslogNGRoute.FindAllStringSubmatch(config, -1) {
		for _, filter := range syslogNGRouteFilter.FindAllStringSubmatch(route[1], -1) {
			if authFilters[filter[1]] {
				for _, dest := range syslogNGRouteDestination.FindAllStringSubmatch(route[1], -1) {
					authDestinations[dest[1]] = true
				}
			}
		}
	}
	paths := map[string]bool{}
	for _, dest := range syslogNGDestination.FindAllStringSubmatch(config, -1) {
		if authDestinations[dest[1]] {
			for _, m := range syslogNGFile.FindAllStringSubmatch(dest[2], -1) {
				paths[m[1]] = true
			}
		}
	}
	return paths
}

func syslogNGConfigLogs(config, origin string, authPaths map[string]bool) []DiscoveredLog {
	var logs []DiscoveredLog
	for _, m := range syslogNGFile.FindAllStringSubmatch(strings.Join(configLogLines(config), "\n"), -1) {
		hint := "unknown"
		if authPaths[m[1]] {
			hint = "auth"
		}
		logs = addConfigLog(logs, m[1], origin, hint)
	}
	return logs
}

func parseLogrotateLogConfig(config, origin string) []DiscoveredLog {
	var logs []DiscoveredLog
	var header string
	inBlock := false
	for _, line := range configLogLines(config) {
		if inBlock {
			if strings.HasPrefix(line, "}") {
				inBlock = false
			}
			continue
		}
		if line[0] == '/' || line[0] == '"' || line[0] == '\'' || header != "" {
			h, rest, ok := strings.Cut(line, "{")
			header += " " + h
			if ok {
				for _, m := range logConfigPath.FindAllStringSubmatch(header, -1) {
					if path := firstLogPath(m); filepath.IsAbs(path) {
						logs = append(logs, DiscoveredLog{Path: path, Origin: origin, Hint: "unknown", glob: true})
					}
				}
				header = ""
				inBlock = !strings.Contains(rest, "}")
			}
		}
	}
	return logs
}

func parseSupervisorLogConfig(config, origin string) []DiscoveredLog {
	var logs []DiscoveredLog
	for _, line := range configLogLines(config) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "logfile", "stdout_logfile", "stderr_logfile":
			logs = addConfigLog(logs, logConfigValue(value), origin, "app")
		}
	}
	return logs
}

func parseSystemdLogConfig(config, origin string) []DiscoveredLog {
	var logs []DiscoveredLog
	for _, line := range configLogLines(config) {
		key, value, ok := strings.Cut(line, "=")
		if !ok || (strings.TrimSpace(key) != "StandardOutput" && strings.TrimSpace(key) != "StandardError") {
			continue
		}
		kind, path, _ := strings.Cut(logConfigValue(value), ":")
		if kind == "file" || kind == "append" {
			logs = addConfigLog(logs, logConfigValue(path), origin, "app")
		}
	}
	return logs
}

func parseDockerLogConfig(config string) (string, error) {
	var d struct {
		DataRoot string `json:"data-root"`
	}
	err := json.Unmarshal([]byte(config), &d)
	if filepath.IsAbs(d.DataRoot) && err == nil {
		return d.DataRoot, nil
	}
	return "/var/lib/docker", err
}

func parseProcessLogArgs(cmdline, origin, cwd string) []DiscoveredLog {
	var logs []DiscoveredLog
	resolvePath := func(value string) string {
		if value != "" && !filepath.IsAbs(value) && filepath.IsAbs(cwd) {
			return filepath.Join(cwd, value)
		}
		return value
	}
	args := strings.Split(cmdline, "\x00")
	for i := 1; i < len(args); i++ {
		key, value, equals := strings.Cut(args[i], "=")
		switch key {
		case "-Dlogging.file.path":
			if equals && value != "" {
				logs = addConfigLog(logs, filepath.Join(resolvePath(value), "spring.log"), origin, "app")
			}
		case "-Dlogging.file.name", "--log-file", "--logfile", "-logfile":
			if !equals && key != "-Dlogging.file.name" && i+1 < len(args) {
				i++
				value = args[i]
			}
			logs = addConfigLog(logs, resolvePath(value), origin, "app")
		}
	}
	return logs
}
