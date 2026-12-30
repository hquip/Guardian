package persistence

import (
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

type macPlist map[string]any

func parseMacPlist(r io.Reader) (macPlist, error) {
	var root struct {
		XMLName xml.Name `xml:"plist"`
		Dict    *struct {
			Inner string `xml:",innerxml"`
		} `xml:"dict"`
	}
	d := xml.NewDecoder(r)
	if err := d.Decode(&root); err != nil {
		return nil, err
	}
	if root.Dict == nil {
		return nil, fmt.Errorf("plist 缺少根字典")
	}
	if _, err := d.Token(); err != io.EOF {
		// Whitespace or comments after the root are permitted.
		for err == nil {
			_, err = d.Token()
		}
		if err != io.EOF {
			return nil, err
		}
	}
	return readMacDict(xml.NewDecoder(strings.NewReader(root.Dict.Inner)), xml.Name{}, 0)
}

func readMacDict(d *xml.Decoder, end xml.Name, depth int) (macPlist, error) {
	out := macPlist{}
	for {
		s, err := nextMacValue(d, end)
		if err != nil || s == nil {
			return out, err
		}
		if s.Name.Local != "key" {
			return nil, fmt.Errorf("plist 字典缺少键")
		}
		var key string
		if err := d.DecodeElement(&key, s); err != nil {
			return nil, err
		}
		value, err := nextMacValue(d, end)
		if err != nil {
			return nil, err
		}
		if value == nil || value.Name.Local == "key" {
			return nil, fmt.Errorf("plist 键 %q 缺少值", key)
		}
		out[key], err = readMacValue(d, value, depth+1)
		if err != nil {
			return nil, err
		}
	}
}

func nextMacValue(d *xml.Decoder, end xml.Name) (*xml.StartElement, error) {
	for {
		token, err := d.Token()
		if err == io.EOF && end.Local == "" {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := token.(type) {
		case xml.StartElement:
			return &t, nil
		case xml.EndElement:
			if t.Name == end {
				return nil, nil
			}
		}
	}
}

func readMacValue(d *xml.Decoder, s *xml.StartElement, depth int) (any, error) {
	if depth > 32 {
		return nil, fmt.Errorf("plist 嵌套过深")
	}
	switch s.Name.Local {
	case "dict":
		return readMacDict(d, s.Name, depth)
	case "array":
		var values []string
		for {
			start, err := nextMacValue(d, s.Name)
			if err != nil {
				return nil, err
			}
			if start == nil {
				return values, nil
			}
			value, err := readMacValue(d, start, depth+1)
			if err != nil {
				return nil, err
			}
			if str, ok := value.(string); ok {
				values = append(values, str)
			}
		}
	case "true", "false":
		return s.Name.Local == "true", d.Skip()
	case "integer":
		var value string
		if err := d.DecodeElement(&value, s); err != nil {
			return nil, err
		}
		return strconv.ParseInt(strings.TrimSpace(value), 0, 64)
	case "string":
		var value string
		err := d.DecodeElement(&value, s)
		return value, err
	default:
		return nil, d.Skip()
	}
}

func (p macPlist) str(k string) string {
	s, _ := p[k].(string)
	return s
}

func macPersistence(category, name, cmd, location, user string, score int, reasons ...string) model.PersistenceItem {
	return model.PersistenceItem{Category: category, Name: name, Command: cmd, Location: location, User: user, RiskScore: score, RiskLevel: shared.LevelFromScore(score), RiskReasons: reasons}
}

func macLaunchItem(p macPlist, category, path, user string) model.PersistenceItem {
	name := p.str("Label")
	if name == "" {
		name = filepath.Base(path)
	}
	program := p.str("Program")
	args, _ := p["ProgramArguments"].([]string)
	cmd := strings.Join(args, " ")
	if program != "" && (len(args) == 0 || args[0] != program) {
		cmd = strings.TrimSpace(program + " " + cmd)
	}
	var details []string
	for _, key := range []string{"RunAtLoad", "KeepAlive", "WatchPaths", "StartInterval"} {
		if value, ok := p[key]; ok && value != nil {
			details = append(details, fmt.Sprintf("%s=%v", key, value))
		}
	}
	env, _ := p["EnvironmentVariables"].(macPlist)
	for _, key := range slices.Sorted(maps.Keys(env)) {
		if key == "DYLD_INSERT_LIBRARIES" {
			details = append(details, key+"="+env.str(key))
		} else {
			details = append(details, "EnvironmentVariables:"+key)
		}
	}
	score := 15
	if _, ok := env["DYLD_INSERT_LIBRARIES"]; ok {
		score = 80
		details = append(details, "DYLD_INSERT_LIBRARIES 动态库注入")
	} else if reason := shared.MacSuspiciousCommand(cmd); reason != "" {
		score = 75
		details = append(details, reason)
	}
	return macPersistence(category, name, cmd, path, user, score, details...)
}

func parseMacScript(s, category, path, user string, suspiciousOnly bool) []model.PersistenceItem {
	var out []model.PersistenceItem
	for i, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		reason := shared.MacSuspiciousCommand(line)
		if suspiciousOnly && reason == shared.MacRiskyPathReason && !macScriptRunsPath(line) {
			reason = ""
		}
		if suspiciousOnly && reason == "" {
			continue
		}
		score := 15
		if reason != "" {
			score = 75
		}
		item := macPersistence(category, fmt.Sprintf("%s:%d", filepath.Base(path), i+1), line, path, user, score)
		if reason != "" {
			item.RiskReasons = []string{reason}
		}
		out = append(out, item)
	}
	return out
}

func macScriptRunsPath(line string) bool {
	for _, cmd := range strings.FieldsFunc(line, func(r rune) bool { return r == ';' || r == '&' || r == '|' }) {
		fields := strings.Fields(cmd)
		for len(fields) > 0 {
			switch fields[0] {
			case "if", "then", "do", "else", "elif", "!", "nohup":
				fields = fields[1:]
				continue
			case "exec":
				fields = macExecCommandFields(fields[1:])
				continue
			}
			break
		}
		if len(fields) == 0 {
			continue
		}
		switch filepath.Base(fields[0]) {
		case "source", ".", "eval", "command", "sh", "bash", "zsh", "python", "python3", "perl", "ruby", "env":
			if len(fields) > 1 && !strings.HasPrefix(fields[1], "${ZDOTDIR:-$HOME}/.zkbd/") {
				return true
			}
		default:
			p := strings.Trim(fields[0], "\"'")
			if !strings.Contains(p, "=") && strings.Contains(p, "/") && shared.MacRiskyExecutionPath(strings.TrimPrefix(p, "~/")) {
				return true
			}
		}
	}
	return false
}

func macExecCommandFields(fields []string) []string {
	for len(fields) > 0 {
		switch fields[0] {
		case "--":
			return fields[1:]
		case "-c", "-l":
			fields = fields[1:]
		case "-a":
			if len(fields) < 2 {
				return nil
			}
			fields = fields[2:]
		default:
			return fields
		}
	}
	return nil
}
