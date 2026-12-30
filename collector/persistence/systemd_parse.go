package persistence

import (
	"slices"
	"strings"
)

type systemdSetting struct {
	key, value string
}

func parseSystemdSettings(text string) (service, timer []systemdSetting) {
	var section, pending string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			pending += strings.TrimRight(strings.TrimSuffix(line, "\\"), " \t") + " "
			continue
		}
		line = pending + line
		pending = ""
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch section {
		case "Service":
			switch k {
			case "ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "Environment", "EnvironmentFile":
				if v != "" {
					service = append(service, systemdSetting{k, v})
				}
			}
		case "Timer":
			switch k {
			case "OnCalendar", "OnBootSec", "OnUnitActiveSec", "OnStartupSec", "OnActiveSec", "OnUnitInactiveSec", "Unit":
				timer = append(timer, systemdSetting{k, v})
			}
		}
	}
	return service, timer
}

func systemdTimerSummary(name string, timer []systemdSetting, dropIn bool) string {
	unit := ""
	var schedule []systemdSetting
	for _, s := range timer {
		if s.key == "Unit" {
			unit = s.value
			continue
		}
		if s.value == "" {
			schedule = slices.DeleteFunc(schedule, func(prev systemdSetting) bool { return prev.key == s.key })
		}
		schedule = append(schedule, s)
	}
	var parts []string
	for _, setting := range schedule {
		if dropIn || setting.value != "" {
			parts = append(parts, setting.key+"="+setting.value)
		}
	}
	if unit == "" {
		if dropIn {
			return strings.Join(append(parts, "Unit 未在此片段指定"), "; ")
		}
		unit = strings.TrimSuffix(name, ".timer") + ".service"
	}
	return strings.Join(append(parts, "Unit="+unit), "; ")
}
