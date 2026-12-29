package collector

import "strings"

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

func systemdTimerSummary(name string, timer []systemdSetting) string {
	unit := strings.TrimSuffix(name, ".timer") + ".service"
	var schedule []string
	for _, s := range timer {
		if s.key == "Unit" {
			unit = s.value
			if unit == "" {
				unit = strings.TrimSuffix(name, ".timer") + ".service"
			}
		} else {
			schedule = append(schedule, s.key+"="+s.value)
		}
	}
	return strings.Join(append(schedule, "Unit="+unit), "; ")
}
