package shared

import (
	"path"
	"strings"
)

func WinEvidencePath(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), `/`, `\`))
}

func WinEvidenceBase(s string) string {
	return path.Base(strings.ReplaceAll(WinEvidencePath(s), `\`, "/"))
}

func WinEvidenceWritable(s string) bool {
	s = WinEvidencePath(s)
	for _, marker := range []string{`\users\`, `\appdata\`, `\temp\`, `\downloads\`, `\programdata\`, `%temp%`, `%tmp%`, `%appdata%`, `%localappdata%`, `%userprofile%`} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return strings.HasPrefix(strings.Trim(s, `"`), `\\`)
}

const (
	WinSCMEventFilter       = "SCM Event Log Filter"
	WinSCMEventFilterPath   = `__EventFilter.Name="` + WinSCMEventFilter + `"`
	WinSCMEventConsumer     = "SCM Event Log Consumer"
	WinSCMEventConsumerPath = `NTEventLogEventConsumer.Name="` + WinSCMEventConsumer + `"`
)
