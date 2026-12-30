package collector

import (
	"time"

	"guardian/collector/shared"
)

const (
	forensicRecentDays = shared.ForensicRecentDays
	timelineDaysMax    = shared.TimelineDaysMax
)

func globFiles(dir string) []string      { return shared.GlobFiles(dir) }
func readHead(path string, n int) []byte { return shared.ReadHead(path, n) }
func readTextLines(path string) []string { return shared.ReadTextLines(path) }
func sha256File(path string, cache map[string]string) string {
	return shared.SHA256File(path, cache)
}
func fileSHA256(path string) string         { return shared.FileSHA256(path) }
func SetDefaultTimelineDays(d int)          { shared.SetDefaultTimelineDays(d) }
func ClampTimelineDays(days int) int        { return shared.ClampTimelineDays(days) }
func effectiveDays(days, fallback int) int  { return shared.EffectiveDays(days, fallback) }
func normDays(days int) int                 { return shared.NormDays(days) }
func fmtTime(t time.Time) string            { return shared.FmtTime(t) }
func withinDays(t time.Time, days int) bool { return shared.WithinDays(t, days) }
func truncate(s string, n int) string       { return shared.Truncate(s, n) }
