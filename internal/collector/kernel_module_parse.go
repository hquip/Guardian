package collector

import (
	"path"
	"strings"
)

func parseModulesDep(text string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		file, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		file = strings.TrimSpace(file)
		name := path.Base(file)
		for _, suffix := range []string{".ko.zst", ".ko.xz", ".ko.gz", ".ko"} {
			if stem, ok := strings.CutSuffix(name, suffix); ok && stem != "" {
				out[strings.ReplaceAll(stem, "-", "_")] = file
				break
			}
		}
	}
	return out
}

func parseProcModules(text string) map[string]bool {
	out := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 {
			out[fields[0]] = fields[4] == "Live"
		}
	}
	return out
}
