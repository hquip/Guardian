package shared

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"guardian/model"
)

type MacHome struct{ User, Path string }

func MacHomes(src model.SourceScope) []MacHome {
	const source = "macOS 本地账号家目录"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-list", "/Users", "NFSHomeDirectory").Output()
	if err != nil {
		src.Unavailable(source, fmt.Sprintf("dscl: %v", err))
	}
	homes := []MacHome{{"root", "/var/root"}}
	seen := map[string]bool{"/var/root": true}
	for _, line := range strings.Split(string(data), "\n") {
		i := strings.IndexAny(line, " \t")
		if i < 1 {
			continue
		}
		name, home := line[:i], filepath.Clean(strings.TrimSpace(line[i:]))
		if strings.HasPrefix(name, "_") || !filepath.IsAbs(home) || home == "/" || home == "/var/empty" || seen[home] {
			continue
		}
		seen[home] = true
		homes = append(homes, MacHome{name, home})
	}
	if err == nil {
		src.Read(source, len(homes), "")
	}
	return homes
}
