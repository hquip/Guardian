package persistence

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"guardian/collector/shared"
	"guardian/model"
)

const maxMacPersistBytes = 1 << 20

func CollectPersistence() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "自启项")
	var out []model.PersistenceItem
	report := func(path string, err error) {
		if !src.RecordFileErr(path, err, "") {
			src.Unavailable(path, err.Error())
		}
	}
	read := func(path string) ([]byte, bool) {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			report(path, err)
			return nil, false
		}
		file := os.NewFile(uintptr(fd), path)
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			report(path, err)
			return nil, false
		}
		if !info.Mode().IsRegular() {
			src.Unavailable(path, "不是常规文件")
			return nil, false
		}
		data, err := io.ReadAll(io.LimitReader(file, maxMacPersistBytes+1))
		if err != nil {
			report(path, err)
			return nil, false
		}
		if len(data) > maxMacPersistBytes {
			src.HitLimit(path, 0, "文件超过 1 MiB")
			return nil, false
		}
		return data, true
	}
	plist := func(path string) (macPlist, bool) {
		data, ok := read(path)
		if !ok {
			return nil, false
		}
		if bytes.HasPrefix(data, []byte("bplist00")) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "--", "-")
			cmd.Stdin = bytes.NewReader(data)
			xml, err := cmd.Output()
			if err != nil {
				report(path, fmt.Errorf("plutil: %w", err))
				return nil, false
			}
			if len(xml) > 4*maxMacPersistBytes {
				src.HitLimit(path, 0, "plist XML 超过 4 MiB")
				return nil, false
			}
			data = xml
		}
		p, err := parseMacPlist(bytes.NewReader(data))
		if err != nil {
			report(path, err)
			return nil, false
		}
		return p, true
	}
	list := func(dir string, fn func(string, os.DirEntry)) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			report(dir, err)
			return
		}
		for _, e := range entries {
			fn(filepath.Join(dir, e.Name()), e)
		}
		src.Read(dir, len(entries), "")
	}
	launch := func(dir, category, user string) {
		list(dir, func(path string, e os.DirEntry) {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".plist") {
				if p, ok := plist(path); ok {
					out = append(out, macLaunchItem(p, category, path, user))
					src.Read(path, 1, "")
				}
			}
		})
	}
	hooks := func(path, user string) {
		p, ok := plist(path)
		if !ok {
			return
		}
		n := 0
		for _, key := range []string{"LoginHook", "LogoutHook"} {
			cmd := p.str(key)
			if cmd == "" {
				continue
			}
			score := 35
			var reasons []string
			if reason := shared.MacSuspiciousCommand(cmd); reason != "" {
				score, reasons = 75, []string{reason}
			}
			out = append(out, macPersistence("macOS 登录钩子", key, cmd, path, user, score, reasons...))
			n++
		}
		src.Read(path, n, "")
	}
	script := func(path, category, user string, suspiciousOnly bool) {
		if data, ok := read(path); ok {
			items := parseMacScript(string(data), category, path, user, suspiciousOnly)
			out = append(out, items...)
			src.Read(path, len(items), "")
		}
	}
	launch("/Library/LaunchDaemons", "LaunchDaemon", "")
	launch("/Library/LaunchAgents", "LaunchAgent", "")
	hooks("/Library/Preferences/com.apple.loginwindow.plist", "")
	script("/etc/crontab", "macOS cron", "", false)
	list("/private/var/at/tabs", func(path string, e os.DirEntry) {
		if !e.IsDir() {
			script(path, "macOS cron", e.Name(), false)
		}
	})
	for _, interval := range []string{"daily", "weekly", "monthly"} {
		list(filepath.Join("/etc/periodic", interval), func(path string, e os.DirEntry) {
			if e.IsDir() {
				return
			}
			if data, ok := read(path); ok {
				score := 15
				items := parseMacScript(string(data), "macOS periodic", path, "", true)
				if len(items) == 0 {
					items = append(items, macPersistence("macOS periodic", e.Name(), path, path, "", score))
				}
				out = append(out, items...)
				src.Read(path, len(items), "")
			}
		})
	}
	for _, path := range []string{"/etc/profile", "/etc/zshenv", "/etc/zshrc", "/etc/bashrc"} {
		script(path, "macOS Shell 配置", "", true)
	}
	for _, home := range shared.MacHomes(src) {
		launch(filepath.Join(home.Path, "Library/LaunchAgents"), "LaunchAgent", home.User)
		hooks(filepath.Join(home.Path, "Library/Preferences/com.apple.loginwindow.plist"), home.User)
		for _, name := range []string{".zshenv", ".zshrc", ".zprofile", ".bash_profile", ".bashrc", ".profile"} {
			script(filepath.Join(home.Path, name), "macOS Shell 配置", home.User, true)
		}
	}
	for _, source := range []struct {
		path, category, suffix string
		score                  int
	}{
		{"/Library/StartupItems", "macOS StartupItem", "", 35},
		{"/Library/Security/SecurityAgentPlugins", "macOS 授权插件", "", 35},
		{"/etc/emond.d/rules", "macOS Emond 规则", ".plist", 35},
		{"/Library/Extensions", "macOS 第三方内核扩展", ".kext", 35},
	} {
		list(source.path, func(path string, e os.DirEntry) {
			if strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), source.suffix) {
				return
			}
			out = append(out, macPersistence(source.category, e.Name(), "", path, "", source.score))
		})
	}
	return shared.SortPersistence(out)
}
