package action

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var allowedLinuxCronDirs = []string{
	"/etc/cron.d",
	"/etc/cron.hourly",
	"/etc/cron.daily",
	"/etc/cron.weekly",
	"/etc/cron.monthly",
}

// resolveLinuxTaskAction 把传入的 Linux 计划任务标识解析为安全的操作类型：
//   - "timer"：systemd timer 单元名（如 `foo.timer` 或 `systemd-timer:foo.timer`）
//   - "cronfile"：位于标准系统 cron 目录下的单个文件（禁止路径穿越与目录本身）
func resolveLinuxTaskAction(name string) (kind, target string, err error) {
	raw := strings.TrimSpace(name)
	if raw == "" || strings.Contains(raw, "..") || strings.ContainsAny(raw, "\x00\r\n") {
		return "", "", fmt.Errorf("非法计划任务标识: %s", name)
	}
	if strings.HasPrefix(raw, "systemd-timer:") {
		unit := strings.TrimSpace(strings.TrimPrefix(raw, "systemd-timer:"))
		if unit == "" || strings.ContainsAny(unit, "/\\ ") {
			return "", "", fmt.Errorf("非法 systemd timer 名称: %s", name)
		}
		if !strings.HasSuffix(unit, ".timer") {
			unit += ".timer"
		}
		return "timer", unit, nil
	}
	if strings.HasSuffix(raw, ".timer") && !strings.ContainsAny(raw, "/\\ ") {
		return "timer", raw, nil
	}
	clean := filepath.ToSlash(filepath.Clean(raw))
	for _, dir := range allowedLinuxCronDirs {
		if strings.HasPrefix(clean, dir+"/") {
			rest := strings.TrimPrefix(clean, dir+"/")
			if rest != "" && !strings.Contains(rest, "/") {
				return "cronfile", clean, nil
			}
		}
	}
	return "", "", fmt.Errorf("Linux 计划任务仅支持 systemd *.timer 单元或 %s 下的单个文件，收到: %s", strings.Join(allowedLinuxCronDirs, "/"), name)
}

// isAllowedDarwinLaunchPlist 校验路径是否位于 macOS 标准的 LaunchAgents / LaunchDaemons 目录下。
func isAllowedDarwinLaunchPlist(path, home string) (string, bool) {
	raw := strings.TrimSpace(path)
	if raw == "" || strings.Contains(raw, "..") || strings.ContainsAny(raw, "\x00\r\n") {
		return "", false
	}
	clean := filepath.ToSlash(filepath.Clean(raw))
	if !strings.HasSuffix(strings.ToLower(clean), ".plist") {
		return "", false
	}
	allowed := []string{"/Library/LaunchDaemons", "/Library/LaunchAgents"}
	if h := strings.TrimSpace(home); h != "" {
		allowed = append(allowed, filepath.ToSlash(filepath.Clean(filepath.Join(h, "Library", "LaunchAgents"))))
	}
	for _, dir := range allowed {
		if strings.HasPrefix(clean, dir+"/") {
			rest := strings.TrimPrefix(clean, dir+"/")
			if rest != "" && !strings.Contains(rest, "/") {
				return clean, true
			}
		}
	}
	return "", false
}

func deleteLinuxScheduledTask(name string) error {
	kind, target, err := resolveLinuxTaskAction(name)
	if err != nil {
		return err
	}
	if kind == "timer" {
		return run("systemctl", "disable", "--now", target)
	}
	fi, err := os.Lstat(target)
	if err != nil {
		return fmt.Errorf("无法访问计划任务文件 %s: %w", target, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("拒绝删除非普通文件（可能是目录或符号链接）: %s", target)
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("删除 cron 文件失败（可能需要 root 权限）: %w", err)
	}
	return nil
}

func deleteDarwinScheduledTask(name string) error {
	home, _ := os.UserHomeDir()
	if plist, ok := isAllowedDarwinLaunchPlist(name, home); ok {
		fi, err := os.Lstat(plist)
		if err != nil {
			return fmt.Errorf("无法访问 Launch plist %s: %w", plist, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("拒绝删除非普通文件: %s", plist)
		}
		_ = run("launchctl", "bootout", "system", plist)
		if err := os.Remove(plist); err != nil {
			return fmt.Errorf("删除 plist 失败（可能需要 root 权限）: %w", err)
		}
		return nil
	}
	target, err := darwinLaunchTarget(name)
	if err != nil {
		return err
	}
	return run("launchctl", "bootout", target)
}
