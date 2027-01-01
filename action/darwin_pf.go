package action

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"guardian/oscodec"
)

const (
	pfBlockAnchor   = "com.guardian/block"
	pfIsolateAnchor = "com.guardian/isolate"
	pfIsolateRules  = "pass quick on lo0 all\nblock drop all\n"
)

func pfBlockedIPsFile() string {
	return filepath.Join(stateDir(), "pf-blocked-ips.txt")
}

// updateIPList 幂等增删受管 IP 集合，返回规范化排序后的列表及是否发生变更。
func updateIPList(existing []string, ip string, add bool) ([]string, bool) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return existing, false
	}
	target := parsed.String()
	set := make(map[string]bool, len(existing)+1)
	for _, item := range existing {
		if p := net.ParseIP(strings.TrimSpace(item)); p != nil {
			set[p.String()] = true
		}
	}
	had := set[target]
	if add {
		set[target] = true
	} else {
		delete(set, target)
	}
	changed := (add && !had) || (!add && had)
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out, changed
}

// renderPFBlockRules 生成 macOS pf anchor 规则（双向丢弃受管清单中的 IP）。
func renderPFBlockRules(ips []string) string {
	var sb strings.Builder
	for _, ip := range ips {
		if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
			s := parsed.String()
			sb.WriteString("block drop quick from ")
			sb.WriteString(s)
			sb.WriteString(" to any\nblock drop quick from any to ")
			sb.WriteString(s)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// darwinLaunchTarget 将服务标签规范化为 launchctl bootout 所需的 domain-target。
func darwinLaunchTarget(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, " \t\r\n") {
		return "", fmt.Errorf("非法 macOS LaunchDaemon 标签: %s", name)
	}
	if strings.HasPrefix(name, "system/") || strings.HasPrefix(name, "gui/") || strings.HasPrefix(name, "user/") {
		return name, nil
	}
	return "system/" + strings.TrimPrefix(name, "/"), nil
}

func runWithStdin(stdin, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(oscodec.Console(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s 执行失败（可能需要 root 权限）: %s", name, msg)
	}
	return nil
}

func loadBlockedIPs(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var ips []string
	for _, line := range strings.Split(string(data), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			ips = append(ips, s)
		}
	}
	return ips
}

func saveBlockedIPs(path string, ips []string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	content := strings.Join(ips, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0o600)
}

func darwinBanIP(ip string) error {
	listPath := pfBlockedIPsFile()
	updated, _ := updateIPList(loadBlockedIPs(listPath), ip, true)
	rules := renderPFBlockRules(updated)
	if err := runWithStdin(rules, "pfctl", "-a", pfBlockAnchor, "-f", "-"); err != nil {
		return err
	}
	_ = run("pfctl", "-e")
	return saveBlockedIPs(listPath, updated)
}

func darwinUnbanIP(ip string) error {
	listPath := pfBlockedIPsFile()
	updated, changed := updateIPList(loadBlockedIPs(listPath), ip, false)
	if !changed {
		return fmt.Errorf("未找到 %s 的封禁规则（可能已解封，或由其它方式封禁）", ip)
	}
	if len(updated) == 0 {
		if err := run("pfctl", "-a", pfBlockAnchor, "-F", "all"); err != nil {
			return err
		}
	} else if err := runWithStdin(renderPFBlockRules(updated), "pfctl", "-a", pfBlockAnchor, "-f", "-"); err != nil {
		return err
	}
	return saveBlockedIPs(listPath, updated)
}

func darwinIsolateHost(isolate bool) error {
	if isolate {
		if err := runWithStdin(pfIsolateRules, "pfctl", "-a", pfIsolateAnchor, "-f", "-"); err != nil {
			return err
		}
		_ = run("pfctl", "-e")
		return nil
	}
	return run("pfctl", "-a", pfIsolateAnchor, "-F", "all")
}
