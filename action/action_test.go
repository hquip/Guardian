package action

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// 只测不产生副作用的判定逻辑：这些函数正是「按下按钮之前」的最后一道闸，
// 放行错误会直接毁掉被排查的机器。真正执行 netsh/iptables/net user 的路径不在测试范围内。

func TestSanitizeKeepsUnicodeFilename(t *testing.T) {
	if got := sanitize("勒索说明.txt"); got != "勒索说明.txt" {
		t.Errorf("中文文件名被抹平，隔离区将看不出原文件是什么: got %q", got)
	}
	if got := sanitize("evil shell;rm -rf.php"); strings.ContainsAny(got, ` ;/\`) {
		t.Errorf("路径分隔符与 shell 元字符必须清理干净: got %q", got)
	}
	if got := sanitize(""); got != "file" {
		t.Errorf("空名字应回退为 file, got %q", got)
	}
}

func TestInWindowsSystemDir(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	cases := map[string]bool{
		`C:\Windows\System32\csrss.exe`:           true,
		`c:\windows\system32\csrss.exe`:           true,
		`C:\WINDOWS\SYSTEM32\CSRSS.EXE`:           true,
		`C:\Windows\SysWOW64\csrss.exe`:           true,
		`C:\Users\v\AppData\Local\Temp\csrss.exe`: false,
		`C:\Windows\Temp\csrss.exe`:               false,
		`C:\Windows\System32Fake\csrss.exe`:       false,
	}
	for p, want := range cases {
		if got := inWindowsSystemDir(p); got != want {
			t.Errorf("inWindowsSystemDir(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestCriticalFileReason(t *testing.T) {
	var blocked, allowed string
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		blocked = filepath.Join(root, "System32", "ntdll.dll")
		allowed = filepath.Join(root, "System32", "evil.exe")
	} else {
		blocked = "/etc/shadow"
		allowed = "/usr/bin/ps"
	}
	if criticalFileReason(blocked) == "" {
		t.Errorf("%s 移走会导致系统起不来，应拒绝隔离", blocked)
	}
	// 被替换植入的系统二进制是本工具明确支持的取证目标，不能因为在系统目录里就一律拦掉。
	if r := criticalFileReason(allowed); r != "" {
		t.Errorf("%s 应允许隔离，却被拒: %s", allowed, r)
	}
}

func TestBanUnbanRejectInvalidIP(t *testing.T) {
	// 非法输入必须在 exec 之前就被挡下，否则拼进 netsh/iptables 参数。
	for _, bad := range []string{"", "   ", "not-an-ip", "1.2.3.4; rm -rf /", "10.0.0.1/24", "$(whoami)"} {
		if err := BanIP(bad); err == nil {
			t.Errorf("BanIP(%q) 应拒绝", bad)
		}
		if err := UnbanIP(bad); err == nil {
			t.Errorf("UnbanIP(%q) 应拒绝", bad)
		}
	}
}

func TestCriticalAccountReason(t *testing.T) {
	if r := criticalAccountReason("guardian-no-such-user-xyz"); r != "" {
		t.Errorf("不存在的账号不该被判为关键账号: %s", r)
	}

	if runtime.GOOS != "windows" {
		if criticalAccountReason("root") == "" {
			t.Error("root 应被识别为关键账号")
		}
		// Linux 用户名区分大小写：Root 是另一个账号。攻击者植入的 UID=0 影子账号
		// 也走这条路径，拦掉就等于挡死了本工具清理后门账号的核心用法。
		if r := criticalAccountReason("Root"); r != "" {
			t.Errorf("Root 与 root 是不同账号，不应拦截: %s", r)
		}
		return
	}

	variants := []string{"Administrator", "administrator", "ADMINISTRATOR"}
	reasons := make(map[string]string, len(variants))
	for _, n := range variants {
		reasons[n] = criticalAccountReason(n)
	}
	if reasons["Administrator"] == "" {
		t.Skip("本机内置管理员已改名或不可解析，跳过")
	}
	// 回归点：旧实现用 user == "Administrator" 字面量比较，而 Windows 账号名不区分大小写，
	// 传小写就能绕过保护把内置管理员删掉。
	for _, n := range variants {
		if reasons[n] == "" {
			t.Errorf("criticalAccountReason(%q) 为空：大小写变体绕过了关键账号保护", n)
		}
	}
}

func TestBanRuleNameStable(t *testing.T) {
	// BanIP 与 UnbanIP 必须用同一个规则名，否则封了解不掉。
	if BanRule, want := banRuleName("1.2.3.4"), "Guardian-Block-1.2.3.4"; BanRule != want {
		t.Errorf("banRuleName = %q, want %q", BanRule, want)
	}
}

func TestDarwinPFRulesAndIPListIdempotency(t *testing.T) {
	ips, changed := updateIPList(nil, "203.0.113.9", true)
	if !changed || len(ips) != 1 || ips[0] != "203.0.113.9" {
		t.Fatalf("first add = (%v, %v)", ips, changed)
	}
	// 重复封禁同一 IP 应幂等不堆叠。
	ips, changed = updateIPList(ips, "203.0.113.9", true)
	if changed || len(ips) != 1 {
		t.Fatalf("duplicate add = (%v, %v)", ips, changed)
	}
	ips, changed = updateIPList(ips, "2001:db8::1", true)
	if !changed || len(ips) != 2 {
		t.Fatalf("ipv6 add = (%v, %v)", ips, changed)
	}
	rules := renderPFBlockRules(ips)
	for _, want := range []string{
		"block drop quick from 203.0.113.9 to any",
		"block drop quick from any to 203.0.113.9",
		"block drop quick from 2001:db8::1 to any",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("pf rules missing %q:\n%s", want, rules)
		}
	}
	ips, changed = updateIPList(ips, "203.0.113.9", false)
	if !changed || len(ips) != 1 || ips[0] != "2001:db8::1" {
		t.Fatalf("remove = (%v, %v)", ips, changed)
	}
	if _, changed = updateIPList(ips, "198.51.100.2", false); changed {
		t.Error("removing non-existent IP should report changed=false")
	}
}

func TestDarwinLaunchTarget(t *testing.T) {
	if got, err := darwinLaunchTarget("com.evil.agent"); err != nil || got != "system/com.evil.agent" {
		t.Fatalf("label target = (%q, %v)", got, err)
	}
	if got, err := darwinLaunchTarget("gui/501/com.evil.agent"); err != nil || got != "gui/501/com.evil.agent" {
		t.Fatalf("gui target = (%q, %v)", got, err)
	}
	for _, bad := range []string{"", "../etc/passwd", "com.evil agent"} {
		if _, err := darwinLaunchTarget(bad); err == nil {
			t.Errorf("darwinLaunchTarget(%q) should fail", bad)
		}
	}
}

func TestResolveLinuxTaskAction(t *testing.T) {
	if kind, target, err := resolveLinuxTaskAction("evil.timer"); err != nil || kind != "timer" || target != "evil.timer" {
		t.Fatalf("timer = (%q, %q, %v)", kind, target, err)
	}
	if kind, target, err := resolveLinuxTaskAction("systemd-timer:evil"); err != nil || kind != "timer" || target != "evil.timer" {
		t.Fatalf("prefixed timer = (%q, %q, %v)", kind, target, err)
	}
	if kind, target, err := resolveLinuxTaskAction("/etc/cron.d/backdoor"); err != nil || kind != "cronfile" || target != "/etc/cron.d/backdoor" {
		t.Fatalf("cronfile = (%q, %q, %v)", kind, target, err)
	}
	for _, bad := range []string{
		"",
		"/etc/passwd",
		"/etc/cron.d/../passwd",
		"/etc/cron.d/sub/file",
		"/etc/cron.d",
		"evil;rm -rf /",
	} {
		if _, _, err := resolveLinuxTaskAction(bad); err == nil {
			t.Errorf("resolveLinuxTaskAction(%q) should reject", bad)
		}
	}
}

func TestIsAllowedDarwinLaunchPlist(t *testing.T) {
	if got, ok := isAllowedDarwinLaunchPlist("/Library/LaunchDaemons/com.evil.plist", "/Users/alice"); !ok || got != "/Library/LaunchDaemons/com.evil.plist" {
		t.Fatalf("LaunchDaemons plist rejected: %q %v", got, ok)
	}
	if got, ok := isAllowedDarwinLaunchPlist("/Users/alice/Library/LaunchAgents/com.evil.plist", "/Users/alice"); !ok || got == "" {
		t.Fatalf("user LaunchAgents plist rejected: %q %v", got, ok)
	}
	for _, bad := range []string{
		"/System/Library/LaunchDaemons/com.apple.plist",
		"/Library/LaunchDaemons/../etc/passwd.plist",
		"/Library/LaunchDaemons/notaplist.txt",
		"/tmp/evil.plist",
	} {
		if _, ok := isAllowedDarwinLaunchPlist(bad, "/Users/alice"); ok {
			t.Errorf("isAllowedDarwinLaunchPlist(%q) should reject", bad)
		}
	}
}
