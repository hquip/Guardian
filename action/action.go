// Package action 实现授权范围内的应急处置动作：结束进程、隔离文件、封禁 / 解封 IP、
// 禁用 / 启用 / 删除账号、删除服务 / 计划任务、主机网络隔离 / 解除隔离。
// 均为高危操作，调用方（Web 端）需做二次确认。
//
// 三条贯穿本包的约定：
//   - 会造成不可逆损害的动作在执行前必须有硬护栏，且护栏按稳定标识判定（SID / UID / 镜像路径），
//     不按用户可控的名字字面量判定；同时不能误伤本工具的正常用途（清除伪装成系统进程的样本、
//     隔离被替换植入的系统二进制、删除 UID=0 的影子账号）。
//   - 改动系统状态的动作要幂等且可逆：重复执行不叠加规则，并提供成对的还原操作。
//   - 调用方要经 Do 包裹动作以留下审计痕迹（见 audit.go）：本包的动作在事后看与攻击者的
//     破坏行为难以区分，没有审计日志就说不清「这个服务是谁删的」。
package action

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/process"

	"guardian/oscodec"
)

var (
	reUser  = regexp.MustCompile(`^[A-Za-z0-9_.\-$]{1,64}$`)
	reName  = regexp.MustCompile(`^[A-Za-z0-9_.\-\\/ ]{1,128}$`)
	reUnsfe = regexp.MustCompile(`[^\p{L}\p{N}._-]+`)
)

// criticalWinProcs 被结束会立即触发 BugCheck（蓝屏）或使系统无法登录的 Windows 核心进程。
var criticalWinProcs = map[string]bool{
	"csrss.exe":    true,
	"wininit.exe":  true,
	"winlogon.exe": true,
	"services.exe": true,
	"smss.exe":     true,
	"lsass.exe":    true,
	"lsaiso.exe":   true,
}

// criticalUnixProcs 被结束会导致内核 panic 或系统失控的 Unix 核心进程。
var criticalLinuxProcs = map[string]bool{
	"systemd":  true,
	"init":     true,
	"kthreadd": true,
	"launchd":  true,
}

// KillProcess 结束指定 PID 的进程。
func KillProcess(pid int32) error {
	if err := otGuardError("结束进程"); err != nil {
		return err
	}
	if pid <= 4 {
		return fmt.Errorf("拒绝结束系统关键进程 PID=%d", pid)
	}
	p, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("进程不存在或已退出: %w", err)
	}
	if reason := criticalProcessReason(p); reason != "" {
		return fmt.Errorf("拒绝结束 PID=%d：%s", pid, reason)
	}
	if err := p.Kill(); err != nil {
		return fmt.Errorf("结束进程失败（可能需要管理员/root 权限）: %w", err)
	}
	return nil
}

// criticalProcessReason 拦截系统核心进程，返回拒绝原因（空串表示可结束）。
//
// 只拦「真身」：进程名命中核心进程清单、且可执行文件确实位于系统目录时才拒绝。攻击者常用
// csrss.exe 之类的名字把载荷伪装落地在临时目录，那种仍然允许结束——识别并清除伪装系统进程
// 正是本工具的用途之一，按名字一刀切会把这条路堵死。
func criticalProcessReason(p *process.Process) string {
	name, err := p.Name()
	if err != nil || name == "" {
		return ""
	}
	lower := strings.ToLower(name)
	if runtime.GOOS != "windows" {
		if criticalLinuxProcs[lower] {
			return lower + " 是系统核心进程，结束会导致系统失控"
		}
		return ""
	}
	if !criticalWinProcs[lower] {
		return ""
	}
	exe, err := p.Exe()
	if err != nil || exe == "" {
		// 读不到镜像路径就无法区分真身与伪装。这几个进程一旦误杀立即蓝屏，从严拒绝，
		// 由人工确认路径后用其它手段处理。
		return lower + " 是系统核心进程，且无法确认镜像路径；结束真身会立即蓝屏，请人工核实后处理"
	}
	if inWindowsSystemDir(exe) {
		return lower + "（" + exe + "）是系统核心进程，结束会立即触发蓝屏"
	}
	return ""
}

// inWindowsSystemDir 判断可执行文件是否位于 Windows 系统目录（System32 / SysWOW64）。
func inWindowsSystemDir(exe string) bool {
	root := normWinPath(os.Getenv("SystemRoot"))
	if root == "" {
		root = "c:/windows"
	}
	e := normWinPath(exe)
	return strings.HasPrefix(e, root+"/system32/") || strings.HasPrefix(e, root+"/syswow64/")
}

// normWinPath 把 Windows 路径统一成小写正斜杠形式以便比较。
// 这里不用 filepath.ToSlash：它在非 Windows 编译目标上对反斜杠是空操作，会让路径判定失效。
func normWinPath(p string) string {
	return strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
}

// QuarantineFile 把可疑文件移动到隔离目录（~/Guardian-Quarantine），返回隔离后路径。
func QuarantineFile(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("路径为空")
	}
	// 用 Lstat 而非 Stat：Stat 会跟随符号链接，隔离一个指向 /etc/shadow 的软链会把真实文件搬走。
	fi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("文件不存在或无法访问: %w", err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("不能隔离目录，仅支持单个文件")
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		return "", fmt.Errorf("%s 是符号链接（指向 %s）；请确认后直接隔离目标文件", path, target)
	}
	if reason := criticalFileReason(path); reason != "" {
		return "", fmt.Errorf("拒绝隔离 %s：%s", path, reason)
	}

	dir := quarantineDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, fmt.Sprintf("%s-%s.quarantine",
		time.Now().Format("20060102-150405"), sanitize(filepath.Base(path))))

	if err := os.Rename(path, dest); err != nil {
		if cpErr := copyFile(path, dest); cpErr != nil {
			return "", fmt.Errorf("隔离失败（可能文件被占用或权限不足）：移动失败 %v；复制失败 %w", err, cpErr)
		}
		if rmErr := os.Remove(path); rmErr != nil {
			return dest, fmt.Errorf("已复制到隔离区，但删除原文件失败: %w", rmErr)
		}
	}
	_ = os.WriteFile(dest+".origin.txt", []byte(path+"\n"), 0o600)
	return dest, nil
}

// criticalFileReason 拦截移走即导致系统无法启动/无法登录的文件，返回拒绝原因（空串表示可隔离）。
//
// 只列真正致命的少数几个。被替换植入的系统二进制（ps/ls/netstat/sshd 等）仍然允许隔离——
// 那是本工具明确支持的取证动作，整个系统目录一律拦掉反而会挡住正常用法。
func criticalFileReason(path string) string {
	p := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	if runtime.GOOS == "windows" {
		root := normWinPath(os.Getenv("SystemRoot"))
		if root == "" {
			root = "c:/windows"
		}
		p = normWinPath(filepath.Clean(path))
		for _, rel := range []string{
			"/system32/ntdll.dll", "/system32/kernel32.dll", "/system32/hal.dll",
			"/system32/ntoskrnl.exe", "/system32/winload.exe",
			"/system32/config/sam", "/system32/config/system", "/system32/config/software",
		} {
			if p == root+rel {
				return "系统核心文件，移走会导致系统无法启动"
			}
		}
		return ""
	}
	switch p {
	case "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/fstab":
		return "系统核心配置，移走会导致无法登录或无法启动"
	}
	return ""
}

// banRuleName Windows 防火墙里 Guardian 封禁规则的统一命名，解封时按名删除。
func banRuleName(ip string) string { return "Guardian-Block-" + ip }

// BanIP 用系统防火墙封禁指定 IP（Windows: netsh；Linux: iptables/ip6tables；macOS: pfctl anchor）。可重复执行不会堆叠规则。
func BanIP(ip string) error {
	ip = strings.TrimSpace(ip)
	addr := net.ParseIP(ip)
	if addr == nil {
		return fmt.Errorf("非法 IP: %s", ip)
	}
	switch runtime.GOOS {
	case "windows":
		name := banRuleName(ip)
		// 先删同名旧规则：netsh 允许规则重名，重复封禁同一 IP 会越堆越多，
		// 既拖慢防火墙匹配，解封时也无从判断是否删净。
		_ = run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name)
		if err := run("netsh", "advfirewall", "firewall", "add", "rule", "name="+name, "dir=in", "action=block", "remoteip="+ip); err != nil {
			return err
		}
		return run("netsh", "advfirewall", "firewall", "add", "rule", "name="+name, "dir=out", "action=block", "remoteip="+ip)
	case "linux":
		tables := iptablesForIP(addr)
		if err := ensureDropRule(tables, "INPUT", "-s", addr.String()); err != nil {
			return err
		}
		return ensureDropRule(tables, "OUTPUT", "-d", addr.String())
	case "darwin":
		return darwinBanIP(addr.String())
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动防火墙封禁", runtime.GOOS)
	}
}

// UnbanIP 解除对指定 IP 的防火墙封禁，是 BanIP 的逆操作（误封跳板机/内网网段时用来回滚）。
func UnbanIP(ip string) error {
	ip = strings.TrimSpace(ip)
	addr := net.ParseIP(ip)
	if addr == nil {
		return fmt.Errorf("非法 IP: %s", ip)
	}
	switch runtime.GOOS {
	case "windows":
		// delete rule 会一并删掉同名的入站与出站规则。
		return run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+banRuleName(ip))
	case "linux":
		tables := iptablesForIP(addr)
		removed := dropRuleAll(tables, "INPUT", "-s", addr.String()) + dropRuleAll(tables, "OUTPUT", "-d", addr.String())
		if removed == 0 {
			return fmt.Errorf("未找到 %s 的封禁规则（可能已解封，或由其它方式封禁）", ip)
		}
		return nil
	case "darwin":
		return darwinUnbanIP(addr.String())
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动防火墙解封", runtime.GOOS)
	}
}

func iptablesForIP(ip net.IP) string {
	if runtime.GOOS == "linux" && ip.To4() == nil {
		return "ip6tables"
	}
	return "iptables"
}

// ensureDropRule 幂等地追加一条 iptables DROP 规则：已存在则跳过，避免重复封禁堆叠。
func ensureDropRule(tables, chain, flag, ip string) error {
	if exec.Command(tables, "-C", chain, flag, ip, "-j", "DROP").Run() == nil {
		return nil
	}
	return run(tables, "-A", chain, flag, ip, "-j", "DROP")
}

// dropRuleAll 反复删除同一条 iptables 规则直到不再存在，返回删除条数。
// 循环是为了清掉历史版本重复封禁留下的多条相同规则。
func dropRuleAll(tables, chain, flag, ip string) int {
	n := 0
	for i := 0; i < 64; i++ {
		if exec.Command(tables, "-D", chain, flag, ip, "-j", "DROP").Run() != nil {
			break
		}
		n++
	}
	return n
}

// DisableAccount 禁用（锁定）账号（Windows: net user /active:no；Linux: usermod -L；macOS: pwpolicy -disableuser）。
func DisableAccount(user string) error {
	if !reUser.MatchString(user) {
		return fmt.Errorf("非法用户名: %s", user)
	}
	switch runtime.GOOS {
	case "windows":
		return run("net", "user", user, "/active:no")
	case "linux":
		return run("usermod", "-L", user)
	case "darwin":
		return run("pwpolicy", "-u", user, "-disableuser")
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动禁用账号", runtime.GOOS)
	}
}

// EnableAccount 启用（解锁）账号（Windows: net user /active:yes；Linux: usermod -U；macOS: pwpolicy -enableuser）。
// 用于恢复被误禁用的账号，或排查中临时启用。
func EnableAccount(user string) error {
	if !reUser.MatchString(user) {
		return fmt.Errorf("非法用户名: %s", user)
	}
	switch runtime.GOOS {
	case "windows":
		return run("net", "user", user, "/active:yes")
	case "linux":
		return run("usermod", "-U", user)
	case "darwin":
		return run("pwpolicy", "-u", user, "-enableuser")
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动启用账号", runtime.GOOS)
	}
}

// DeleteAccount 删除账号（Windows: net user /delete；Linux: userdel；macOS: dscl . -delete，保留 home 供取证）。
func DeleteAccount(user string) error {
	if !reUser.MatchString(user) {
		return fmt.Errorf("非法用户名: %s", user)
	}
	if reason := criticalAccountReason(user); reason != "" {
		return fmt.Errorf("拒绝删除关键账号 %s：%s", user, reason)
	}
	switch runtime.GOOS {
	case "windows":
		return run("net", "user", user, "/delete")
	case "linux":
		return run("userdel", user)
	case "darwin":
		return run("dscl", ".", "-delete", "/Users/"+user)
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动删除账号", runtime.GOOS)
	}
}

// DeleteService 删除/停用服务（Windows: sc delete；Linux: systemctl disable --now；macOS: launchctl bootout）。
func DeleteService(name string) error {
	if !reName.MatchString(name) {
		return fmt.Errorf("非法服务名: %s", name)
	}
	switch runtime.GOOS {
	case "windows":
		// 必须先停：对运行中的服务直接 sc delete 只会标记为「待删除」，要重启才真正消失，
		// 而界面会显示执行成功，造成「以为清掉了、其实后门还在跑」的误判。
		_ = run("sc", "stop", name)
		time.Sleep(2 * time.Second) // 等服务响应停止请求；sc stop 是异步的
		return run("sc", "delete", name)
	case "linux":
		return run("systemctl", "disable", "--now", name)
	case "darwin":
		target, err := darwinLaunchTarget(name)
		if err != nil {
			return err
		}
		return run("launchctl", "bootout", target)
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动停用服务", runtime.GOOS)
	}
}

// DeleteScheduledTask 删除计划任务（Windows: schtasks /delete；Linux: systemd *.timer 或标准 cron 目录文件；macOS: launchctl bootout / 受限 Launch plist）。
func DeleteScheduledTask(name string) error {
	if !reName.MatchString(name) {
		return fmt.Errorf("非法任务名: %s", name)
	}
	switch runtime.GOOS {
	case "windows":
		return run("schtasks", "/delete", "/tn", name, "/f")
	case "linux":
		return deleteLinuxScheduledTask(name)
	case "darwin":
		return deleteDarwinScheduledTask(name)
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动删除计划任务", runtime.GOOS)
	}
}

// isolateChain Linux 隔离规则集中挂在这条独立链上：解除时整链摘除即可干净回滚，
// 也不必改动 INPUT/OUTPUT 的默认策略（改默认策略会覆盖用户原有的防火墙配置）。
const isolateChain = "GUARDIAN-ISOLATE"

const disableIPv6Path = "/proc/sys/net/ipv6/conf/all/disable_ipv6"

const isolateRules = `set -e
"$1" -N "$2" 2>/dev/null || true
"$1" -F "$2"
"$1" -A "$2" -i lo -j ACCEPT
"$1" -A "$2" -o lo -j ACCEPT
"$1" -A "$2" -j DROP
"$1" -C INPUT -j "$2" 2>/dev/null || "$1" -I INPUT 1 -j "$2"
"$1" -C OUTPUT -j "$2" 2>/dev/null || "$1" -I OUTPUT 1 -j "$2"`

// while 循环是为了清掉历史版本重复隔离可能留下的多条跳转规则。
const removeIsolationRules = `while "$1" -D INPUT -j "$2" 2>/dev/null; do :; done
while "$1" -D OUTPUT -j "$2" 2>/dev/null; do :; done
"$1" -F "$2" 2>/dev/null || true
"$1" -X "$2" 2>/dev/null || true`

// firewallBackup Windows 隔离前导出的完整防火墙策略，解除隔离时原样导入还原。
func firewallBackup() string { return filepath.Join(stateDir(), "firewall-before-isolate.wfw") }

// IsolateHost 主机网络隔离：用系统防火墙阻断进出站流量（切断 C2/横向/外传），保留本地回环。
// 高危：会切断该主机的远程连接(含 RDP/远程访问 Guardian)；隔离前请确保有本地/控制台通道。
//
// 可重复执行：Linux 每次重建独立链，Windows 隔离前先导出原策略，
// 因此不会像逐条 -A 追加那样越点越多，UnisolateHost 也能还原到隔离前的状态。
func IsolateHost() error {
	if err := otGuardError("网络隔离"); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		if err := os.MkdirAll(stateDir(), 0o700); err != nil {
			return err
		}
		// 已存在备份说明上一次隔离还没解除，保留最早那份「隔离前策略」，不要用已隔离的状态覆盖它。
		if _, err := os.Stat(firewallBackup()); os.IsNotExist(err) {
			if err := run("netsh", "advfirewall", "export", firewallBackup()); err != nil {
				return fmt.Errorf("导出当前防火墙策略失败，已中止隔离（避免事后无法还原）: %w", err)
			}
		}
		return run("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound")
	case "linux":
		return runIsolationRules(true, disableIPv6Path)
	case "darwin":
		return darwinIsolateHost(true)
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动主机网络隔离", runtime.GOOS)
	}
}

// UnisolateHost 解除主机隔离，回到隔离前的防火墙状态。
func UnisolateHost() error {
	switch runtime.GOOS {
	case "windows":
		backup := firewallBackup()
		if _, err := os.Stat(backup); err != nil {
			// 没有备份（隔离由旧版本或手工执行）：只能退回系统默认策略，可能与用户原配置不同。
			if err := run("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"); err != nil {
				return err
			}
			return fmt.Errorf("未找到隔离前的策略备份，已恢复为系统默认策略（阻止入站/允许出站）；如原先有自定义防火墙配置请自行核对")
		}
		if err := run("netsh", "advfirewall", "import", backup); err != nil {
			return err
		}
		_ = os.Remove(backup)
		return nil
	case "linux":
		return runIsolationRules(false, disableIPv6Path)
	case "darwin":
		return darwinIsolateHost(false)
	default:
		return fmt.Errorf("当前平台(%s)暂不支持自动解除主机网络隔离", runtime.GOOS)
	}
}

func runIsolationRules(isolate bool, disablePath string) error {
	apply := func(script, tables string) error {
		return run("sh", "-c", script, "guardian-isolate", tables, isolateChain)
	}
	script := removeIsolationRules
	if isolate {
		script = isolateRules
	}
	v4Err := apply(script, "iptables")
	if runtime.GOOS != "linux" || (isolate && v4Err != nil) {
		return v4Err
	}
	failIPv6 := func(err error) error {
		if isolate {
			return errors.Join(err, apply(removeIsolationRules, "iptables"))
		}
		return errors.Join(v4Err, err)
	}
	ip6tables, err := exec.LookPath("ip6tables")
	if errors.Is(err, exec.ErrNotFound) {
		if data, readErr := os.ReadFile(disablePath); readErr == nil && strings.TrimSpace(string(data)) == "1" {
			return v4Err
		}
		return failIPv6(fmt.Errorf("IPv6 is not disabled and ip6tables was not found: %w", err))
	}
	if err != nil {
		return failIPv6(err)
	}
	probe := exec.Command(ip6tables, "-S")
	probe.Env = append(os.Environ(), "LC_ALL=C")
	if output, err := probe.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(output))
		low := strings.ToLower(msg)
		if strings.Contains(low, "address family not supported") || strings.Contains(low, "protocol not supported") {
			return v4Err
		}
		return failIPv6(fmt.Errorf("ip6tables -S: %w: %s", err, msg))
	}
	if err := apply(script, ip6tables); err != nil {
		if isolate {
			err = errors.Join(err, apply(removeIsolationRules, ip6tables))
		}
		return failIPv6(err)
	}
	return v4Err
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		// 命令输出在中文 Windows 上是 OEM 代码页(GBK)，需转 UTF-8 否则错误信息乱码。
		msg := strings.TrimSpace(oscodec.Console(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s 执行失败（可能需要管理员/root 权限）: %s", name, msg)
	}
	return nil
}

func quarantineDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return filepath.Join(home, "Guardian-Quarantine")
}

// stateDir 存放处置动作需要跨次调用保留的状态（如隔离前的防火墙策略备份）。
func stateDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return filepath.Join(home, ".guardian")
}

func sanitize(name string) string {
	name = reUnsfe.ReplaceAllString(name, "_")
	if name == "" {
		return "file"
	}
	return name
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
