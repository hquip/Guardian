//go:build linux

package collector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CollectReverseShell 实时检测反弹 shell：shell 进程的 stdin/stdout/stderr 指向 socket。
func CollectReverseShell() []PersistenceItem {
	shells := map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "ash": true}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []PersistenceItem
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm := ""
		if c, e2 := os.ReadFile("/proc/" + e.Name() + "/comm"); e2 == nil {
			comm = trimRight(string(c))
		}
		if !shells[comm] {
			continue
		}
		sockFds := 0
		for _, fd := range []string{"0", "1", "2"} {
			if tgt, e3 := os.Readlink("/proc/" + e.Name() + "/fd/" + fd); e3 == nil && strings.HasPrefix(tgt, "socket:") {
				sockFds++
			}
		}
		if sockFds == 0 {
			continue
		}
		var r riskAccumulator
		r.add(70, "shell 进程的标准输入/输出绑定到 socket（典型反弹 shell，"+strconv.Itoa(sockFds)+" 个 std fd 为 socket）")
		out = append(out, newPersist("反弹shell", comm+" (PID "+e.Name()+")", procCmdline(e.Name()), "/proc/"+e.Name(), r))
	}
	return out
}

// CollectEbpf 枚举已加载的 eBPF 程序与 pinned 对象（现代内核级 rootkit/后门可能驻留其中）。
func CollectEbpf() []PersistenceItem {
	txt := runCmd("bpftool", "prog", "show")
	var out []PersistenceItem
	if strings.TrimSpace(txt) != "" {
		count, suspicious := 0, 0
		for _, l := range strings.Split(txt, "\n") {
			low := strings.ToLower(l)
			if strings.Contains(low, " type ") {
				count++
			}
			if strings.Contains(low, "kprobe") || strings.Contains(low, "tracepoint") ||
				strings.Contains(low, "lsm") || strings.Contains(low, "xdp") || strings.Contains(low, "tracing") {
				suspicious++
			}
		}
		if count > 0 {
			var r riskAccumulator
			r.add(10, "系统加载了 "+strconv.Itoa(count)+" 个 eBPF 程序")
			if suspicious > 0 {
				r.add(25, strconv.Itoa(suspicious)+" 个为 kprobe/tracepoint/lsm/xdp/tracing（可 hook 内核/网络，核实是否监控软件，警惕 eBPF 后门）")
			}
			out = append(out, newPersist("eBPF", "bpftool prog", strconv.Itoa(count)+" 个程序", "/sys/fs/bpf", r))
		}
	}
	if entries, err := os.ReadDir("/sys/fs/bpf"); err == nil && len(entries) > 0 {
		var r riskAccumulator
		r.add(20, "/sys/fs/bpf 存在 "+strconv.Itoa(len(entries))+" 个 pinned eBPF 对象（持久化驻留，核实来源）")
		out = append(out, newPersist("eBPF", "pinned 对象", strconv.Itoa(len(entries))+" 个", "/sys/fs/bpf", r))
	}
	return out
}

// immutableEligible 校验 lsattr 属性字段是否为合法的属性串（只含旗标字符），避免把目录头行/路径误当属性。
func immutableEligible(attrs string) bool {
	if len(attrs) < 5 || !strings.Contains(attrs, "i") {
		return false
	}
	for _, c := range attrs {
		if !strings.ContainsRune("-aAcCdDeFijmPsStTuNbE", c) {
			return false
		}
	}
	return true
}

// CollectHiddenImmutable 检测不可变(chattr +i)文件与异常隐藏文件后门。
// 不用 lsattr -R 递归（会扫进 node_modules/go 等海量目录产生噪音），改为只查关键敏感文件 + 关键目录的直接子项。
func CollectHiddenImmutable() []PersistenceItem {
	var out []PersistenceItem
	targets := []string{
		"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/crontab",
		"/etc/ld.so.preload", "/etc/ssh/sshd_config", "/etc/rc.local", "/etc/hosts", "/etc/resolv.conf",
	}
	for _, home := range homeDirs() {
		targets = append(targets, filepath.Join(home, ".ssh", "authorized_keys"),
			filepath.Join(home, ".bashrc"), filepath.Join(home, ".profile"))
	}
	for _, d := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/usr/local/bin",
		"/usr/local/sbin", "/tmp", "/dev/shm", "/var/tmp", "/etc/update-motd.d", "/var/www"} {
		targets = append(targets, globFiles(d)...)
	}
	seen := map[string]bool{}
	for _, p := range targets {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if _, err := os.Stat(p); err != nil {
			continue
		}
		txt := strings.TrimSpace(runCmd("lsattr", "-d", p))
		if txt == "" || strings.HasPrefix(txt, "lsattr:") {
			continue
		}
		f := strings.Fields(txt)
		if len(f) < 2 || !immutableEligible(f[0]) {
			continue
		}
		var r riskAccumulator
		r.add(40, "文件被设为不可变(chattr +i)（攻击者常锁定后门防删/防改，核实是否应如此）")
		out = append(out, newPersist("不可变文件", filepath.Base(p), f[0]+" "+p, p, r))
		if len(out) > 60 {
			break
		}
	}
	for _, dir := range []string{"/tmp", "/dev/shm", "/var/tmp", "/run"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			n := e.Name()
			if n == "." || n == ".." {
				continue
			}
			weird := n == "..." || n == ".. " || strings.HasPrefix(n, "...") ||
				strings.HasPrefix(n, ". ") || strings.HasPrefix(n, " ") ||
				(strings.HasPrefix(n, ".") && strings.Trim(n, ". ") == "")
			if !weird {
				continue
			}
			var r riskAccumulator
			r.add(45, "可写目录下异常隐藏命名（'...'/前导空格，典型藏匿后门/载荷）")
			out = append(out, newPersist("隐藏文件", n, filepath.Join(dir, n), dir, r))
		}
	}
	return out
}
