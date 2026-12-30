//go:build linux

package collector

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// integrityTargets 重点校验的关键系统命令（Rootkit 常替换这些以隐藏进程/连接/文件/登录）。
var integrityTargets = []string{
	"/bin/ps", "/usr/bin/ps", "/bin/ls", "/usr/bin/ls",
	"/bin/netstat", "/usr/bin/netstat", "/bin/ss", "/usr/bin/ss",
	"/usr/bin/find", "/usr/bin/top", "/usr/bin/lsof", "/bin/cat", "/usr/bin/cat",
	"/usr/bin/who", "/usr/bin/w", "/usr/bin/last", "/usr/sbin/sshd",
	"/bin/login", "/usr/bin/login", "/bin/kill", "/usr/bin/kill",
	"/usr/bin/passwd", "/bin/bash", "/usr/bin/curl", "/usr/bin/wget",
	"/usr/bin/crontab", "/sbin/ip", "/usr/sbin/ip", "/bin/su", "/usr/bin/su",
}

// CollectIntegrity 校验关键系统命令是否被替换：优先 rpm -V，其次 dpkg -V；都不可用则返回空。
func CollectIntegrity() []IntegrityItem {
	src := SourceFor(DimIntegrity, "包管理器校验")
	if _, err := exec.LookPath("rpm"); err == nil {
		return integrityRPM(integrityTargets, src, runPackageCommand)
	}
	if _, err := exec.LookPath("dpkg"); err == nil {
		items, timedOut := integrityDpkg()
		if timedOut {
			src.HitLimit("dpkg -V", 0, "dpkg -V 执行超过 40s 超时，未能完成完整性校验")
		} else {
			src.Read("dpkg -V", len(items), "")
		}
		return items
	}
	src.MissingDep("rpm / dpkg", "未找到 rpm 或 dpkg，无法进行包管理器命令完整性校验")
	return nil
}

// runVerifyCmd 执行校验命令并返回 stdout。rpm/dpkg 发现差异时退出码非 0 但仍有有效输出，
// 因此只把「超时」视为失败。
func runVerifyCmd(timeout time.Duration, name string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, _ := exec.CommandContext(ctx, name, args...).Output()
	if ctx.Err() != nil {
		return "", false
	}
	return string(out), true
}

// newIntegrityItem 按 rpm/dpkg 校验标志位评分（'5'=内容变化最关键，missing=被删，'S'=大小变化）。
func newIntegrityItem(path, tool, flags string) IntegrityItem {
	item := IntegrityItem{Path: path, Issue: flags, Tool: tool}
	var r riskAccumulator
	switch {
	case strings.Contains(strings.ToLower(flags), "missing"):
		r.add(45, "关键命令文件缺失（被删除/替换）")
	case strings.Contains(flags, "5"):
		r.add(60, "内容(MD5/哈希)与软件包记录不符，疑似被替换植入后门")
	case strings.Contains(flags, "S"):
		r.add(25, "文件大小与软件包记录不符")
	}
	item.RiskLevel, item.RiskScore, item.RiskReasons = r.result()
	return item
}

func integrityRPM(targets []string, src SourceScope, run pkgRun) []IntegrityItem {
	var out []IntegrityItem
	seen := map[string]bool{}
	summary, detail := SourceRead, ""
	for _, path := range targets {
		path = rpmParentCanonicalPath(path)
		if seen[path] {
			continue
		}
		seen[path] = true
		res, state, note := run("rpm", "-Vf", "--noscripts", "--nodeps", "--", path)
		trimmed := strings.TrimSpace(res)
		if state == SourceNoPermission && (rpmUnowned(path, res) ||
			(trimmed == "error: file "+path+": No such file or directory" && rpmTargetAbsent(path))) {
			src.NotFound("rpm -V: "+path, "没有已安装的 RPM 软件包提供该目标")
			continue
		}
		if state == SourceRead || state == SourceNoPermission && trimmed != "" {
			valid, unreadable := true, false
			for _, line := range strings.Split(trimmed, "\n") {
				if line == "" {
					continue
				}
				flags, recorded, ok := rpmVerificationLine(line)
				if !ok {
					valid = false
					continue
				}
				if !rpmPathMatches(path, recorded) {
					continue
				}
				unreadable = unreadable || strings.Contains(flags, "?")
				if item := newIntegrityItem(path, "rpm -V", flags); item.RiskScore > 0 {
					out = append(out, item)
				}
			}
			if valid && !unreadable {
				continue
			}
			state, note = SourceNoPermission, "RPM 未能完整校验目标"
			if !valid && trimmed != "" {
				note += "：" + strings.SplitN(trimmed, "\n", 2)[0]
			}
		}
		src.Record("rpm -V: "+path, state, 0, note)
		if summary == SourceRead || summary == SourceHitLimit {
			summary, detail = state, note
		}
	}
	src.Record("rpm -V", summary, len(out), detail)
	return out
}

func rpmTargetAbsent(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err)
}

func rpmVerificationLine(line string) (flags, path string, ok bool) {
	flags, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
	if !ok || (flags != "missing" && (len(flags) != 9 || strings.Trim(flags, ".SM5DLUGTP?") != "")) {
		return "", "", false
	}
	i := strings.Index(" "+rest, " /")
	if i < 0 {
		return "", "", false
	}
	return flags, rest[i:], true
}

func integrityDpkg() ([]IntegrityItem, bool) {
	res, ok := runVerifyCmd(40*time.Second, "dpkg", "-V")
	if !ok {
		return nil, true
	}
	targets := map[string]bool{}
	for _, t := range integrityTargets {
		targets[t] = true
	}
	var out []IntegrityItem
	seen := map[string]bool{}
	for _, line := range strings.Split(res, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		path := fields[len(fields)-1]
		if !targets[path] || seen[path] {
			continue
		}
		item := newIntegrityItem(path, "dpkg -V", fields[0])
		if item.RiskScore > 0 {
			seen[path] = true
			out = append(out, item)
		}
	}
	return out, false
}
