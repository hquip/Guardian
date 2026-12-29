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
		items, timedOut := integrityRPM()
		if timedOut > 0 {
			src.HitLimit("rpm -V", len(items), "有 "+itoa(timedOut)+" 个关键命令校验超时，校验结果不完整")
		} else {
			src.Read("rpm -V", len(items), "")
		}
		return items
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

func integrityRPM() ([]IntegrityItem, int) {
	var out []IntegrityItem
	seen := map[string]bool{}
	timedOut := 0
	for _, path := range integrityTargets {
		if _, err := os.Stat(path); err != nil || seen[path] {
			continue
		}
		res, ok := runVerifyCmd(15*time.Second, "rpm", "-Vf", path)
		if !ok {
			timedOut++
			continue
		}
		for _, line := range strings.Split(res, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || !strings.Contains(line, path) {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			item := newIntegrityItem(path, "rpm -V", fields[0])
			if item.RiskScore > 0 {
				seen[path] = true
				out = append(out, item)
			}
			break
		}
	}
	return out, timedOut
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
