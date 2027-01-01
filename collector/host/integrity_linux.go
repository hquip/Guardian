//go:build linux

package host

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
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

// CollectIntegrity 校验关键系统命令是否被替换：RPM 数据库为空时使用 dpkg -V。
func CollectIntegrity() []model.IntegrityItem {
	return collectIntegrity(shared.SourceFor(model.DimIntegrity, "包管理器校验"), exec.LookPath, shared.RunPackageCommand, runDpkgVerify)
}

func collectIntegrity(src model.SourceScope, lookup func(string) (string, error),
	run func(string, ...string) (string, model.SourceState, string),
	verify func(...string) (string, model.SourceState, string)) []model.IntegrityItem {
	if _, err := lookup("rpm"); err == nil {
		packages, state, detail := run("rpm", "-qa", "--queryformat", "%{NAME}\n")
		if state != model.SourceRead || strings.TrimSpace(packages) != "" {
			if state != model.SourceRead {
				src.Record("rpm -qa", state, 0, detail)
			}
			return integrityRPM(integrityTargets, src, run)
		}
		src.NotFound("rpm -qa", "RPM 数据库中没有已安装的软件包")
	}
	if _, err := lookup("dpkg"); err == nil {
		return integrityDpkg(integrityTargets, src, run, verify)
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
func newIntegrityItem(path, tool, flags string) model.IntegrityItem {
	item := model.IntegrityItem{Path: path, Issue: flags, Tool: tool}
	var r shared.RiskAccumulator
	switch {
	case strings.Contains(strings.ToLower(flags), "missing"):
		r.Add(45, "关键命令文件缺失（被删除/替换）")
	case strings.Contains(flags, "5"):
		r.Add(60, "内容(MD5/哈希)与软件包记录不符，疑似被替换植入后门")
	case strings.Contains(flags, "S"):
		r.Add(25, "文件大小与软件包记录不符")
	}
	item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
	return item
}

func integrityRPM(targets []string, src model.SourceScope, run func(string, ...string) (string, model.SourceState, string)) []model.IntegrityItem {
	var out []model.IntegrityItem
	seen := map[string]bool{}
	summary, detail := model.SourceRead, ""
	for _, path := range targets {
		path = shared.RPMParentCanonicalPath(path)
		if seen[path] {
			continue
		}
		seen[path] = true
		res, state, note := run("rpm", "-Vf", "--noscripts", "--nodeps", "--", path)
		trimmed := strings.TrimSpace(res)
		if state == model.SourceNoPermission && (shared.RPMUnowned(path, res) ||
			(trimmed == "error: file "+path+": No such file or directory" && rpmTargetAbsent(path))) {
			src.NotFound("rpm -V: "+path, "没有已安装的 RPM 软件包提供该目标")
			continue
		}
		if state == model.SourceRead || state == model.SourceNoPermission && trimmed != "" {
			valid, unreadable := true, false
			for _, line := range strings.Split(trimmed, "\n") {
				if line == "" {
					continue
				}
				flags, recorded, ok := shared.RPMVerificationLine(line)
				if !ok {
					valid = false
					continue
				}
				if !shared.RPMPathMatches(path, recorded) {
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
			state, note = model.SourceNoPermission, "RPM 未能完整校验目标"
			if !valid && trimmed != "" {
				note += "：" + strings.SplitN(trimmed, "\n", 2)[0]
			}
		}
		src.Record("rpm -V: "+path, state, 0, note)
		if summary == model.SourceRead || summary == model.SourceHitLimit {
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

func runDpkgVerify(args ...string) (string, model.SourceState, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "dpkg", args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", model.SourceHitLimit, "dpkg -V 执行超过 40s 超时，未能完成完整性校验"
	}
	if err != nil {
		return string(out), model.SourceNoPermission, err.Error()
	}
	return string(out), model.SourceRead, ""
}

func integrityDpkg(paths []string, src model.SourceScope,
	query func(string, ...string) (string, model.SourceState, string),
	verify func(...string) (string, model.SourceState, string)) []model.IntegrityItem {
	targets := map[string]bool{}
	var candidates []string
	for _, p := range paths {
		alias := "/usr" + p
		if strings.HasPrefix(p, "/usr/") {
			alias = strings.TrimPrefix(p, "/usr")
		}
		for _, candidate := range []string{p, alias} {
			if !targets[candidate] {
				targets[candidate] = true
				candidates = append(candidates, candidate)
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	body, state, detail := query("dpkg-query", append([]string{"-S", "--"}, candidates...)...)
	if state != model.SourceRead && state != model.SourceNoPermission {
		src.Record("dpkg-query -S", state, 0, detail)
		return nil
	}
	owners := map[string]bool{}
	queryFailed := state == model.SourceNoPermission && strings.TrimSpace(body) == ""
	for line := range strings.SplitSeq(strings.TrimSpace(body), "\n") {
		if missing, ok := strings.CutPrefix(line, "dpkg-query: no path found matching pattern "); ok && targets[missing] {
			continue
		}
		names, target, ok := strings.Cut(line, ": ")
		if !ok || !targets[target] {
			queryFailed = queryFailed || state != model.SourceRead
			continue
		}
		for _, name := range strings.Split(names, ", ") {
			if name != "" && !strings.HasPrefix(name, "-") && strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789+.-:") == "" {
				owners[name] = true
			} else {
				queryFailed = true
			}
		}
	}
	if queryFailed {
		src.NoPermission("dpkg-query -S", detail)
	} else {
		src.Read("dpkg-query -S", len(owners), "")
	}
	if len(owners) == 0 {
		src.NotFound("dpkg -V", "没有找到待校验命令所属的软件包")
		return nil
	}
	packages := make([]string, 0, len(owners))
	for owner := range owners {
		packages = append(packages, owner)
	}
	slices.Sort(packages)
	res, state, detail := verify(append([]string{"-V", "--"}, packages...)...)
	var out []model.IntegrityItem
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
	src.Record("dpkg -V", state, len(out), detail)
	return out
}
