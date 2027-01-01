//go:build linux

package host

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectDomesticSecurity 采集国产化 Linux 自研安全模块的状态：银河麒麟 KYSEC、
// 统信 UOS ELF 签名校验、openEuler secDetector。
//
// 与 CollectDefenseEvasion 的边界：那里查 SELinux / AppArmor / auditd，这三样在
// 国产化环境里往往不是主力防护。一台银河麒麟上真正拦住非法程序的是 KYSEC，而
// KYSEC 被关掉之后，在现有报告里这台机器和一台正常机器长得一模一样——整个防护层
// 没了，报告里一个字都没有。
//
// 本函数只负责读，状态判定在 cnsec_parse.go。
func CollectDomesticSecurity() []model.PersistenceItem {
	d := detectDistro()

	var findings []cnsecFinding
	switch d.Family {
	case distroKylin, distroKylinSec:
		findings = append(findings, collectKysec())
	case distroUOS:
		findings = append(findings, collectElfVerify())
	}
	// 服务运行状态与发行版识别解耦：识别可能出错（定制系统把 os-release 改成上游值
	// 的情况真实存在），而「这台机器上装了 secDetectord 却没在跑」是不依赖识别结果的
	// 事实。按二进制是否存在来查，识别错了也不会漏。
	findings = append(findings, collectCnSecServices()...)

	findings = append(findings, distroFinding(d))
	sortCnsecFindings(findings)

	out := make([]model.PersistenceItem, 0, len(findings))
	for _, f := range findings {
		if f.Score == 0 && len(f.Reasons) == 0 && f.Summary == "" {
			continue // 没读到任何东西的空壳不进报告
		}
		var r shared.RiskAccumulator
		r.Merge(f.Score, f.Reasons)
		out = append(out, shared.ScoredPersistence("国产化安全模块", f.Name, f.Summary, f.Location, r))
	}
	return out
}

// detectDistro 读取 os-release 与各家标识文件，判断发行版。
func detectDistro() linuxDistro {
	osrel := parseOSRelease(shared.ReadFileLimit("/etc/os-release", 64*1024))
	if len(osrel) == 0 {
		// /usr/lib/os-release 是 systemd 规定的备用位置，只读 /etc 会在
		// 精简镜像上全盘落空。
		osrel = parseOSRelease(shared.ReadFileLimit("/usr/lib/os-release", 64*1024))
	}
	markers := map[string]string{}
	for _, m := range distroMarkerFiles {
		if _, err := os.Stat(m.path); err == nil {
			// 内容读不到也要记下这个键：文件存在本身就是证据。
			markers[m.path] = strings.TrimSpace(shared.ReadFileLimit(m.path, 8*1024))
		}
	}
	return identifyDistro(osrel, markers)
}

// collectKysec 读取 KYSEC 的运行态、配置与内核导出。
//
// 三个来源都读是有意的：getstatus 是用户态二进制，正是 LD_PRELOAD 型挂钩的首选
// 目标；/sys/kernel/security/kysec/ 是内核直接导出的，绕不过去。两者矛盾本身就是
// 一条判据——同样的思路见 parseProcNetSock 为什么不调 netstat。
func collectKysec() cnsecFinding {
	sysfs := readKysecSysfs()
	runtime := readKysecRuntime(sysfs["status"], "/usr/bin/getstatus", "/bin/getstatus", "/usr/sbin/getstatus")
	if runtime.Status == "disable" && kysecKernelStatus(sysfs["status"]) == "disable" {
		lsm := strings.TrimSpace(shared.ReadFileLimit("/sys/kernel/security/lsm", 1024))
		runtime.KernelInactive = lsm != "" && !slices.Contains(strings.Split(lsm, ","), "kysec")
	}
	confStatus, confFound := parseKysecConf(shared.ReadFileLimit("/etc/kysec/kysec.conf", 256*1024))
	grubOn, grubFound := grubKysecEnabled(shared.ReadFileLimit("/etc/default/grub", 256*1024))

	if runtime.Status == "" && len(runtime.Modules) == 0 && len(runtime.Unparsed) == 0 &&
		!confFound && normalizeOnOff(sysfs["ppro"]) == "" {
		return kysecNotFoundFinding()
	}
	return kysecVerdict(runtime, confStatus, confFound, grubOn, grubFound, sysfs)
}

func readKysecRuntime(kernelStatus string, paths ...string) kysecState {
	var partial kysecState
	for _, p := range paths {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := exec.CommandContext(ctx, p).Output()
		cancel()
		if err != nil {
			// V10 SP3 的退出码是 CLI 状态码，不是内核状态值。
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() < 2 || exit.ExitCode() > 4 {
				continue
			}
		}
		state := parseKysecGetStatus(string(out))
		if state.Status != "" {
			return state
		}
		if len(partial.Modules) == 0 && len(partial.Unparsed) == 0 {
			partial = state
		}
	}
	partial.Status = kysecKernelStatus(kernelStatus)
	return partial
}

// readKysecSysfs 读取 /sys/kernel/security/kysec/ 下的开关文件。
func readKysecSysfs() map[string]string {
	const dir = "/sys/kernel/security/kysec"
	out := map[string]string{}
	for _, name := range []string{"status", "ppro"} {
		if value := strings.TrimSpace(shared.ReadFileLimit(filepath.Join(dir, name), 256)); value != "" {
			out[name] = value
		}
	}
	return out
}

// collectElfVerify 读取统信 UOS 的 ELF 签名校验配置。
func collectElfVerify() cnsecFinding {
	return readElfVerify("/usr/share/deepin-elf-verify", "/sys/kernel/security/elfverify")
}

func readElfVerify(configDir, kernelDir string) cnsecFinding {
	_, err := os.Stat(configDir)
	f := elfVerifyFinding(
		shared.ReadFileLimit(filepath.Join(configDir, "status"), 256),
		shared.ReadFileLimit(filepath.Join(configDir, "mode"), 256),
		err == nil,
	)
	status := strings.TrimSpace(shared.ReadFileLimit(filepath.Join(kernelDir, "status"), 256))
	version := strings.TrimSpace(shared.ReadFileLimit(filepath.Join(kernelDir, "version"), 256))
	if status == "" && version == "" {
		return f
	}
	kernel := "kernel_status=" + orUnknown(status)
	if version != "" {
		kernel += " kernel_version=" + version
	}
	if f.Summary == "" {
		f.Location, f.Summary = kernelDir, kernel
	} else {
		f.Summary += " " + kernel
	}
	f.Reasons = append(f.Reasons, "ELF 签名校验内核接口（"+kernelDir+"）："+kernel)
	return f
}

// collectCnSecServices 检查国产化安全服务「装了却没在跑」。
//
// 判据和 CollectDefenseEvasion 里 auditd / rsyslog 那两条同构，也是本模块少数
// 完全不依赖发行版默认配置假设的判据：二进制在磁盘上，说明这台机器部署过它；
// 进程不在，说明它现在不工作。两件事都是可观测的事实，不需要知道「本该是什么」。
func collectCnSecServices() []cnsecFinding {
	return cnSecServiceFindings(func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}, procRunning)
}

func cnSecServiceFindings(present, running func(string) bool) []cnsecFinding {
	var out []cnsecFinding
	for _, s := range cnSecServices {
		installed := ""
		for _, p := range s.paths {
			if present(p) {
				installed = p
				break
			}
		}
		if installed == "" {
			continue
		}
		if filepath.Base(installed) == "kysec-daemon" && present("/usr/share/dbus-1/system-services/com.kylin.kysec.service") {
			out = append(out, cnsecFinding{Name: s.label, Location: installed, Summary: "已安装于 " + installed + "，由 D-Bus 按需启动"})
			continue
		}
		if slices.ContainsFunc(s.procs, running) {
			continue
		}
		out = append(out, cnsecFinding{
			Name:     s.label,
			Location: installed,
			Score:    s.score,
			Summary:  "已安装于 " + installed + "，未发现运行中的 " + strings.Join(s.procs, "/") + " 进程",
			Reasons:  []string{s.label + "：" + s.meaning},
		})
	}
	return out
}
