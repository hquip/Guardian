//go:build linux

package host

import (
	"os"
	"path/filepath"
	"strings"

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
// 本函数只负责读，判定全在 cnsec_parse.go：我们手里没有麒麟/统信/欧拉的实机，
// 把判定写进这个带 //go:build linux 的文件，等于让它永远只能靠上真机碰运气。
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
	runtime := parseKysecGetStatus(kysecGetStatusOutput())
	confStatus, confFound := parseKysecConf(shared.ReadFileLimit("/etc/kysec/kysec.conf", 256*1024))
	grubOn, grubFound := grubKysecEnabled(shared.ReadFileLimit("/etc/default/grub", 256*1024))
	sysfs := readKysecSysfs()

	if runtime.Status == "" && !confFound && len(sysfs) == 0 {
		return kysecNotFoundFinding()
	}
	return kysecVerdict(runtime, confStatus, confFound, grubOn, grubFound, sysfs)
}

// kysecGetStatusOutput 取 getstatus 的输出。
//
// 明知它可能被替换还是要跑：KYSEC 的完整状态（6 个子模块）只有它给得出，
// securityfs 里只导出了 ppro 一项。正确的做法不是因噎废食地不读，而是读了之后
// 拿内核导出的那一项去交叉验证——见 kysecVerdict 第 2 条判据。
//
// 按绝对路径调用而不是靠 PATH：PATH 可以被改，而这几个位置是麒麟的安装路径。
func kysecGetStatusOutput() string {
	for _, p := range []string{"/usr/bin/getstatus", "/bin/getstatus", "/usr/sbin/getstatus"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if out := shared.RunCmd(p); strings.TrimSpace(out) != "" {
			return out
		}
	}
	return ""
}

// readKysecSysfs 读取 /sys/kernel/security/kysec/ 下的开关文件。
//
// 只收单行的短文件：这个目录下还有 ppro_info 这类列表型输出（防护程序清单），
// 它们不是开关，塞进判定层只会让 normalizeOnOff 拿到一堆认不出的值。
func readKysecSysfs() map[string]string {
	const dir = "/sys/kernel/security/kysec"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		v := strings.TrimSpace(shared.ReadFileLimit(filepath.Join(dir, e.Name()), 256))
		// 开关文件的内容是 "0" 或 "1"。长于几个字节的一律不是开关。
		if v == "" || len(v) > 8 || strings.ContainsAny(v, "\n\t ") {
			continue
		}
		out[e.Name()] = v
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
	var out []cnsecFinding
	for _, s := range cnSecServices {
		installed := ""
		for _, p := range s.paths {
			if _, err := os.Stat(p); err == nil {
				installed = p
				break
			}
		}
		if installed == "" || procRunning(s.proc) {
			continue
		}
		out = append(out, cnsecFinding{
			Name:     s.label,
			Location: installed,
			Score:    s.score,
			Summary:  "已安装于 " + installed + "，未发现运行中的 " + s.proc + " 进程",
			Reasons:  []string{s.label + "：" + s.meaning},
		})
	}
	return out
}
