package vmware

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
)

type rule struct {
	name  string
	score int
	match *regexp.Regexp
}

func signature(name string, score int, pattern string) rule {
	return rule{name, score, regexp.MustCompile(`(?i)` + pattern)}
}

var esxiRules = []rule{
	signature("ESXi 虚拟机强制关机命令", 55, `\b(?:vim-cmd\s+vmsvc/power\.off|esxcli\s+vm\s+process\s+kill)\b`),
	signature("安装 VIB 时绕过签名或兼容性检查", 85, `\besxcli\s+software\s+vib\s+install\b.*\s(?:--no-sig-check|--force|-f)(?:\s|$|[;"'])`),
	signature("ESXi 镜像安装未验证", 75, `(?:esximage\.install\.novalidation|install an image profile with validation disabled)`),
	signature("更改 ESXi 软件接受级别", 50, `\besxcli\s+software\s+acceptance\s+set\b`),
	signature("ESXi 防火墙被禁用", 75, `\besxcli\s+network\s+firewall\s+set\b.*(?:--enabled|-e)(?:[ =]+)false\b`),
	signature("通过 ESXi Shell 添加账户", 55, `\besxcli\s+system\s+account\s+add\b`),
	signature("删除 ESXi 日志", 85, `\brm\s+-[rf]{2}\s+["']?/var/log(?:[/\s*;"']|$)`),
	signature("可疑 OpenSSL 加密命令", 55, `\bopenssl\s+enc\b`),
	signature("ESXiArgs 勒索痕迹", 85, `\besxiargs\b`),
	signature("为临时或数据存储文件添加执行权限", 55, `\bchmod\s+\+x\s+["']?/(?:tmp|vmfs/volumes)/`),
	signature("ESXi 管理员域组变更或登录 (CVE-2024-37085)", 70, `(?:\b(?:add(?:ed|ing)?|creat(?:e|ed|ing)|renam(?:e|ed|ing)|member(?:ship)?|grant(?:ed|ing)?|assign(?:ed|ing)?|login|permission)\b.*\besx admins\b|\besx admins\b.*\b(?:added|created|renamed|member(?:ship)?|granted|login|permission)\b)`),
	signature("ESXi SSH 或 Shell 已启用", 50, `(?:esx\.audit\.ssh\.enabled|\b(?:ssh|esxi shell|tsm-ssh)\b.{0,100}\b(?:enabled|started)\b|shell access (?:is |was )?enabled)`),
	signature("ESXi VIB 安装", 50, `(?:\bvib\b.{0,100}\b(?:installed|installation succeeded)\b|\binstalled\s+(?:vib|vibs)\b|\bvibs installed: [^\s,]+)`),
	signature("ESXi 软件接受级别为 CommunitySupported", 70, `(?:\bacceptance\b.{0,140}\bcommunitysupported\b|\bcommunitysupported\b.{0,100}\bacceptance\b)`),
	signature("ESXi 锁定模式被禁用", 55, `(?:\blockdown(?: mode)?\b.{0,100}\b(?:disabled|off|lockdowndisabled)\b|\bexitlockdownmode\b)`),
	signature("ESXi 数据存储 HTTP PUT", 55, `\bput\s+/folder/`),
	signature("ESXi 账户创建事件", 50, `\baccountcreatedevent\b`),
}

var vcenterRules = []rule{
	signature("vCenter 文件上传入口请求 (CVE-2021-21972)", 55, `(?:\bpost\s+|["']method["']\s*:\s*["']post["'].*)/ui/vropspluginui/rest/services/uploadova\b`),
	signature("vCenter vSAN 代理入口请求 (CVE-2021-21985)", 55, `/ui/h5-vsan/rest/proxy/service/`),
	signature("vCenter 遥测上传入口请求 (CVE-2021-22005)", 50, `(?:\bpost\s+|["']method["']\s*:\s*["']post["'].*)/analytics/telemetry/ph/api/hyper/send\b`),
	signature("vCenter DCERPC 或目录服务异常 (CVE-2023-34048/CVE-2024-38812 排查线索)", 55, `(?:\b(?:dcerpc|dce/rpc|vmdird|vmdir)\b.*\b(?:segfault|core dump|dumping core|segmentation fault|out[- ]of[- ]bounds|heap overflow|sigsegv|memory corruption)\b|\b(?:segfault|core dump|sigsegv)\b.*\b(?:dcerpc|vmdird|vmdir)\b)`),
	signature("vCenter 目录数据库或 LDIF 导出", 75, `(?:\b(?:cp|scp|rsync|tar|export|dump|download)\b.*\bdata\.mdb\b|\b(?:ldapsearch|ldifde|vdcadmintool|export|dump)\b.*\.ldif\b|\b(?:ldif export|export(?:ing|ed)? ldif)\b)`),
	signature("vCenter SAML 信任关系变更", 55, `\bgolden[- ]saml\b|\b(?:new|add(?:ed|ing)?|register(?:ed|ing)?|creat(?:e|ed|ing))\b.{0,100}\b(?:idp|identity provider)\b`),
	signature("vCenter Administrators 组变更", 60, `(?:\b(?:add(?:ed|ing)?|remove(?:d)?|updat(?:e|ed)|modif(?:y|ied)|grant(?:ed)?|addgroupmember|removegroupmember)\b.*\badministrators\b|\badministrators\b.*\b(?:member added|member removed|membership changed)\b)`),
	signature("vCenter SSO 域管理员创建", 70, `(?:\b(?:creat(?:e|ed|ing)|add(?:ed|ing)?|createuser)\b.*(?:\badmin\w*\b.*\bvsphere\.local\b|\bvsphere\.local\b.*\badmin\w*\b))`),
	signature("vCenter 删除虚拟机快照", 55, `\b(?:remove(?:all)?snapshots?(?:_task)?|remove(?: all)? snapshots?)\b`),
	signature("vCenter 授予管理员权限", 65, `\bsetentitypermissions\b.*(?:\badmin(?:istrator)?\b|\broleid["']?\s*[:=]\s*["']?-1\b)`),
	signature("vCenter 注册扩展", 50, `\bregisterextension\b`),
}

var configRules = []rule{
	signature("ESXi VIB 风险配置", 70, `\b(?:communitysupported|virtualpita|virtualpie|virtualgate)\b|\b(?:unsigned|unknown)\s+vibs?\b|\bvibs?\b.*\b(?:unsigned|signature (?:invalid|missing|unknown))\b`),
	signature("ESXi Shell 警告被抑制", 55, `\bsuppressshellwarning\b["']?\s*[:=]\s*["']?(?:1|true)\b`),
	signature("ESXi 防火墙配置为禁用", 75, `\bfirewall(?:/enabled|\.enabled|enabled)\b["']?\s*[:=]\s*["']?(?:false|0)\b`),
}

var vmxRules = []rule{
	signature("VMX 关闭 VMware Tools 隔离设置", 50, `^isolation\.tools\.[^=\s]+\s*=\s*"?false"?(?:\s|$)`),
	signature("VMX 向客户机公开宿主机信息", 55, `^tools\.guestlib\.enablehostinfo\s*=\s*"?true"?(?:\s|$)`),
	signature("VMX 串口管道端点异常", 55, `^serial0\.(?:filename|pipename)\s*=\s*"?[^"]*(?:/(?:tmp|dev/shm)/|\.\./|\\\\|/(?:vmfs/volumes)/[^"]*/\.)`),
}

var (
	vibOptions  = regexp.MustCompile(`(?i)\besxupdate:\s+root:\s+info:\s+options\s*=\s*\{(.*)\}`)
	vibURL      = regexp.MustCompile(`(?i)["']viburl["']\s*:\s*\[\s*["']`)
	vibForced   = regexp.MustCompile(`(?i)["'](?:force|nosigcheck)["']\s*:\s*true\b`)
	sshdFailure = regexp.MustCompile(`(?i)\bsshd(?:\[[0-9]+\])?:.*\bfailed (?:password|publickey|keyboard-interactive(?:/pam)?|none) for (?:invalid user )?([^\s]+) from ([^\s]+)`)
	sshdRoot    = regexp.MustCompile(`(?i)\bsshd(?:\[[0-9]+\])?:.*\baccepted \S+ for root from \S+`)
	isoStamp    = regexp.MustCompile(`\b[0-9]{4}[-/][0-9]{2}[-/][0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?`)
	accessStamp = regexp.MustCompile(`\[([0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[^\]]+)\]`)
	syslogStamp = regexp.MustCompile(`^[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}`)
	powerOff    = regexp.MustCompile(`(?i)\b(?:poweroffvm_task|vim\.virtualmachine\.poweroff|task:\s*power off virtual machine)\b`)
	taskID      = regexp.MustCompile(`(?i)\btask-[0-9]+\b`)
	keyType     = regexp.MustCompile(`(?i)(?:^|\s)((?:ssh|ecdsa|sk)-[a-z0-9@._-]+)\s+[a-z0-9+/]+=*(?:\s|$)`)
	keyOptions  = regexp.MustCompile(`(?i)(?:^|[,\s])(?:command|permitopen)\s*=`)
	unsafeProxy = regexp.MustCompile(`(?i)(?:\bhttps?://|\b0\.0\.0\.0\b|\b169\.254\.|/(?:tmp|dev/shm)/|\.\./|^/\s+(?:local|redirect)\b)`)
	defaultCron = regexp.MustCompile(`^(?:[\d*/,-]+\s+){5}(?:/sbin/(?:tmpwatch\.(?:sh|py)|auto-backup\.sh)|/usr/lib/vmware/vmksummary/log-heartbeat\.py|/bin/hostd-probe\.sh\s+\+\+group=host/vim/vmvisor/hostd-probe/stats/sh|(?:/bin/)?localcli\s+storage\s+core\s+device\s+purge)(?:\s+#.*)?$`)
	parentHint  = regexp.MustCompile(`(?i)^parentfilenamehint\s*=\s*"([^"]+)"`)
)

type sshIdentity struct {
	source, user string
	ip           netip.Addr
}

type shutdownSource struct {
	path  string
	timed bool
}

type shutdowns struct {
	tasks    map[string]bool
	hours    map[time.Time][]time.Time
	undated  int
	reported bool
}

func (a *audit) recordShutdown(e evidence, text string) {
	source := shutdownSource{path: e.path, timed: !e.when.IsZero()}
	if source.timed {
		source.path = filepath.Dir(e.path)
	}
	s := a.powerOffs[source]
	if s == nil {
		s = &shutdowns{tasks: make(map[string]bool), hours: make(map[time.Time][]time.Time)}
		a.powerOffs[source] = s
	}
	if s.reported {
		return
	}
	if id := strings.ToLower(taskID.FindString(text)); id != "" {
		if s.tasks[id] {
			return
		}
		s.tasks[id] = true
	}
	const threshold = 5
	if !source.timed {
		s.undated++
		s.reported = s.undated == threshold
	} else {
		const window = time.Hour
		hour := e.when.UTC().Truncate(window)
		s.hours[hour] = append(s.hours[hour], e.when)
		var nearby []time.Time
		for offset := -window; offset <= window; offset += window {
			nearby = append(nearby, s.hours[hour.Add(offset)]...)
		}
		slices.SortFunc(nearby, time.Time.Compare)
		for i := threshold - 1; i < len(nearby); i++ {
			if nearby[i].Sub(nearby[i-threshold+1]) <= window {
				s.reported = true
				break
			}
		}
	}
	if s.reported {
		a.add(e, "vCenter 批量虚拟机关机操作", 65)
		a.powerOffs[source] = &shutdowns{reported: true}
	}
}

func ransomwareName(name string) bool {
	name = strings.ToLower(name)
	if name == "how to restore your files.html" {
		return true
	}
	for _, ext := range []string{".args", ".enc", ".locked", ".akira", ".lockbit", ".blackbasta"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func (a *audit) match(e evidence, text string, rules []rule) {
	for _, r := range rules {
		if r.match.MatchString(text) {
			a.add(e, r.name, r.score)
		}
	}
}

func logTime(text string, now time.Time) time.Time {
	for _, stamp := range []string{isoStamp.FindString(text), strings.Trim(accessStamp.FindString(text), "[]")} {
		if when, ok := shared.ParseFlexTime(stamp); ok {
			return when
		}
	}
	stamp := syslogStamp.FindString(text)
	for _, year := range []int{now.Year(), now.Year() - 1} {
		when, err := time.Parse("2006 Jan 2 15:04:05", strconv.Itoa(year)+" "+stamp)
		if err == nil {
			if when.After(now.Add(24 * time.Hour)) {
				when = when.AddDate(-1, 0, 0)
			}
			return when
		}
	}
	return time.Time{}
}

func (a *audit) inspect(e evidence, name, text string) {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasPrefix(text, "#") {
		return
	}
	switch {
	case name == "local.sh":
		fields := strings.Fields(text)
		if len(fields) < 2 || fields[0] != "exit" || fields[1] != "0" ||
			len(fields) > 2 && !strings.HasPrefix(fields[2], "#") {
			a.add(e, "ESXi local.sh 非默认启动命令", 70)
		}
		return
	case name == "authorized_keys":
		if pos := keyType.FindStringIndex(text); pos != nil {
			path := "/" + strings.ToLower(filepath.ToSlash(filepath.Clean(e.path)))
			path = strings.TrimSuffix(path, ".gz")
			if strings.HasSuffix(path, "/keys-root/authorized_keys") || strings.HasSuffix(path, "/root/.ssh/authorized_keys") {
				a.add(e, "root SSH 授权公钥", 55)
			}
			if keyOptions.MatchString(text[:pos[0]]) {
				a.add(e, "SSH 授权公钥包含可疑选项", 70)
			}
		}
		return
	case name == "root":
		if !defaultCron.MatchString(text) {
			a.add(e, "ESXi root crontab 非默认条目", 55)
		}
		return
	case name == "endpoints.conf":
		if unsafeProxy.MatchString(text) {
			a.add(e, "VMware 反向代理目标异常", 65)
		}
		return
	case strings.HasSuffix(name, ".vmx"):
		a.match(e, text, vmxRules)
		return
	case strings.HasSuffix(name, ".vmdk"):
		if m := parentHint.FindStringSubmatch(text); m != nil {
			hint := strings.ReplaceAll(m[1], "\\", "/")
			unsafe := strings.HasPrefix(strings.ToLower(hint), "/tmp/")
			for _, component := range strings.Split(hint, "/") {
				unsafe = unsafe || strings.HasPrefix(component, ".") && component != "." && component != ".."
			}
			if unsafe {
				a.add(e, "VMDK 父磁盘路径指向临时或隐藏文件", 70)
			}
		}
		return
	case name == "esx.conf" || name == "boot.cfg" || strings.HasSuffix(name, ".conf"):
		a.match(e, text, configRules)
		return
	}

	if e.when.IsZero() {
		e.when = logTime(text, a.now)
	}
	if !a.cutoff.IsZero() && !e.when.IsZero() && e.when.Before(a.cutoff) {
		return
	}
	if strings.Contains(name, "vib") {
		a.match(e, text, configRules)
	}
	a.match(e, text, esxiRules)
	if m := vibOptions.FindStringSubmatch(text); m != nil && vibURL.MatchString(m[1]) && vibForced.MatchString(m[1]) {
		a.add(e, "ESXi VIB 安装日志显示强制标志或关闭验证", 75)
	}
	a.match(e, text, vcenterRules)
	if sshdRoot.MatchString(text) {
		a.add(e, "SSH root 登录成功", 55)
	}
	source := filepath.Dir(e.path)
	if m := sshdFailure.FindStringSubmatch(text); m != nil {
		if ip, err := netip.ParseAddr(m[2]); err == nil {
			id := sshIdentity{source, m[1], ip.Unmap()}
			if a.failures[id] < 5 {
				a.failures[id]++
				if a.failures[id] == 5 {
					a.add(e, "SSH 同一 IP 与账号登录失败至少五次", 65)
				}
			}
		}
	}
	if powerOff.MatchString(text) {
		a.recordShutdown(e, text)
	}
}
