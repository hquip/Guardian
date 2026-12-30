//go:build windows

package forensics

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// 本文件是 Windows 侧的敏感配置变更时间线，与 conffiles_linux.go 对称。
//
// 这一维度原先在 Windows 上是 `return nil`，注释写的是「敏感配置时间线为 Linux 概念」。
// 不成立：\System32\Tasks 下的计划任务 XML、组策略启动脚本、IIS 的 applicationHost.config、
// OpenSSH 的 administrators_authorized_keys、启动目录——这些都是 Windows 上货真价实的
// 持久化落点，红队改完就走，改动时刻正是要定位的东西。Linux 独有的只是路径。

// winConfigSpec 一个敏感配置位置。
//
// 比 Linux 侧的 []string + 按路径关键词推标签多了一个 recentOnly：Windows 有
// \System32\Tasks 这种「出厂就有两百多个文件」的目录，全部按基线上报会往时间线里
// 灌两百条 8 分条目，把真信号挤到 timelineMaxItems 截断线外面去。标签也做不到从
// 路径推断——OpenSSH 的 administrators_authorized_keys 与 sshd_config 同在
// \ProgramData\ssh\ 下，一个是授权公钥一个是服务配置，靠 Contains 分不开。
type winConfigSpec struct {
	path  string
	label string
	// recentOnly 为真时只在近 days 天内改动过才上报，不产出基线条目。
	// 用于出厂条目数量大、「它存在」本身不含信息的目录。
	recentOnly bool
}

// winTaskMaxFiles \System32\Tasks 递归遍历的文件数上限。
//
// 出厂约 250 个，域环境加上管理软件下发的能到四五百。给到 800 是留余量，
// 同时挡住「有人往这个目录塞了几万个文件」时把应急扫描拖死。
const winTaskMaxFiles = 800

// winSensitiveConfigSpecs 列出 Windows 上应急排查重点关注的敏感配置位置。
//
// tasksRoot / taskReadErrs 一并返回，供上层在计划任务读不到时出显式声明。
func winSensitiveConfigSpecs() (specs []winConfigSpec, tasksRoot string, taskReadErrs int) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sys32 := filepath.Join(sysRoot, "System32")
	progData := os.Getenv("ProgramData")
	if progData == "" {
		progData = `C:\ProgramData`
	}

	add := func(label string, recentOnly bool, paths ...string) {
		for _, p := range paths {
			if p != "" {
				specs = append(specs, winConfigSpec{path: p, label: label, recentOnly: recentOnly})
			}
		}
	}

	// hosts 及同目录的解析配置：DNS 劫持、把 C2 域名指到本地、屏蔽杀软更新域名都改这里。
	etc := filepath.Join(sys32, "drivers", "etc")
	add("解析/DNS 配置", false,
		filepath.Join(etc, "hosts"), filepath.Join(etc, "lmhosts.sam"),
		filepath.Join(etc, "networks"), filepath.Join(etc, "protocol"),
		filepath.Join(etc, "services"))

	// 组策略启动脚本：登录/开机时由系统执行，比注册表 Run 项隐蔽得多，
	// 且不出现在「启动项」类工具的默认视图里。
	//
	// 不收 gpt.ini：那是组策略的版本号文件，每次 gpupdate 都会重写，域环境里默认
	// 90 分钟刷一次。实机上它稳定报「近 30 天被修改」40 分——恒真的判据零信息量，
	// 只会把同一批条目里真正有意义的 scripts.ini 改动稀释掉。
	gp := filepath.Join(sys32, "GroupPolicy")
	add("组策略启动脚本", false,
		filepath.Join(gp, "Machine", "Scripts", "scripts.ini"),
		filepath.Join(gp, "Machine", "Scripts", "psscripts.ini"),
		filepath.Join(gp, "User", "Scripts", "scripts.ini"),
		filepath.Join(gp, "User", "Scripts", "psscripts.ini"))
	for _, sub := range []string{
		filepath.Join(gp, "Machine", "Scripts", "Startup"),
		filepath.Join(gp, "Machine", "Scripts", "Shutdown"),
		filepath.Join(gp, "User", "Scripts", "Logon"),
		filepath.Join(gp, "User", "Scripts", "Logoff"),
	} {
		add("组策略启动脚本", false, shared.GlobFiles(sub)...)
	}

	// OpenSSH for Windows：administrators_authorized_keys 是 Windows 独有的坑——
	// 管理员组的公钥统一放这一个文件，往里加一行就等于给整个管理员组开了免密登录。
	sshDir := filepath.Join(progData, "ssh")
	add("SSH 授权公钥", false, filepath.Join(sshDir, "administrators_authorized_keys"))
	add("SSH 配置", false,
		filepath.Join(sshDir, "sshd_config"), filepath.Join(sshDir, "ssh_config"))

	// IIS 站点配置：applicationHost.config 里能挂 HTTP 模块 / handler，
	// 这是 IIS 上不落 webshell 文件的内存马式后门的挂载点。
	add("IIS 站点配置", false,
		filepath.Join(sys32, "inetsrv", "config", "applicationHost.config"),
		filepath.Join(sys32, "inetsrv", "config", "administration.config"),
		filepath.Join(sys32, "inetsrv", "config", "redirection.config"))
	for _, d := range []string{`C:\inetpub\wwwroot`, `D:\inetpub\wwwroot`} {
		add("IIS 站点配置", false, filepath.Join(d, "web.config"))
	}

	// 不收 WMI 仓库 OBJECTS.DATA。
	//
	// __EventFilter + __EventConsumer 的永久事件订阅确实落在那个库里，一开始把它
	// 列进来是想靠改动时间发现被写过。实机验证否掉了：这个文件随时在写（任何 WMI
	// 查询、性能计数器、软件安装都会碰它），mtime 就是几分钟前，「近 30 天被修改」
	// 在它身上恒真。每台机器稳定报一条 40 分 medium，判据先失去可信度，再失去人。
	//
	// WMI 持久化要查的是订阅实例本身——root\subscription 命名空间下的 __EventFilter /
	// __EventConsumer / __FilterToConsumerBinding，而不是仓库文件的时间戳。那属于
	// 单独的检测项，不是这个维度能顺带解决的。

	// 系统级 PowerShell profile：每次起 PowerShell 都会执行。
	add("PowerShell 启动配置", false,
		filepath.Join(sys32, "WindowsPowerShell", "v1.0", "profile.ps1"),
		filepath.Join(sys32, "WindowsPowerShell", "v1.0", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join(sysRoot, "SysWOW64", "WindowsPowerShell", "v1.0", "profile.ps1"))

	// 全局启动目录
	add("开机自启目录", false, shared.GlobFiles(filepath.Join(
		progData, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"))...)

	// 每用户：启动目录、SSH 公钥、PowerShell profile
	for _, home := range winUserProfiles() {
		add("开机自启目录", false, shared.GlobFiles(filepath.Join(home,
			"AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))...)
		add("SSH 授权公钥", false, filepath.Join(home, ".ssh", "authorized_keys"))
		add("SSH 配置", false, filepath.Join(home, ".ssh", "config"))
		for _, psDir := range []string{"WindowsPowerShell", "PowerShell"} {
			add("PowerShell 启动配置", false,
				filepath.Join(home, "Documents", psDir, "profile.ps1"),
				filepath.Join(home, "Documents", psDir, "Microsoft.PowerShell_profile.ps1"))
		}
	}

	// 计划任务：recentOnly。出厂两百多个任务定义摆在那里不含任何信息，
	// 而「昨天有人新建/改了一个计划任务」是应急里最直接的线索之一。
	tasksRoot = filepath.Join(sys32, "Tasks")
	taskPaths, taskReadErrs := winTaskFiles(tasksRoot)
	add("计划任务", true, taskPaths...)

	return specs, tasksRoot, taskReadErrs
}

// winUserProfiles 枚举本机用户配置目录（C:\Users\* 及其同级）。
//
// 排除 Public / Default / Default User / All Users：前两个是模板与共享目录，
// 后两个在现代 Windows 上是指向别处的联结点(junction)，跟着走会重复遍历。
func winUserProfiles() []string {
	base := `C:\Users`
	if up := os.Getenv("USERPROFILE"); up != "" {
		if parent := filepath.Dir(up); parent != "" && parent != "." {
			base = parent
		}
	}
	skip := map[string]bool{
		"public": true, "default": true, "default user": true, "all users": true,
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() || skip[strings.ToLower(e.Name())] {
			continue
		}
		out = append(out, filepath.Join(base, e.Name()))
	}
	return out
}

// winTaskFiles 递归列出 \System32\Tasks 下的任务定义文件，并返回读取失败的次数。
//
// 必须递归：schtasks 建的任务默认落在根目录，但带 /TN "\Microsoft\Windows\xxx\evil"
// 就能塞进出厂任务的子目录里冒充系统任务——那正是需要看到改动时间的地方。
//
// readErrs 必须往上传，不能像通常那样把 Walk 的错误吞掉：\System32\Tasks 在非管理员
// 身份下整个目录 ReadDir 就是 Access is denied，一个文件也拿不到。静默返回空清单的话，
// 「权限不够所以没查」和「这台机器一个计划任务都没有」在报告里完全一样——而计划任务
// 是这份清单里最重要的持久化落点。
func winTaskFiles(root string) (paths []string, readErrs int) {
	if _, err := os.Stat(root); err != nil {
		// 目录本身不存在（精简版系统 / 路径推断错了），不是权限问题，不该出权限声明。
		return nil, 0
	}
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			readErrs++
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if len(paths) >= winTaskMaxFiles {
			return filepath.SkipAll
		}
		paths = append(paths, path)
		return nil
	})
	return paths, readErrs
}

// winTaskAccessNotice 计划任务读取受限时的显式声明。
//
// 与回收站、PowerShell 脚本块日志同一条红线：看到时间线里没有计划任务条目的人
// 会当成「没有可疑计划任务」用于定案，而权限不足下的空结果什么都不能说明。
// 攻击者建的计划任务恰恰会藏在 \Microsoft\Windows\ 子目录里冒充系统任务，
// 那些子目录的 ACL 只对管理员开放。
func winTaskAccessNotice(root string, got, readErrs int) model.FileTimelineItem {
	var r shared.RiskAccumulator
	r.Add(35, "计划任务目录读取失败 "+shared.Itoa(readErrs)+" 处（"+root+
		"），本次仅读到 "+shared.Itoa(got)+" 个任务定义文件")
	r.Add(0, "该结果为「未采集」而非「无可疑计划任务」，不能作为排除依据")
	r.Add(0, "\\System32\\Tasks 及其子目录在非管理员身份下一律拒绝列目录；"+
		"攻击者用 schtasks /TN \"\\Microsoft\\Windows\\xxx\\evil\" 建的任务正是落在那些子目录里")
	r.Add(0, "以管理员身份重跑本工具即可覆盖；也可用 schtasks /query /v /fo LIST 交叉核对")
	lvl, sc, rr := r.Result()
	return model.FileTimelineItem{
		Path:        root,
		Name:        "计划任务采集受限",
		Dir:         filepath.Dir(root),
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// CollectConfigTimeline 把敏感配置文件的改动时间汇成时间线（并入「文件时间线」维度），
// 近 days 天被修改的升高风险——直接对应红队改计划任务/SSH 公钥/组策略脚本的取证诉求。
func CollectConfigTimeline(days int) []model.FileTimelineItem {
	days = shared.NormDays(days)
	now := time.Now()
	seen := map[string]bool{}
	var out []model.FileTimelineItem
	specs, tasksRoot, taskReadErrs := winSensitiveConfigSpecs()
	taskCount := 0
	for _, spec := range specs {
		p := spec.path
		if p == "" || seen[shared.PathKey(p)] {
			continue
		}
		seen[shared.PathKey(p)] = true
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		if spec.label == "计划任务" {
			taskCount++
		}
		mt := fi.ModTime()
		recent := shared.WithinDays(mt, days)
		if spec.recentOnly && !recent {
			continue
		}

		var r shared.RiskAccumulator
		if recent {
			r.Add(40, spec.label+" 近 "+strconv.Itoa(days)+" 天被修改(mtime "+shared.FmtTime(mt)+")，重点核实改动内容")
		} else {
			r.Add(8, spec.label+"（改动时间基线 mtime "+shared.FmtTime(mt)+"）")
		}
		sha := ""
		if fi.Size() < 2*1024*1024 {
			sha = shared.FileSHA256(p)
		}
		item := model.FileTimelineItem{
			Path:    p,
			Name:    filepath.Base(p),
			Dir:     filepath.Dir(p),
			Ext:     strings.ToLower(filepath.Ext(p)),
			Size:    fi.Size(),
			Owner:   FileOwner(fi),
			ModTime: shared.FmtTime(mt),
			ModUnix: mt.Unix(),
			Age:     HumanAge(time.Since(mt)),
			SHA256:  sha,
		}
		// 时间戳判据走全项目共用的那套，而不是在这里另写一版「mtime 早于创建时间」：
		// Windows 上这个矛盾大多是复制搬入造成的，那套判据已经把分值压到 20 并在理由里
		// 写明了这层解释。各处自己算一遍，迟早会算出不同的分。
		//
		// pkgManaged 传 false：那个参数是给 Linux 包管理器目录降权用的，Windows 上
		// 这批路径没有对应概念。
		ApplyTimestompSignals(&item, &r, StatTimes(fi), now, false)
		item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
		out = append(out, item)
	}
	if taskReadErrs > 0 {
		out = append(out, winTaskAccessNotice(tasksRoot, taskCount, taskReadErrs))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].ModUnix > out[j].ModUnix
	})
	return out
}
