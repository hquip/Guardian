//go:build windows

package host

import (
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/process"
	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// 注册表根路径。抽成常量是因为下面几处都要拼子键，散写字面量时敲错一个字
// 只会表现为「什么都没查到」——而注册表读失败和「这台机器很干净」在结果里长得一样。
const (
	fwPolicyRoot = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	safeBootRoot = `SYSTEM\CurrentControlSet\Control\SafeBoot`
	servicesRoot = `SYSTEM\CurrentControlSet\Services`
)

// safeBootRecentWindow 安全模式白名单项「最近被写过」的判定窗口。
//
// 这份白名单在装机时定型，之后除了系统更新基本不会变，所以窗口可以放得比较宽：
// Guardian 往往是事发几天甚至几周后才被拿来排查的，窗口太窄会正好错过那次改动。
const safeBootRecentWindow = 30 * 24 * time.Hour

// CollectDefenseEvasion 检测 Windows 上的防御绕过迹象：杀软被禁用或被强行结束、
// 防火墙被整体关闭、安全模式被滥用、Defender 被关或被加排除项。
// 这些是勒索/RAT 落地后的第一批动作。
//
// 与 CollectHardeningWin 的边界和 Linux 侧一致：那里回答「你没配」（加固建议，十几分），
// 这里回答「有人给你关了」（入侵痕迹）。防火墙这一项两边都会读到，但归类不同——
// 那边是一条 18 分的整改建议，混在几十条建议里翻不到；这里按入侵痕迹报，因为
// netsh advfirewall set allprofiles state off 往往就是勒索加密前的第一条命令。
func CollectDefenseEvasion() []model.PersistenceItem {
	var out []model.PersistenceItem
	add := func(name, where, reason string, score int) {
		item := shared.NewPersistItem("防御被禁用", name, where, "注册表", "")
		item = shared.BumpPersistence(item, score, reason)
		out = append(out, item)
	}

	// 顺序有依赖：第三方杀软的运行状态是下面 Defender 判据的输入。装了 360/火绒的机器上
	// Defender 被关是系统自己让位的常态，不先问清这一点，那几条会变成必然误报。
	activeAV, avItems := collectSecProductState()
	out = append(out, avItems...)
	out = append(out, collectFirewallOff()...)
	out = append(out, collectSafeBootAbuse()...)

	dwordIs1 := func(path, val string) bool {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
		if err != nil {
			return false
		}
		defer k.Close()
		v, _, err := k.GetIntegerValue(val)
		return err == nil && v == 1
	}
	// addDefender 走降噪联动：有第三方杀软在跑时降为背景记录，一个都没有时按原分报。
	addDefender := func(name, where, reason string, score int) {
		s, r := defenderOffVerdict(score, reason, activeAV)
		add(name, where, r, s)
	}

	if dwordIs1(`SOFTWARE\Policies\Microsoft\Windows Defender`, "DisableAntiSpyware") {
		addDefender("DisableAntiSpyware", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`,
			"Windows Defender 被组策略整体关闭（DisableAntiSpyware=1）", 80)
	}
	for _, p := range []string{
		`SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`,
		`SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`,
	} {
		if dwordIs1(p, "DisableRealtimeMonitoring") {
			addDefender("DisableRealtimeMonitoring", `HKLM\`+p,
				"Defender 实时保护被关闭（DisableRealtimeMonitoring=1）", 80)
			break
		}
	}
	for _, p := range []string{
		`SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`,
		`SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths`,
	} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.QUERY_VALUE); err == nil {
			names, _ := k.ReadValueNames(-1)
			k.Close()
			for _, n := range names {
				// 排除项不走降噪：它指向一个具体路径，是有人主动加进去的，
				// 和「装了别的杀软所以 Defender 让位」不是一回事。
				add("Defender排除项", n, "Defender 添加了排除路径（常被用于免杀）: "+n, 55)
			}
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesRoot+`\WinDefend`, registry.QUERY_VALUE); err == nil {
		start, _, e := k.GetIntegerValue("Start")
		k.Close()
		if e == nil && start == 4 {
			addDefender("WinDefend服务被禁用", `HKLM\`+servicesRoot+`\WinDefend`,
				"Windows Defender 服务被设为禁用（Start=4）", 75)
		}
	}
	return out
}

// collectFirewallOff 读三个防火墙 profile 的启用状态。
//
// 读注册表而不是跑 netsh / Get-NetFirewallProfile：这个片段本来就是在查「有人动过
// 系统防护」，而命令行工具和 WMI 正是同一类攻击会挂钩、劫持或直接删掉的东西。
// 注册表是这几条途径里最难被无声篡改的一层。
func collectFirewallOff() []model.PersistenceItem {
	profiles := []struct{ key, name string }{
		{"DomainProfile", "域"},
		{"StandardProfile", "专用"},
		{"PublicProfile", "公用"},
	}
	states := make([]fwProfile, 0, len(profiles))
	for _, p := range profiles {
		st := fwProfile{Name: p.name}
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, fwPolicyRoot+`\`+p.key, registry.QUERY_VALUE); err == nil {
			// 值缺失时 Windows 按「启用」处理，所以只有真读到了才置 Present。
			if v, _, err := k.GetIntegerValue("EnableFirewall"); err == nil {
				st.Present, st.Enabled = true, v != 0
			}
			k.Close()
		}
		states = append(states, st)
	}
	score, reason := firewallOffVerdict(states)
	if score == 0 {
		return nil
	}
	item := shared.NewPersistItem("防御被禁用", "Windows 防火墙被关闭", `HKLM\`+fwPolicyRoot, "注册表", "")
	return []model.PersistenceItem{shared.BumpPersistence(item, score, reason)}
}

// collectSafeBootAbuse 检查安全模式是否被滥用：白名单里被塞进非出厂项，或本机此刻
// 就跑在安全模式里。
//
// 手法（T1562.009）是把自己注册成服务、加入 SafeBoot 白名单、再让机器重启进安全模式——
// 安全模式下几乎所有安全软件的服务与驱动都不加载，而白名单里的照常启动。
// 这是绕开杀软而不是对抗杀软，Snatch 等勒索家族公开用过。
func collectSafeBootAbuse() []model.PersistenceItem {
	var out []model.PersistenceItem
	add := func(name, where, reason string, score int) {
		item := shared.NewPersistItem("防御被禁用", name, where, "注册表", "")
		out = append(out, shared.BumpPersistence(item, score, reason))
	}

	// SafeBoot\Option 这个键只在系统以安全模式启动时才由 Windows 建出来，
	// 读到它就等于「此刻正跑在安全模式里」。
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, safeBootRoot+`\Option`, registry.QUERY_VALUE); err == nil {
		v, _, e := k.GetIntegerValue("OptionValue")
		k.Close()
		if e == nil {
			mode := "Minimal"
			switch v {
			case 2:
				mode = "Network"
			case 3:
				mode = "DsRepair"
			}
			if score, reason := safeBootActiveVerdict(mode); score > 0 {
				add("当前运行在安全模式", `HKLM\`+safeBootRoot+`\Option`, reason, score)
			}
		}
	}

	// Minimal 与 Network 两份白名单大量重叠，同一项报两次只会让人以为有两个问题。
	seen := make(map[string]bool)
	for _, set := range []string{"Minimal", "Network"} {
		base := safeBootRoot + `\` + set
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			key := strings.ToLower(n)
			if seen[key] {
				continue
			}
			seen[key] = true
			// 主判据是这一项指向的二进制在哪（见 safeBootEntryVerdict），所以要顺着
			// 名字去 Services 下取 ImagePath。键的最后写入时间只作为加权：系统更新
			// 会刷新出厂项的时间戳，单靠它判定会把正常服务报成高危。
			recent := false
			if sk, err := registry.OpenKey(registry.LOCAL_MACHINE, base+`\`+n, registry.QUERY_VALUE); err == nil {
				if ki, e := sk.Stat(); e == nil && time.Since(ki.ModTime()) < safeBootRecentWindow {
					recent = true
				}
				sk.Close()
			}
			if score, reason := safeBootEntryVerdict(n, serviceImagePath(n), recent); score > 0 {
				add("安全模式白名单: "+n, `HKLM\`+base+`\`+n, reason, score)
			}
		}
	}
	return out
}

// serviceImagePath 取一个服务的 ImagePath（服务不存在或没有该值时返回空串）。
//
// 用 GetStringValue 而不是 ExpandString 展开：判据里对 %SystemRoot% 这类变量做的是
// 字面替换，不依赖本进程的环境——展开一次反而会在 WOW64 重定向的机器上给出
// 与实际加载路径不一致的结果。
func serviceImagePath(service string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesRoot+`\`+service, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("ImagePath")
	if err != nil {
		return ""
	}
	return v
}

// collectSecProductState 检查已安装的第三方安全软件是否被停用，并返回仍在运行的那些
// 产品名——它是 Defender 判据的降噪输入。
//
// 「已安装」以注册表里有服务键为准：服务键不存在就是没装，那既不是缺口也不是痕迹，
// 一台没装火绒的机器不该因此挨一条告警。
func collectSecProductState() (active []string, items []model.PersistenceItem) {
	// 进程名集合按需加载：只有确实装了安全软件、且它被配置为自启时，才需要判断「在不在跑」。
	// 一台没装任何第三方杀软的机器不该为此付一次全进程枚举的开销。
	var procNames map[string]bool
	runningProcs := func() map[string]bool {
		if procNames != nil {
			return procNames
		}
		procNames = make(map[string]bool)
		ps, err := process.Processes()
		if err != nil {
			return procNames
		}
		for _, p := range ps {
			if n, err := p.Name(); err == nil && n != "" {
				procNames[strings.ToLower(n)] = true
			}
		}
		return procNames
	}

	seenProduct := make(map[string]bool)
	for _, sp := range secProducts {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesRoot+`\`+sp.Service, registry.QUERY_VALUE)
		if err != nil {
			continue // 没装这款产品
		}
		start, _, e := k.GetIntegerValue("Start")
		k.Close()
		if e != nil {
			continue
		}

		running := false
		if start <= 2 {
			names := runningProcs()
			for _, pn := range sp.Procs {
				if names[pn] {
					running = true
					break
				}
			}
		}
		if running && !seenProduct[sp.Product] {
			seenProduct[sp.Product] = true
			active = append(active, sp.Product)
		}
		if score, reason := secStartVerdict(sp.Product, start, running); score > 0 {
			item := shared.NewPersistItem("防御被禁用", "安全软件被停用: "+sp.Product,
				`HKLM\`+servicesRoot+`\`+sp.Service, "注册表", "")
			items = append(items, shared.BumpPersistence(item, score, reason))
		}
	}
	return active, items
}
