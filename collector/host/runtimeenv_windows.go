//go:build windows

package host

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectRuntimeEnv 采集本次扫描的运行环境自证。
//
// Windows 侧的第二个返回值恒为空：容器逃逸面是 Linux 容器特有的判据
// （docker.sock、CapEff、宿主目录 bind mount），Windows 容器没有对应物。
// 保留这个返回值是为了让两侧签名一致，scan.go 不必按平台分叉。
//
// 本平台的重点不是「我在不在容器里」（Windows 容器在应急现场极罕见），而是
// 反过来的那一面：**这台 Windows 上装没装 WSL**。WSL2 把整个 Linux 文件系统
// 封在一个 ext4.vhdx 里，Windows 侧的文件遍历、Webshell 扫描、规则引擎全都
// 进不去；攻击者拿它藏工具是真实手法，而报告里若对此只字不提，读的人无从知道
// 这块地方根本没被看过。
func CollectRuntimeEnv() (model.RuntimeEnv, []model.PersistenceItem) {
	inContainer, why := detectWindowsContainer()
	in := windowsRuntimeInputs{
		SysVendor:     biosValue("SystemManufacturer"),
		ProductName:   biosValue("SystemProductName"),
		BoardVendor:   biosValue("BaseBoardManufacturer"),
		InContainer:   inContainer,
		ContainerWhy:  why,
		WSLDistros:    enumWSLDistros(),
		WSLEnumerator: currentWindowsUser(),
	}
	return buildWindowsRuntimeEnv(in), nil
}

// biosValue 读取一项 SMBIOS 标识。
//
// 走注册表而不是 WMI：HKLM\HARDWARE\DESCRIPTION 是内核在启动时按 SMBIOS 填的，
// 普通用户就能读；Win32_ComputerSystem 要起 WMI 服务，在被攻击者停掉 WMI 的
// 机器上正好读不到——而那种机器恰恰是最需要判断环境的。
func biosValue(name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// detectWindowsContainer 判断是否运行在 Windows 容器内。
//
// 判据是容器执行代理 CExecSvc——Windows Server Container 与 Hyper-V 隔离容器
// 都靠它在容器内代理进程创建，宿主机上不注册这个服务。
//
// 可靠性明确不如 Linux 侧：那边有 /.dockerenv、cgroup 路径、overlay rootfs 等
// 多路互不相干的证据，这里实际上只有一条。所以判定为容器时依据会原样写进
// Evidence，让人能自己复核；判不出来时也不会反过来断言「一定在宿主机上」。
func detectWindowsContainer() (bool, string) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\cexecsvc`, registry.QUERY_VALUE); err == nil {
		k.Close()
		return true, "注册表存在服务 cexecsvc（Container Execution Agent，仅在 Windows 容器内部注册）"
	}
	if sysroot := os.Getenv("SystemRoot"); sysroot != "" {
		if p := filepath.Join(sysroot, "System32", "CExecSvc.exe"); shared.FileExists(p) {
			return true, "存在容器执行代理 " + p + "（Windows 容器内部组件）"
		}
	}
	return false, ""
}

// lxssKeyPath WSL 发行版的注册位置，挂在**用户**配置单元下而不是 HKLM。
const lxssKeyPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss`

// enumWSLDistros 枚举本机注册的 WSL 发行版，覆盖所有能读到的账号。
//
// 遍历 HKEY_USERS 而不是只看 HKCU：WSL 发行版按 Windows 账号分别注册，只读当前
// 用户的配置单元，会把「别的账号装了 WSL」整片漏掉——而这正是需要声明的盲区。
// 与浏览器历史那边「覆盖本机全部账号的配置文件」是同一个考虑。
//
// 未登录账号的配置单元不会挂载到 HKEY_USERS，这部分读不到；wslBlindspot 会把
// 「本次以谁的身份枚举」写进声明，让人知道这份清单可能不全。
func enumWSLDistros() []wslDistro {
	root, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer root.Close()
	sids, _ := root.ReadSubKeyNames(-1)

	profiles := profileNames()
	var out []wslDistro
	for _, sid := range sids {
		// _Classes 是每个账号的 HKCR 映射，不是账号本身，跳过免得同一个用户数两遍。
		if strings.HasSuffix(sid, "_Classes") {
			continue
		}
		lx, e := registry.OpenKey(root, sid+`\`+lxssKeyPath, registry.ENUMERATE_SUB_KEYS)
		if e != nil {
			continue
		}
		guids, _ := lx.ReadSubKeyNames(-1)
		owner := profiles[strings.ToUpper(sid)]
		if owner == "" {
			owner = sid
		}
		for _, g := range guids {
			if d, ok := readWSLDistro(lx, g, owner); ok {
				out = append(out, d)
			}
		}
		lx.Close()
	}
	return out
}

// readWSLDistro 读取一个 WSL 发行版注册项。
func readWSLDistro(parent registry.Key, guid, owner string) (wslDistro, bool) {
	k, err := registry.OpenKey(parent, guid, registry.QUERY_VALUE)
	if err != nil {
		return wslDistro{}, false
	}
	defer k.Close()
	name, _, err := k.GetStringValue("DistributionName")
	if err != nil || strings.TrimSpace(name) == "" {
		// 没有发行版名的子键不是发行版（Lxss 下还挂着 DefaultDistribution 之类的值）。
		return wslDistro{}, false
	}
	d := wslDistro{Name: strings.TrimSpace(name), Owner: owner}
	if bp, _, e := k.GetStringValue("BasePath"); e == nil {
		// BasePath 常写成 \\?\C:\Users\... 的形式，去掉前缀好让人直接粘去资源管理器。
		d.BasePath = strings.TrimPrefix(strings.TrimSpace(bp), `\\?\`)
	}
	if v, _, e := k.GetIntegerValue("Version"); e == nil {
		d.Version = int(v)
	}
	return d, true
}

// profileNames 建立 SID → 账号名的映射，取自 ProfileList 的 ProfileImagePath。
//
// 用注册表而不是 LookupAccountSid：后者要走 LSA，域账号在断网或域控不可达时会
// 卡住数秒到超时——应急工具在现场断网的机器上跑是常态。
func profileNames() map[string]string {
	out := map[string]string{}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return out
	}
	defer k.Close()
	sids, _ := k.ReadSubKeyNames(-1)
	for _, sid := range sids {
		sk, e := registry.OpenKey(k, sid, registry.QUERY_VALUE)
		if e != nil {
			continue
		}
		if p, _, e2 := sk.GetStringValue("ProfileImagePath"); e2 == nil {
			if base := filepath.Base(strings.TrimSpace(p)); base != "." && base != string(filepath.Separator) {
				out[strings.ToUpper(sid)] = base
			}
		}
		sk.Close()
	}
	return out
}

// currentWindowsUser 当前运行身份，用于说明这份 WSL 清单是以谁的视角枚举的。
func currentWindowsUser() string {
	u := os.Getenv("USERNAME")
	if u == "" {
		return ""
	}
	if d := os.Getenv("USERDOMAIN"); d != "" {
		return d + `\` + u
	}
	return u
}
