//go:build windows

package forensics

import (
	"errors"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// usbStorRoot USB 存储设备的枚举键。Enum 树下的记录在设备拔出后依然保留，
// 这正是它的取证价值：能证明一块现在已经不在场的盘曾接入过本机。
const usbStorRoot = `SYSTEM\CurrentControlSet\Enum\USBSTOR`

// usbPropsGUID 设备安装/接入时间所在的属性集 GUID。
// 下面 0064-0067 四个值都是 8 字节小端 FILETIME。
const usbPropsGUID = `{83da6326-97a6-4088-9453-a1923f573b29}`

const (
	usbPropInstallDate  = "0064" // 驱动安装时间
	usbPropFirstInstall = "0065" // 首次接入
	usbPropLastArrival  = "0066" // 末次接入
	usbPropLastRemoval  = "0067" // 末次移除
)

// wpdRoot MTP/WPD 设备（手机、平板、相机）的记录位置。
// 这类设备不出现在 USBSTOR 里——Windows 不给它们分配盘符，走的是 MTP 协议。
const wpdRoot = `SOFTWARE\Microsoft\Windows Portable Devices\Devices`

// CollectUSBHistory 外接存储设备接入历史：USB 大容量存储（U 盘/移动硬盘）+ MTP 设备（手机/平板）。
//
// 采集范围是注册表里的全量历史，不受 -days 时间窗限制。这是有意的：这两处都不是滚动
// 日志而是持久记录，一块在时间窗之前插过、之后再没出现的盘，恰恰是「外带完成后被带走」
// 的形态——按时间窗过滤会把最该看的那条记录裁掉。
//
// 返回 EventLogItem 而不是新建维度类型，是为了自动汇入攻击时间线（timeline.go 纳入
// r.EventLogs）。接入时间单独看意义有限，和「大量文件被访问」「压缩包落地」
// 在同一条时间轴上对齐才构成证据。
func CollectUSBHistory() []model.EventLogItem {
	var out []model.EventLogItem
	out = append(out, usbStorHistory()...)
	out = append(out, wpdHistory()...)
	return usbSorted(out)
}

// usbStorHistory 读 USBSTOR 枚举树，即曾接入的 U 盘与移动硬盘。
func usbStorHistory() []model.EventLogItem {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, usbStorRoot, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		// 这里必须区分两种失败，它们的结论完全相反：
		//   键不存在 = 这台机器从未接入过 USB 大容量存储，是一条有效的阴性结论；
		//   拒绝访问 = 什么都不知道，而报告若留空会被读成上面那条。
		// 取证工具最不能做的就是把「没查到」和「查了没有」显示成同一个样子。
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return []model.EventLogItem{usbAccessDeniedNotice(usbStorRoot, err)}
	}
	defer root.Close()

	devKeys, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return []model.EventLogItem{usbAccessDeniedNotice(usbStorRoot, err)}
	}
	var out []model.EventLogItem
	for _, dk := range devKeys {
		base := parseUSBStorKey(dk)
		for _, inst := range usbInstanceIDs(dk) {
			d := base
			d.Serial = inst
			d.SerialIsGenerated = usbSerialIsGenerated(inst)
			d.FirstConnect, d.LastConnect, d.LastRemove = usbInstanceTimes(dk, inst)

			var r shared.RiskAccumulator
			r.Merge(usbVerdict(d)) // 判定逻辑在 usb_parse.go 里独立可测，这里只负责接进来
			lvl, sc, rr := r.Result()
			out = append(out, model.EventLogItem{
				Time:        shared.FmtLocalTime(d.LastConnect),
				Channel:     "USBSTOR",
				Category:    "USB存储接入",
				Detail:      usbDetail(d),
				RiskLevel:   lvl,
				RiskScore:   sc,
				RiskReasons: rr,
			})
			if len(out) >= usbMaxDevices {
				return out
			}
		}
	}
	return out
}

// wpdHistory 读 Windows Portable Devices，即曾接入的手机/平板/相机等 MTP 设备。
//
// 单独查这一处是因为 MTP 设备完全不进 USBSTOR：它们没有盘符，在「可移动存储」
// 的策略与审计视野之外，而用手机拷文件如今比插 U 盘更常见也更不惹眼。
func wpdHistory() []model.EventLogItem {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, wpdRoot, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return []model.EventLogItem{usbAccessDeniedNotice(wpdRoot, err)}
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return []model.EventLogItem{usbAccessDeniedNotice(wpdRoot, err)}
	}

	var out []model.EventLogItem
	for _, n := range names {
		vid, pid, serial := parseWPDKey(n)
		friendly, lastWrite := wpdDeviceInfo(n)

		var r shared.RiskAccumulator
		r.Merge(wpdVerdict(vid, lastWrite))
		lvl, sc, rr := r.Result()

		label := friendly
		if label == "" {
			label = "未知 MTP 设备"
			if v, ok := usbMobileVendors[vid]; ok {
				label = v + " 设备"
			}
		}
		detail := label + " VID=" + vid + " PID=" + pid + " 序列号=" + serial
		if usbSerialIsGenerated(serial) {
			detail += "[系统生成]"
		}
		if s := shared.FmtLocalTime(lastWrite); s != "" {
			detail += " 注册表项写入时间=" + s
		}
		out = append(out, model.EventLogItem{
			Time:        shared.FmtLocalTime(lastWrite),
			Channel:     "WPD",
			Category:    "便携设备接入",
			Detail:      detail,
			RiskLevel:   lvl,
			RiskScore:   sc,
			RiskReasons: rr,
		})
		if len(out) >= usbMaxDevices {
			break
		}
	}
	return out
}

// wpdDeviceInfo 读一个 WPD 设备的显示名与注册表项写入时间。
// FriendlyName 往往直接写着设备主人（「张三的 iPhone」），是这一维度里
// 信息密度最高的一个字段。
func wpdDeviceInfo(devKey string) (friendly string, lastWrite time.Time) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, wpdRoot+`\`+devKey, registry.QUERY_VALUE)
	if err != nil {
		return "", time.Time{}
	}
	defer k.Close()
	friendly, _, _ = k.GetStringValue("FriendlyName")
	if st, err := k.Stat(); err == nil {
		lastWrite = st.ModTime()
	}
	return strings.TrimSpace(friendly), lastWrite
}

// usbAccessDeniedNotice 采集受限时的显式说明项。
//
// 单独产出一条记录而不是静默返回，是这个模块能不能被信任的关键：使用者看到
// 「无 USB 接入记录」时会当成阴性结论用于定案，而权限不足下的空结果什么都不能说明。
// 这条记录同时给出提权跑法，让人能真的把这个维度补齐。
//
// Detail 与 Linux 侧走同一个 usbNoticeDetail：正文要自解释，且要挡住 err.Error() 里
// 可能带出的制表符——-table eventlogs 导出的是 tab 分隔的五列，只有 detail 这一列，
// 上面那三条 RiskReasons 在那条路径上全部丢失。原来这里写的是「注册表 X 读取失败，
// 外接存储接入历史未采集」，读的人拿到的就只有这一句：它说了没采到，却没说这不等于
// 没接入过，也没说怎么补齐——而这两样才是这条记录存在的理由。
func usbAccessDeniedNotice(path string, err error) model.EventLogItem {
	var r shared.RiskAccumulator
	r.Add(35, "无法读取注册表 "+path+"（"+err.Error()+"），本次未能采集外接设备接入历史")
	r.Add(0, "该结果为「未采集」而非「无记录」，不能作为「未接入过外接存储」的依据")
	r.Add(0, "USBSTOR 枚举树通常需要更高权限，可用 PsExec -s -i 以 SYSTEM 身份重跑本工具")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Time:     "",
		Channel:  "USBSTOR",
		Category: "外接设备采集受限",
		Detail: usbNoticeDetail("无法读取注册表 " + path + "（" + err.Error() +
			"），本次未能采集外接设备接入历史；该结果为「未采集」而非「无记录」，" +
			"不能作为「未接入过外接存储」的依据，可用 PsExec -s -i 以 SYSTEM 身份重跑本工具补齐"),
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// usbDetail 一行内说清「什么设备、什么时候插的、插过几次」。
func usbDetail(d usbDevice) string {
	var b strings.Builder
	b.WriteString(usbDeviceLabel(d))
	if d.Rev != "" {
		b.WriteString(" (Rev " + d.Rev + ")")
	}
	b.WriteString(" 序列号=" + d.Serial)
	if d.SerialIsGenerated {
		b.WriteString("[系统生成]")
	}
	if s := shared.FmtLocalTime(d.FirstConnect); s != "" {
		b.WriteString(" 首次接入=" + s)
	}
	if s := shared.FmtLocalTime(d.LastConnect); s != "" {
		b.WriteString(" 末次接入=" + s)
	}
	if s := shared.FmtLocalTime(d.LastRemove); s != "" {
		b.WriteString(" 末次移除=" + s)
	}
	return b.String()
}

// usbSorted 按接入时间倒序（最近的在前）。同一批设备里没有时间的排在最后，
// 而不是靠零值排到最前面冒充「最新接入」。
func usbSorted(in []model.EventLogItem) []model.EventLogItem {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i].Time, in[j].Time
		if (a == "") != (b == "") {
			return b == ""
		}
		return a > b
	})
	return in
}

// usbInstanceIDs 列出一个设备键下的实例（序列号）子键。
func usbInstanceIDs(devKey string) []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, usbStorRoot+`\`+devKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	return names
}

// usbInstanceTimes 读取一个设备实例的首次接入/末次接入/末次移除时间。
// 读不到的返回零值——由 usbVerdict 负责把「查不到时间」明确写进报告，
// 而不是在这里编一个时间出来。
func usbInstanceTimes(devKey, inst string) (first, last, removed time.Time) {
	path := usbStorRoot + `\` + devKey + `\` + inst + `\Properties\` + usbPropsGUID
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	// 每个属性通常还嵌一层子键（形如 ...\0066\00000000），值存在子键的默认值上。
	// 这层结构在不同 Windows 版本上略有差异，所以直接取值和下钻两种放法都试。
	read := func(prop string) time.Time {
		if t, ok := usbReadFiletime(k, prop); ok {
			return t
		}
		sub, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+prop, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			return time.Time{}
		}
		defer sub.Close()
		if t, ok := usbReadFiletime(sub, ""); ok {
			return t
		}
		names, _ := sub.ReadSubKeyNames(-1)
		for _, n := range names {
			ssub, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+prop+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			t, ok := usbReadFiletime(ssub, "")
			ssub.Close()
			if ok {
				return t
			}
		}
		return time.Time{}
	}
	return read(usbPropFirstInstall), read(usbPropLastArrival), read(usbPropLastRemoval)
}

// usbReadFiletime 从一个键上读出 FILETIME 值。name 为空时读默认值。
// 注册表里同一个值在不同版本上有 REG_BINARY 与 REG_QWORD 两种存法，都要接。
func usbReadFiletime(k registry.Key, name string) (time.Time, bool) {
	if b, _, err := k.GetBinaryValue(name); err == nil {
		if t, ok := shared.FiletimeToTime(b); ok {
			return t, true
		}
	}
	if q, _, err := k.GetIntegerValue(name); err == nil {
		if t, ok := shared.FiletimeUint64ToTime(q); ok {
			return t, true
		}
	}
	return time.Time{}, false
}
