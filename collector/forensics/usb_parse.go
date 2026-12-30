package forensics

import (
	"strings"
	"time"

	"guardian/collector/shared"
)

// USBSTOR 注册表记录的解析与判定。不带平台标签，便于用真实键名样本验证。
//
// 这类记录是数据外带与「摆渡」攻击的核心物证：内网隔离环境里，攻击者拿不到网络出口，
// U 盘就是唯一通道。注册表里的 USBSTOR 项是持久的（拔掉设备不会消失，重装驱动也保留），
// 所以它常常是唯一还能证明「某块盘在某个时间点插过这台机器」的痕迹。
//
// 采集侧（usb_windows.go）只有 Windows 实现，且刻意不设其它平台的空壳函数：
// USBSTOR 是 Windows 注册表专有产物，Linux 侧的 USB 痕迹在 journal/dmesg 里，
// 是完全不同的机制。给它一个返回 nil 的跨平台空壳只会制造「查过了、没有」的错觉。

// usbDevice 一个曾接入过本机的 USB 存储设备。
type usbDevice struct {
	Class   string // 设备类：Disk / CdRom / Other
	Vendor  string
	Product string
	Rev     string
	Serial  string

	// SerialIsGenerated 序列号由 Windows 生成，而非设备自报。
	//
	// 取证上这个区别很关键：设备自报的序列号能跨机器关联同一块盘（「这块盘在三台机器上
	// 都插过」是横向摆渡的直接证据），而 Windows 生成的 ID 只在本机有意义——
	// 拿它去跨机比对，会对同一个设备得出「不是同一个」的错误结论。
	SerialIsGenerated bool

	FirstConnect time.Time // 首次接入（0065 FirstInstallDate）
	LastConnect  time.Time // 末次接入（0066 LastArrivalDate）
	LastRemove   time.Time // 末次移除（0067 LastRemovalDate）
}

// usbMaxDevices 单次上报的设备条数上限。USBSTOR 在一台用了几年的办公机上
// 可以攒下几十条，但不会有几千条；给个上限只是防御异常情况。
const usbMaxDevices = 100

// parseUSBStorKey 解析 USBSTOR 下的设备键名，形如
// Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00。
//
// Windows 把设备字符串里的空格等字符替换成了下划线，这里反向还原成空格。
// 反向转换在理论上有歧义（产品名本身可能带下划线），但主流取证工具都这么做，
// 且这个字段只用于人读的展示——真正用于设备同一性判定的是序列号。
func parseUSBStorKey(key string) usbDevice {
	d := usbDevice{}
	parts := strings.Split(key, "&")
	for i, p := range parts {
		switch {
		case strings.HasPrefix(p, "Ven_"):
			d.Vendor = usbUnescape(p[len("Ven_"):])
		case strings.HasPrefix(p, "Prod_"):
			d.Product = usbUnescape(p[len("Prod_"):])
		case strings.HasPrefix(p, "Rev_"):
			d.Rev = usbUnescape(p[len("Rev_"):])
		case i == 0:
			d.Class = usbUnescape(p)
		}
	}
	return d
}

// usbUnescape 还原设备字符串里被替换成下划线的空格，并去掉首尾空白。
func usbUnescape(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "_", " "))
}

// usbSerialIsGenerated 判断实例 ID 是否由 Windows 生成而非设备自报。
//
// 判据来自微软对设备实例 ID 的规定：设备不提供序列号时，Windows 生成的 ID
// 第二个字符是 '&'（如 7&1e4a2b8c&0）。真实序列号不会有这个形态。
func usbSerialIsGenerated(serial string) bool {
	return len(serial) > 1 && serial[1] == '&'
}

// usbDeviceLabel 设备的展示名。厂商与型号都读不出时退回序列号，
// 不返回空串——报告里一行没有名字的记录等于没有信息。
func usbDeviceLabel(d usbDevice) string {
	var b []string
	if d.Vendor != "" {
		b = append(b, d.Vendor)
	}
	if d.Product != "" {
		b = append(b, d.Product)
	}
	if len(b) == 0 {
		if d.Serial != "" {
			return "未知设备 " + d.Serial
		}
		return "未知 USB 存储设备"
	}
	return strings.Join(b, " ")
}

// parseWPDKey 解析 Windows Portable Devices 下的设备键名，形如
// USB#VID_22D9&PID_2764#E0B3990F 或 USB#VID_05AC&PID_12A8&MI_00#6&3AB2838D&2&0000。
//
// 这类设备走 MTP 协议接入（手机、平板、相机），不出现在 USBSTOR 里——它们不是
// 大容量存储设备，Windows 不给它们分配盘符。只查 USBSTOR 会把这条通道整个漏掉，
// 而拿手机拷文件如今比插 U 盘更常见，也更不容易引起注意。
func parseWPDKey(key string) (vid, pid, serial string) {
	parts := strings.Split(key, "#")
	if len(parts) < 3 {
		return "", "", ""
	}
	for _, f := range strings.Split(parts[1], "&") {
		switch {
		case strings.HasPrefix(f, "VID_"):
			vid = strings.ToUpper(f[len("VID_"):])
		case strings.HasPrefix(f, "PID_"):
			pid = strings.ToUpper(f[len("PID_"):])
		}
	}
	// 序列号段可能自身含 &（系统生成的实例 ID），所以取第 2 个 # 之后的全部内容。
	serial = strings.Join(parts[2:], "#")
	return vid, pid, serial
}

// usbMobileVendors 移动设备厂商的 USB VID。
//
// 只收手机/平板厂商，不做成通用 VID 表：这里的用途不是给设备起名字（FriendlyName
// 通常已经有了），而是回答「接入的是不是一台可以装满数据走人的个人设备」。
// 键盘鼠标的 VID 收进来对这个判断毫无帮助，只会让表无限膨胀。
var usbMobileVendors = map[string]string{
	"05AC": "Apple", "04E8": "Samsung", "22D9": "OPPO/一加", "2717": "小米",
	"12D1": "华为", "2A70": "一加", "18D1": "Google/Android", "0BB4": "HTC",
	"19D2": "中兴", "2A45": "魅族", "1004": "LG", "0FCE": "索尼",
	"2916": "Android 通用", "1BBB": "TCL/阿尔卡特", "2970": "vivo",
}

// wpdVerdict 给一个 MTP/WPD 设备记录评分。
//
// 与 usbVerdict 同一条线：分数压在 high 阈值以下。接入一台手机在办公终端上极其普遍
// （充电就会产生记录），把它报成高危等于让整个高危区失去意义。
// 它的价值在于「事发时段有一台个人设备连过这台机器」这个事实能进时间线。
func wpdVerdict(vid string, lastWrite time.Time) (int, []string) {
	score := 10
	reasons := []string{"曾接入 MTP/WPD 设备（手机、平板、相机可作为存储介质带走数据 T1052.001）"}
	if v, ok := usbMobileVendors[vid]; ok {
		score += 8
		reasons = append(reasons, "设备厂商为 "+v+"（个人移动设备，可容纳大量数据且便于携带）")
	}
	if !lastWrite.IsZero() {
		if h := lastWrite.Local().Hour(); h >= usbOffHoursStart && h < usbOffHoursEnd {
			score += 25
			reasons = append(reasons, "注册表项末次写入在 "+shared.FmtLocalTime(lastWrite)+
				"（非工作时段），该时间近似设备末次接入时间")
		}
	}
	// WPD 键不像 USBSTOR 那样记录接入/移除时间，只能用注册表项的写入时间近似。
	// 必须写明这是近似值：把它当成精确接入时间去和其它证据对齐会得出错误结论。
	reasons = append(reasons, "该来源仅有注册表项写入时间，非精确接入时刻；"+
		"精确时间需查 Microsoft-Windows-DriverFrameworks-UserMode/Operational 日志")
	return score, reasons
}

// usbOffHoursStart/End 视为「非工作时间」的小时区间（含起、不含止）。
// 取 0 点到 6 点：这个窗口里插盘的合法理由很少，而数据外带偏好这个时段。
const (
	usbOffHoursStart = 0
	usbOffHoursEnd   = 6
)

// usbQuickRemoveWindow 接入后被视为「即插即拔」的时长阈值。
const usbQuickRemoveWindow = 10 * time.Minute

// usbVerdict 给一个 USB 设备记录评分并给出理由。
//
// 基础分刻意压得很低：绝大多数机器都合法用过 U 盘，把每条记录都报成风险
// 只会让使用者关掉整个维度。真正的价值在两处——一是接入时间能和其它证据在
// 时间线上对齐（「12:03 插盘 → 12:05 大量文件被打包」），二是下面这几条时间特征。
//
// 判定只依赖记录自身携带的时间，不读当前时钟：「距今几天」这类判据在一台刚装好的
// 机器上会把所有设备都命中，而它换来的信息量还不如时间线上的对齐关系。
//
// 分数上限刻意压在 high 阈值（60）以下。USB 接入是间接证据——它能证明有人在场插过盘，
// 但不能证明数据被带走；深夜拷日志、重装系统都是这个形态。让它占据高危位会稀释
// Webshell、影子账号这类直接证据，而高危区一旦掺进需要人工判断的条目，
// 整个高危区就不再值得优先处理了。新增判据时同样要守住这条线。
func usbVerdict(d usbDevice) (int, []string) {
	score := 12
	reasons := []string{"曾接入过 USB 存储设备（数据外带与摆渡攻击的必经通道 T1052.001/T1091）"}

	if !d.LastConnect.IsZero() {
		if h := d.LastConnect.Local().Hour(); h >= usbOffHoursStart && h < usbOffHoursEnd {
			score += 30
			reasons = append(reasons, "末次接入在 "+shared.FmtLocalTime(d.LastConnect)+
				"（非工作时段），需核对当时是否有人在现场")
		}
		// 接入后很快拔掉，配合深夜就是典型的摆渡形态：插上、拷走、拔掉。
		// 单独出现时信号弱（插错口马上拔掉也是这个形态），所以只小幅加分。
		if !d.LastRemove.IsZero() {
			if dur := d.LastRemove.Sub(d.LastConnect); dur > 0 && dur < usbQuickRemoveWindow {
				score += 15
				reasons = append(reasons, "接入后 "+dur.Round(time.Second).String()+
					" 即移除（短暂接入常见于拷贝完即走）")
			}
		}
	}

	// 首次与末次接入是同一次：这块盘只在这台机器上出现过一回，长期使用的自有 U 盘
	// 不是这个形态。不加分——新装机器上每块盘都是这个形态，它只在配合上面的时间
	// 特征时才有意义，单独加分会把「首次使用一块新盘」也顶上分数。
	if !d.FirstConnect.IsZero() && !d.LastConnect.IsZero() &&
		d.LastConnect.Sub(d.FirstConnect).Abs() < time.Minute {
		reasons = append(reasons, "仅接入过一次（首次与末次接入为同一时刻）")
	}

	if d.SerialIsGenerated {
		// 不加分：大量廉价 U 盘都不上报序列号，按此加分会制造一整类误报。
		// 但必须写进理由——否则使用者会拿这个 ID 去跨机比对，得出错误结论。
		reasons = append(reasons, "序列号由 Windows 生成（设备未上报唯一序列号），"+
			"该 ID 仅在本机有效，不能用于跨机器关联同一设备")
	}

	if d.FirstConnect.IsZero() && d.LastConnect.IsZero() {
		// Windows 7 及更早版本不写 0064-0067 这几个属性值。
		// 说明「查不到时间」而不是留空，否则空时间列会被读成「刚刚接入」或「记录缺失」。
		reasons = append(reasons, "注册表未记录接入时间（Windows 7 及更早版本不写该属性），"+
			"需改用 C:\\Windows\\INF\\setupapi.dev.log 核对首次安装时间")
	}
	return score, reasons
}
