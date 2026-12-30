package forensics

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
)

// Linux 内核 USB 消息的解析与判定。不带平台标签，便于用真实日志行验证。
//
// 与 Windows 侧的取证价值相同（数据外带、内网摆渡），但**证据强度完全不同**，
// 这个差别必须一路带到报告里：
//
// Windows 的 USBSTOR 注册表项是持久的——拔掉设备不消失、重装驱动仍保留，所以它常常是
// 唯一还能证明「某块盘在某个时间点插过这台机器」的痕迹。Linux 没有任何对应的持久记录，
// USB 接入历史只存在于内核日志里，而内核日志会轮转（logrotate 默认留 4 周）、会被
// journald 按容量丢弃、也能被 root 直接清掉。于是「查不到接入记录」在 Linux 上
// **不等于**「没插过盘」，而在 Windows 上这个推断要强得多。
//
// 采集侧在 usb_linux.go。判据放在这里而不是那边，是因为它最容易在现场静默失效：
// 内核的虚拟 root hub 每台机器都有（idVendor=1d6b），不排除的话每台机器稳定误报若干条，
// 而那几条长得跟真的接入记录一模一样。这种错必须用真实日志行在开发机上钉死。

// usbLinuxFoundationVID 内核虚拟控制器与 root hub 的厂商 ID（Linux Foundation）。
//
// 每台 Linux 机器都会为每条 USB 总线注册一个 root hub，announce_device 照样打印
// 「New USB device found」。实机验证下 WSL 的两条总线各产出一条，长得和真实设备
// 一模一样：idVendor=1d6b、idProduct=0002、有 Product 和 SerialNumber 字段。
//
// 这不是「可能误报」而是「必然误报」——它与是否插过盘完全无关，只与机器有几条总线有关。
// 排除掉不会漏真实设备：1d6b 是 Linux Foundation 自己的 VID，不用于任何量产外设。
const usbLinuxFoundationVID = "1d6b"

// usbKernelDevice 从内核日志重建出的一个 USB 设备。
//
// 与 Windows 侧的 usbDevice 分开建模，因为两边的原始事实不同：注册表给的是「设备曾被
// 安装过」加三个时间属性，内核日志给的是「每一次插拔各发生在什么时候」。硬塞进同一个
// 结构体就得给一半字段写「本平台不填」，而报告里最怕的就是分不清空值是「没有」还是
// 「没查」。共用的是判据的量纲——分数线与 usbVerdict 对齐，见 usbKernelVerdict。
type usbKernelDevice struct {
	VID     string // 厂商 ID，四位十六进制小写（如 0781）
	PID     string // 产品 ID，四位十六进制小写
	Vendor  string // Manufacturer 字符串，设备自报
	Product string // Product 字符串，设备自报
	Serial  string // SerialNumber 字符串，设备自报；大量廉价设备不报

	// IsStorage 该设备注册过 USB Mass Storage 接口。
	//
	// 判据来自 usb-storage 驱动自己打印的 "USB Mass Storage device detected"，
	// 而不是猜设备类：U 盘、移动硬盘、读卡器、以及切到 UMS 模式的手机都走这个驱动，
	// 靠 VID/PID 表去认反而会漏掉没见过的型号——而没见过的型号才是可疑的那些。
	IsStorage bool

	// IsHID 该设备注册过 HID（键盘/鼠标）接口。
	//
	// 单独存在毫无意义（每台机器都有键盘），价值在于和 IsStorage 同时为真——
	// 见 usbKernelVerdict 里那条 BadUSB 判据。
	IsHID bool

	FirstConnect time.Time // 日志窗口内的首次接入
	LastConnect  time.Time // 末次接入
	LastRemove   time.Time // 末次移除（USB disconnect）
	Connects     int       // 日志窗口内的接入次数
}

// usbKernelSession 一次接入会话的聚合中间态，按总线地址索引。
//
// 需要这一层是因为内核消息把一次接入拆成了七八行，而其中只有第一行和最后一行带
// 设备号，中间那些（Product、Manufacturer、SerialNumber）只带总线地址。
//
// 总线地址会被复用——拔掉 1-4 再插另一块盘还是 1-4，所以聚合不能只按地址：
// 必须在 disconnect 时结束会话，否则前后两块盘的字段会混进同一条记录，
// 报出一个「SanDisk 的 VID 配上金士顿的序列号」这样根本不存在的设备。
type usbKernelSession struct {
	addr string
	dev  usbKernelDevice
	at   time.Time // 本次接入时刻
}

// usbKernelLogLine 一行已剥去时间戳前缀的内核消息。
type usbKernelLogLine struct {
	// At 该行的墙钟时刻；无法确定时为零值。
	//
	// 零值必须能被下游区分出来：一条没有时刻的接入记录仍然是证据（「这块盘插过」），
	// 但它进不了时间线，也不能参与「非工作时段」判定。拿当前时间去填会造出一条
	// 看起来精确、实际编造的证据。
	At   time.Time
	Text string
}

// usbKernelTSLayouts journalctl 各输出格式的时间戳版式。
//
// short-iso 给的是 2026-08-27T20:12:00+0800——时区偏移不带冒号，不是合法 RFC3339，
// time.RFC3339 解不了它。short-iso-precise 多了毫秒。两个都收：默认格式取决于
// systemd 版本与调用参数，赌错一个就整批时间戳解析失败，而失败的表现是所有记录
// 都没有时刻，正好长得像「日志里就没写时间」。
var usbKernelTSLayouts = []string{
	"2006-01-02T15:04:05-0700",
	"2006-01-02T15:04:05.000000-0700",
	time.RFC3339,
	time.RFC3339Nano,
}

// usbKernelSyslogLayouts 传统 syslog 时间戳版式（无年份）。
var usbKernelSyslogLayouts = []string{
	"Jan 2 15:04:05",
	"Jan _2 15:04:05",
}

// parseKernelLogLine 从一行内核日志里剥出时刻与正文。
//
// 三种来源的前缀都要认，因为读取层会按可用性回退，同一次扫描里三种可能都出现：
//
//	journalctl -o short-iso  2026-08-27T20:12:00+0800 host kernel: usb 1-4: ...
//	/var/log/kern.log        Aug 27 09:03:56 host kernel: [ 0.282297] usb 1-4: ...
//	dmesg                    [    0.235221] usb 1-4: ...
//
// refTime 用于两件事，都必须由调用方给：
//
//   - syslog 时间戳没有年份。用当前年份会把去年 12 月的记录解析成今年 12 月，
//     得到一个未来时刻——而报告里出现未来时间会让整份结果的可信度归零。传日志文件的
//     mtime 进来，再对「比参考时间晚出一天以上」的结果减一年，跨年那一批就落回正确年份。
//   - dmesg 的 [秒数] 是相对开机时刻的。加上开机时刻才是墙钟；拿不到开机时刻时
//     宁可留零值，也不要把「开机后 123 秒」当成 1970 年那个时刻报出去。
func parseKernelLogLine(line string, refTime, bootTime time.Time) usbKernelLogLine {
	s := strings.TrimSpace(line)
	if s == "" {
		return usbKernelLogLine{}
	}
	var at time.Time

	// journalctl 的 ISO 时间戳：整行第一个空格之前。
	if i := strings.IndexByte(s, ' '); i > 0 {
		head := s[:i]
		// 先按长度粗筛，避免对每一行都跑四次 Parse——日志动辄百万行。
		if len(head) >= 19 && head[4] == '-' && head[7] == '-' {
			for _, l := range usbKernelTSLayouts {
				if t, err := time.Parse(l, head); err == nil {
					at, s = t, strings.TrimSpace(s[i+1:])
					break
				}
			}
		}
	}

	// 传统 syslog 时间戳：三段（月 日 时:分:秒）。
	if at.IsZero() {
		if f := strings.Fields(s); len(f) >= 3 {
			head := strings.Join(f[:3], " ")
			for _, l := range usbKernelSyslogLayouts {
				t, err := time.ParseInLocation(l, head, time.Local)
				if err != nil {
					continue
				}
				at = usbKernelResolveYear(t, refTime)
				s = strings.TrimSpace(strings.TrimPrefix(s, head))
				break
			}
		}
	}

	// hostname 与 facility 前缀：syslog 与 journalctl 都有，dmesg 没有。
	// 只在确实是 "<host> kernel:" 的形状时剥，避免把正文里的冒号当成前缀切掉。
	if i := strings.Index(s, " kernel:"); i >= 0 && i < 64 && !strings.Contains(s[:i], ":") {
		s = strings.TrimSpace(s[i+len(" kernel:"):])
	}

	// dmesg 的相对秒数 [    0.235221]。kern.log 里它跟在 syslog 时间戳后面，
	// 那时已经有更准的墙钟时间了，直接丢掉即可。
	if strings.HasPrefix(s, "[") {
		if j := strings.IndexByte(s, ']'); j > 0 {
			num := strings.TrimSpace(s[1:j])
			rest := strings.TrimSpace(s[j+1:])
			if secs, err := strconv.ParseFloat(num, 64); err == nil {
				if at.IsZero() && !bootTime.IsZero() {
					at = bootTime.Add(time.Duration(secs * float64(time.Second)))
				}
				s = rest
			}
		}
	}
	return usbKernelLogLine{At: at, Text: s}
}

// usbKernelResolveYear 给无年份的 syslog 时间戳补上年份。
//
// time.ParseInLocation 对缺失年份填 0000，得到一个公元 0 年的时刻——直接用会让所有
// syslog 来源的记录排在时间线最前面，并且「非工作时段」判定拿到的是 0 年的小时数。
//
// 参考时间通常是日志文件的 mtime。允许晚出一天是给时区与写入延迟留的余量：
// 日志最后一行的时刻可以略晚于 mtime 被观测到的那一刻。
func usbKernelResolveYear(t, ref time.Time) time.Time {
	if ref.IsZero() {
		return time.Time{} // 没有参考年份就不猜：错年份的时刻比没有时刻更有害
	}
	out := time.Date(ref.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.Local)
	if out.After(ref.AddDate(0, 0, 1)) {
		out = out.AddDate(-1, 0, 0) // 跨年：12 月的记录出现在 1 月的文件里
	}
	return out
}

// usbKernelAddr 从内核消息正文里取出总线地址与剩余内容。
//
// 认三种前缀形状：
//
//	usb 1-4: ...            设备自身的消息（announce、disconnect、字符串属性）
//	usb usb1: ...           root hub，地址就叫 usb1
//	usb-storage 1-4:1.0: …  接口驱动的消息，地址后面跟着接口号，要去掉
//
// 返回空地址表示这行不是设备相关消息（usbcore 的驱动注册、hub 的通用消息等）。
func usbKernelAddr(text string) (driver, addr, rest string) {
	sp := strings.IndexByte(text, ' ')
	if sp <= 0 {
		return "", "", ""
	}
	driver = text[:sp]
	rest = text[sp+1:]
	colon := strings.IndexByte(rest, ':')
	if colon <= 0 {
		return "", "", ""
	}
	addr = rest[:colon]
	rest = strings.TrimSpace(rest[colon+1:])
	// 接口驱动的地址形如 1-4:1.0，冒号切完剩 "1.0: xxx"。再切一次拿到真正的正文。
	if i := strings.IndexByte(rest, ':'); i >= 0 && i <= 4 && strings.Contains(rest[:i], ".") {
		rest = strings.TrimSpace(rest[i+1:])
	}
	return driver, addr, rest
}

// usbKernelHIDDrivers 注册 HID 接口的驱动名。
//
// 只收明确是人机接口的那几个。不做成「非存储即 HID」：网卡、摄像头、打印机
// 都不是 HID，把它们算进来会让下面那条 BadUSB 判据对着一个 USB 网卡报警。
var usbKernelHIDDrivers = map[string]bool{
	"usbhid": true, "hid-generic": true, "usbkbd": true, "usbmouse": true,
}

// usbKernelHIDBusUSB HID 设备地址里表示 USB 总线的类型号（内核的 BUS_USB）。
const usbKernelHIDBusUSB = "0003"

// usbKernelHIDBind 从 HID 驱动的绑定行里取出设备的 VID/PID。
//
// 现代内核给 USB 键鼠绑的是 hid-generic，而它用的地址不是 USB 总线地址，是
// 「总线类型:厂商:产品.实例」四段式：
//
//	hid-generic 0003:03EB:2401.0004: input,hidraw2: USB HID v1.11 Keyboard [...] on usb-0000:00:14.0-4/input0
//
// 交给 usbKernelAddr 解只会得到 "0003" 这个不存在的总线地址，于是 IsHID 永远标不上。
// 而 IsHID 唯一的用途就是那条 BadUSB 判据，它会在真实机器上永远不触发——失效方式
// 还是静默的：一台被 Rubber Ducky 插过的机器，报告里只显示「接入过存储设备」。
//
// 老内核与 usbkbd/usbmouse 打印的是总线地址形式（usbhid 1-4:1.0: ...），走
// usbKernelAddr 那条路。两条都要留：内核版本跨度大，赌一个就等于对另一批机器失明。
func usbKernelHIDBind(text string) (vid, pid string, ok bool) {
	sp := strings.IndexByte(text, ' ')
	if sp <= 0 || !usbKernelHIDDrivers[text[:sp]] {
		return "", "", false
	}
	f := strings.SplitN(text[sp+1:], ":", 3)
	if len(f) < 3 || f[0] != usbKernelHIDBusUSB {
		return "", "", false // 总线地址形式（1-4:1.0），交给 usbKernelAddr
	}
	pidField := f[2]
	if i := strings.IndexByte(pidField, '.'); i > 0 {
		pidField = pidField[:i]
	}
	if !usbKernelIsHexID(f[1]) || !usbKernelIsHexID(pidField) {
		return "", "", false
	}
	return strings.ToLower(f[1]), strings.ToLower(pidField), true
}

// usbKernelIsHexID 判断是否为四位十六进制的 USB ID。
//
// 校验形状而不是直接 ToLower 拿去比对：形状不对的字段说明这行不是我以为的那种行，
// 此时放过去会把某个无关字段当成 VID 去匹配设备，给一台机器凭空标上 HID 接口——
// 而 IsHID 一旦为真就会把那条 BadUSB 理由带进报告。
func usbKernelIsHexID(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20 // 小写化；数字位本就带 0x20，不受影响
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// usbKernelScan ParseUSBKernelLog 的完整结果。
type usbKernelScan struct {
	// Devices 重建出的设备清单，含内核虚拟 root hub。
	//
	// 解析层不过滤 root hub：它只负责重建「日志里写了什么」，取证判断留给
	// usbKernelVerdict（对 1d6b 返回 0 分）。分层与 Windows 侧一致
	// （parseUSBStorKey 不判分，usbVerdict 判分）。好处是测试能把两件事分开断言：
	// 「root hub 确实被解析出来了」和「它确实被判为不上报」——合成一件事去验，
	// 「漏掉过滤」和「压根没解析出来」在测试里就长得一样了。
	Devices []usbKernelDevice

	// UASSeen 日志里出现过 UAS（USB Attached SCSI）驱动绑定存储设备。
	//
	// 这是必须显式声明的取证盲区，不是可选的补充信息。移动固态硬盘与多数 USB3
	// 硬盘盒走的是 UAS 而不是 usb-storage，而 UAS 驱动在自己的日志行里**不写
	// USB 总线地址**（只有 "scsi hostN: uas"），于是没有任何办法把它关联回上面
	// 那些 usb N-M 记录——IsStorage 标不上，设备被判成「非存储」而不上报。
	//
	// 也就是说：一块插进来拷走几十 GB 的移动固态硬盘，会在这个维度里完全消失。
	// 它恰恰是外带大量数据最好用的介质。所以把这个事实原样报出来，让读的人知道
	// 要去人工核对 scsi hostN 附近的行；悄悄漏掉是这份报告最不该犯的错。
	UASSeen bool
}

// ParseUSBKernelLog 从内核日志行重建 USB 设备清单。
//
// 收 []string 而不是自己读文件：读取层要按可用性在 journalctl、多个日志文件、
// 压缩归档之间回退，而重建逻辑对来源没有依赖。这也是它能在 Windows 上用真实
// Linux 日志行做测试的前提——否则这段代码只能在 Linux 上验证，而它恰恰是
// 最需要用构造数据穷举边界的部分。
//
// 同一块盘插拔多次合并成一条记录（按 VID+PID+序列号），与 Windows 侧一个设备一条
// 的语义对齐；插了 50 次就产出 50 条会把这个维度冲成噪声，而首次/末次/次数
// 已经覆盖了取证需要的全部信息。
//
// 设备无序列号时退化成按 VID+PID 合并。这会把两块同型号的盘并成一条——必须如此
// 而不是拆开：拆开会得到两条无法区分的记录，读的人没有任何办法判断那是一块盘
// 插了两次还是两块盘各插一次，而合并至少不会暗示一个不存在的区别。判据里对
// 「无序列号」有专门的说明。
func ParseUSBKernelLog(lines []string, refTime, bootTime time.Time) usbKernelScan {
	var scan usbKernelScan
	open := make(map[string]*usbKernelSession) // 总线地址 → 进行中的会话
	byKey := make(map[string]*usbKernelDevice)
	var order []string

	// flush 把一次结束的会话并进设备清单。
	flush := func(s *usbKernelSession, removedAt time.Time) {
		if s == nil || s.dev.VID == "" {
			return // 没拿到 VID 的会话不成立：那是被日志截断或轮转切开的半条记录
		}
		key := s.dev.VID + ":" + s.dev.PID + ":" + s.dev.Serial
		d, ok := byKey[key]
		if !ok {
			cp := s.dev
			byKey[key] = &cp
			order = append(order, key)
			d = &cp
		} else {
			// 后见到的字符串属性补进已有记录：同一块盘的某次接入可能因为日志轮转
			// 只剩下半截，而另一次接入把 Product/Manufacturer 记全了。
			if d.Vendor == "" {
				d.Vendor = s.dev.Vendor
			}
			if d.Product == "" {
				d.Product = s.dev.Product
			}
			d.IsStorage = d.IsStorage || s.dev.IsStorage
			d.IsHID = d.IsHID || s.dev.IsHID
		}
		d.Connects++
		if !s.at.IsZero() {
			if d.FirstConnect.IsZero() || s.at.Before(d.FirstConnect) {
				d.FirstConnect = s.at
			}
			if s.at.After(d.LastConnect) {
				d.LastConnect = s.at
			}
		}
		if !removedAt.IsZero() && removedAt.After(d.LastRemove) {
			d.LastRemove = removedAt
		}
	}

	for _, raw := range lines {
		ln := parseKernelLogLine(raw, refTime, bootTime)
		if ln.Text == "" {
			continue
		}
		// HID 绑定行先单独认掉：它的地址是 hid-generic 的四段式，不是 USB 总线地址，
		// 交给 usbKernelAddr 只会得到一个不存在的地址而静默失配。见 usbKernelHIDBind。
		if vid, pid, ok := usbKernelHIDBind(ln.Text); ok {
			for _, s := range open {
				if s.dev.VID == vid && s.dev.PID == pid {
					s.dev.IsHID = true
				}
			}
			continue
		}

		driver, addr, body := usbKernelAddr(ln.Text)
		if addr == "" {
			continue
		}

		switch {
		// 新设备接入。这行是会话的起点，它同时意味着该地址上先前的会话已经结束
		// （拔掉没记到 disconnect 也会走到这里，比如日志被轮转切开）。
		case strings.HasPrefix(body, "new ") && strings.Contains(body, "USB device number"):
			flush(open[addr], time.Time{})
			open[addr] = &usbKernelSession{addr: addr, at: ln.At}

		case strings.HasPrefix(body, "New USB device found"):
			s := open[addr]
			if s == nil {
				// 没见到 "new ... device number" 那行——日志从中间开始（轮转、
				// dmesg 环形缓冲区被覆盖）时很常见。以这行为起点，别把整个设备丢掉。
				s = &usbKernelSession{addr: addr, at: ln.At}
				open[addr] = s
			}
			if s.at.IsZero() {
				s.at = ln.At
			}
			s.dev.VID, s.dev.PID = usbKernelIDs(body)

		case strings.HasPrefix(body, "Product: "):
			if s := open[addr]; s != nil {
				s.dev.Product = strings.TrimSpace(strings.TrimPrefix(body, "Product: "))
			}

		case strings.HasPrefix(body, "Manufacturer: "):
			if s := open[addr]; s != nil {
				s.dev.Vendor = strings.TrimSpace(strings.TrimPrefix(body, "Manufacturer: "))
			}

		case strings.HasPrefix(body, "SerialNumber: "):
			if s := open[addr]; s != nil {
				s.dev.Serial = strings.TrimSpace(strings.TrimPrefix(body, "SerialNumber: "))
			}

		case strings.Contains(body, "USB Mass Storage device detected"):
			if s := open[addr]; s != nil {
				s.dev.IsStorage = true
			}

		case strings.HasPrefix(body, "USB disconnect"):
			s := open[addr]
			delete(open, addr)
			flush(s, ln.At)

		// UAS 存储绑定：scsi host2: uas。这行不带 USB 总线地址，关联不回任何设备，
		// 只能记下「见过」并由上层声明成盲区。见 usbKernelScan.UASSeen。
		case driver == "scsi" && strings.HasPrefix(addr, "host") && body == "uas":
			scan.UASSeen = true

		default:
			// 接口驱动绑定：usbhid 1-4:1.0: input,hidraw0: USB HID v1.11 Keyboard
			if usbKernelHIDDrivers[driver] {
				if s := open[addr]; s != nil {
					s.dev.IsHID = true
				}
			}
		}
	}

	// 仍在接入中的设备（没有 disconnect 行）照样要上报——一块还插在机器上的盘
	// 是最容易取证的那种，漏掉它才是荒谬的。
	//
	// 必须排序后再 flush：flush 决定了设备在结果里的先后，而直接遍历 map 会让顺序
	// 每次运行都不同。后果有两个，都很讨厌——报告里同一台机器两次扫描的设备顺序对不上，
	// 以及断言「第一条是哪块盘」的测试会随机失败，而随机失败的测试最终会被当成噪声忽略。
	// 按接入时刻排，与前面按日志出现顺序 flush 的那些语义一致。
	rest := make([]*usbKernelSession, 0, len(open))
	for _, s := range open {
		rest = append(rest, s)
	}
	sort.Slice(rest, func(i, j int) bool {
		if !rest[i].at.Equal(rest[j].at) {
			return rest[i].at.Before(rest[j].at)
		}
		return rest[i].addr < rest[j].addr
	})
	for _, s := range rest {
		flush(s, time.Time{})
	}

	scan.Devices = make([]usbKernelDevice, 0, len(order))
	for _, k := range order {
		scan.Devices = append(scan.Devices, *byKey[k])
	}
	return scan
}

// usbKernelIDs 从 announce 行里取出 VID/PID。
// 行形如 New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00
func usbKernelIDs(body string) (vid, pid string) {
	for _, f := range strings.Split(body, ",") {
		f = strings.TrimSpace(f)
		switch {
		case strings.HasPrefix(f, "idVendor="):
			vid = strings.ToLower(strings.TrimSpace(f[len("idVendor="):]))
		case strings.HasPrefix(f, "idProduct="):
			pid = strings.ToLower(strings.TrimSpace(f[len("idProduct="):]))
		}
	}
	return vid, pid
}

// usbKernelVerdict 给一个从内核日志重建的 USB 设备评分。
//
// 分数线与 Windows 侧 usbVerdict 严格对齐（基础 12、深夜 +30、即插即拔 +15，上限压在
// high 阈值 psRiskHighMin 以下），理由是同一件事在两个平台上不该给出不同的紧迫程度——
// 同一份报告模板、同一个调查员，「深夜插过一块盘」在 Windows 上是 medium 而在 Linux 上
// 是 high，只会让人不再相信分数。
//
// 返回 0 分表示不上报。这里的过滤比 Windows 侧重得多，因为数据源不同：USBSTOR 里
// 只有存储设备，而内核日志里躺着这台机器上**所有**的 USB 设备——键盘、鼠标、网卡、
// 摄像头、以及内核自己的 root hub。全报出来这个维度就成了硬件清单，而不是取证结论。
func usbKernelVerdict(d usbKernelDevice) (int, []string) {
	// 内核虚拟 root hub：与是否插过盘完全无关，只与机器有几条总线有关。
	if d.VID == usbLinuxFoundationVID {
		return 0, nil
	}

	mobile, isMobile := usbMobileVendors[strings.ToUpper(d.VID)]

	var score int
	var reasons []string
	switch {
	case d.IsStorage:
		score = 12
		reasons = append(reasons, "曾接入 USB 存储设备（数据外带与摆渡攻击的必经通道 T1052.001/T1091）")
	case isMobile:
		// 手机走 MTP 时不注册 usb-storage，与 Windows 侧的 WPD 记录对应。
		// 充电就会产生记录，所以分数比存储设备还低——它的价值在于把「事发时段有一台
		// 个人设备连过这台机器」这个事实放进时间线。
		score = 10
		reasons = append(reasons, "曾接入移动设备（手机、平板可作为存储介质带走数据 T1052.001）")
		reasons = append(reasons, "设备厂商为 "+mobile+"（个人移动设备，可容纳大量数据且便于携带）")
	default:
		// 键盘、鼠标、网卡、摄像头、打印机。不上报——每台机器都有，
		// 报出来只会把真正的存储接入淹掉。
		return 0, nil
	}

	// 复合 HID + 存储：U 盘不该注册键盘接口。BadUSB 类硬件（Rubber Ducky、
	// 各种「充电线」）正是这个形态——插上就以键盘身份注入命令，同时挂出一个存储分区。
	//
	// 加分克制，因为存在真实的合法复合设备：带读卡器的键盘、带存储的无线接收器
	// （罗技 Unifying 早期型号）、以及某些带配置分区的加密盘。所以理由里必须写出
	// 「需人工核实」和核实办法，而不是让分数替人做判断。
	if d.IsStorage && d.IsHID {
		score += 25
		reasons = append(reasons, "该设备同时注册了键盘/鼠标(HID)与存储接口——"+
			"BadUSB 类硬件的典型形态（插入即模拟键盘注入命令 T1200）；"+
			"带读卡器的键盘等合法复合设备也是这个形态，需按厂商与型号人工核实")
	}

	if !d.LastConnect.IsZero() {
		if h := d.LastConnect.Local().Hour(); h >= usbOffHoursStart && h < usbOffHoursEnd {
			score += 30
			reasons = append(reasons, "末次接入在 "+shared.FmtLocalTime(d.LastConnect)+
				"（非工作时段），需核对当时是否有人在现场")
		}
		if !d.LastRemove.IsZero() {
			if dur := d.LastRemove.Sub(d.LastConnect); dur > 0 && dur < usbQuickRemoveWindow {
				score += 15
				reasons = append(reasons, "接入后 "+dur.Round(time.Second).String()+
					" 即移除（短暂接入常见于拷贝完即走）")
			}
		}
	} else {
		// 没有时刻的记录仍然是证据，但它进不了时间线。说出来，否则读的人会以为
		// 时间列空着是「刚刚」或是显示故障。
		//
		// 不写死成因：这条分支有三个来源（日志行缺时间戳、dmesg 相对秒数而开机时刻
		// 不可读、记录取自 /sys 的当前连接快照而非日志），而判据层看到的只是一个零值，
		// 分不清是哪个。硬指一个成因会在另外两种情况下给出一句可信的错误归因。
		reasons = append(reasons, "该记录无可用时刻，无法参与时间线对齐"+
			"（日志行缺时间戳、来自 dmesg 而开机时刻不可读、或取自当前连接快照而非日志接入行）")
	}

	switch {
	case d.Connects > 1:
		// 不加分：一块天天用的自有 U 盘就是这个形态。但次数本身对判断很有用——
		// 「只插过一次」和「插过四十次」指向完全不同的两种情况。
		reasons = append(reasons, "日志窗口内共接入 "+shared.Itoa(d.Connects)+" 次")
	case d.Connects == 1:
		reasons = append(reasons, "日志窗口内仅接入过 1 次")
	default:
		// Connects 为 0 说明这条记录不是从日志的接入行重建的——目前只有 /sys 当前
		// 连接快照这一条来路。此时写「仅接入过 1 次」是凭空编造：那块盘可能插过四十次，
		// 只是日志已被轮转掉。次数未知就说未知。
		reasons = append(reasons, "接入次数未知（该记录不来自内核日志的接入行，无法统计次数）")
	}

	if d.Serial == "" {
		// 不加分：大量廉价设备不上报序列号，按此加分会制造一整类误报。
		// 但必须说明——否则使用者会拿 VID/PID 去跨机比对，把两块同型号的盘认成同一块。
		reasons = append(reasons, "设备未上报序列号，仅能按 VID:PID（"+d.VID+":"+d.PID+
			"）识别型号，不能据此判定跨机器出现的是同一块设备")
	}

	// 上限压在 high 阈值以下，与 Windows 侧 usbVerdict 同一条线。
	//
	// 需要显式压是因为 BadUSB 那 +25：「复合设备 + 深夜接入 + 即插即拔」累到 82 就
	// 进了 high，而它不该进。带读卡器的键盘是常驻设备，开机即算一次接入，一台凌晨
	// 重启的服务器同时满足复合与深夜两条——这是每次重启都复现的稳定误报，
	// 正好是高危区最不能容忍的那种。
	//
	// 压分数不等于压信息：理由里已经写明 BadUSB 形态与核实办法，调查员看到 medium
	// 配那段理由会去核实。给它 high 换不来更多信息，只会让高危区掺进需要人工判断的
	// 条目，而那之后整个高危区就不再值得优先处理了。
	//
	// 引用 psRiskHighMin 而不写死 59：各写一个字面量的话，调阈值时这处压制会静默失效。
	if lim := shared.RiskHighMin - 1; score > lim {
		score = lim
	}
	return score, reasons
}

// usbKernelDetail 设备条目的展示行。
func usbKernelDetail(d usbKernelDevice) string {
	var b strings.Builder
	b.WriteString(usbDeviceLabel(usbDevice{Vendor: d.Vendor, Product: d.Product, Serial: d.Serial}))
	b.WriteString(" [")
	b.WriteString(d.VID)
	b.WriteString(":")
	b.WriteString(d.PID)
	b.WriteString("]")
	if d.Serial != "" {
		b.WriteString(" 序列号=")
		b.WriteString(d.Serial)
	}
	switch {
	case d.IsStorage && d.IsHID:
		b.WriteString(" 类型=存储+HID复合")
	case d.IsStorage:
		b.WriteString(" 类型=存储")
	default:
		b.WriteString(" 类型=移动设备(MTP)")
	}
	if !d.FirstConnect.IsZero() {
		b.WriteString(" 首次接入=")
		b.WriteString(shared.FmtLocalTime(d.FirstConnect))
	}
	if !d.LastConnect.IsZero() {
		b.WriteString(" 末次接入=")
		b.WriteString(shared.FmtLocalTime(d.LastConnect))
	}
	if !d.LastRemove.IsZero() {
		b.WriteString(" 末次移除=")
		b.WriteString(shared.FmtLocalTime(d.LastRemove))
	}
	return b.String()
}
