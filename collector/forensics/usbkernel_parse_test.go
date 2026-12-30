package forensics

import (
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
)

// 本文件的测试数据分两类，用法不同，不要混：
//
//   - liveWSL* 是 2026-08-27 从 WSL（5.15.167.4-microsoft-standard-WSL2）实机抓的原文，
//     一个字符都没改。里面包含「We don't know the algorithms for LPM」这种看起来像
//     噪声的行——它真的就在日志里，而且出现在 announce 行之前，正是能把解析器带偏的位置。
//   - U 盘、键盘、UAS 的序列在本次开发环境里造不出来：WSL 只有虚拟 root hub，
//     宿主机没装 usbipd，没法把真盘挂进 WSL。这些行按内核 printk 的格式写——
//     announce_device()/show_string() 的格式已由上面那批实机行逐字验证过，
//     hub_port_connect()、usb_stor_probe1()、hid_connect() 出自同一批源码。
//
// 这个区别必须留在代码里：将来拿到能插真盘的 Linux 机器时，第一件事是用真盘日志
// 核对第二类数据，而不是看到测试全绿就以为验过了。

// liveWSLRootHub WSL 实机的两条虚拟总线 announce 序列（原文）。
//
// 这段是本维度的头号必然误报源：每台 Linux 机器都会为每条 USB 总线注册一个虚拟
// root hub，announce_device 照样打印「New USB device found」，还带着 Product、
// Manufacturer、SerialNumber——和一块真盘的记录逐字同构。它与是否插过盘毫无关系，
// 只与机器有几条总线有关，所以不排除就是每台机器稳定误报若干条。
var liveWSLRootHub = []string{
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb1: New USB device found, idVendor=1d6b, idProduct=0002, bcdDevice= 5.15",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb1: New USB device strings: Mfr=3, Product=2, SerialNumber=1",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb1: Product: USB/IP Virtual Host Controller",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb1: Manufacturer: Linux 5.15.167.4-microsoft-standard-WSL2 vhci_hcd",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb1: SerialNumber: vhci_hcd.0",
	"2026-08-27T21:47:11+0800 baibai kernel: hub 1-0:1.0: USB hub found",
	"2026-08-27T21:47:11+0800 baibai kernel: hub 1-0:1.0: 8 ports detected",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb2: We don't know the algorithms for LPM for this host, disabling LPM.",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb2: New USB device found, idVendor=1d6b, idProduct=0003, bcdDevice= 5.15",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb2: New USB device strings: Mfr=3, Product=2, SerialNumber=1",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb2: Product: USB/IP Virtual Host Controller",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb2: Manufacturer: Linux 5.15.167.4-microsoft-standard-WSL2 vhci_hcd",
	"2026-08-27T21:47:11+0800 baibai kernel: usb usb2: SerialNumber: vhci_hcd.0",
	"2026-08-27T21:47:11+0800 baibai kernel: hub 2-0:1.0: USB hub found",
}

// liveWSLNoise WSL 实机日志里与 USB 相关但不属于任何设备的行（原文）。
//
// 收进测试是因为它们全都能被 usbKernelAddr 切出一个非空「地址」（"dxg"、"vhci_hcd.0"
// 之类），于是全都会走到主循环的 switch。这里断言的是它们一条都不产出设备——
// 尤其 "vhci_hcd vhci_hcd.0: new USB bus registered, assigned bus number 1"：
// 它以 "new " 开头又含 "bus number"，与新设备接入那行只差 "USB device number" 几个字。
var liveWSLNoise = []string{
	"2026-08-27T21:47:11+0800 baibai kernel: ACPI: bus type USB registered",
	"2026-08-27T21:47:11+0800 baibai kernel: usbcore: registered new interface driver usbfs",
	"2026-08-27T21:47:11+0800 baibai kernel: usbcore: registered new device driver usb",
	"2026-08-27T21:47:11+0800 baibai kernel: vhci_hcd vhci_hcd.0: USB/IP Virtual Host Controller",
	"2026-08-27T21:47:11+0800 baibai kernel: vhci_hcd vhci_hcd.0: new USB bus registered, assigned bus number 1",
	"2026-08-27T21:47:11+0800 baibai kernel: hid: raw HID events driver (C) Jiri Kosina",
	"2026-08-27T21:47:11+0800 baibai kernel: usbcore: registered new interface driver usbhid",
	"2026-08-27T21:47:11+0800 baibai kernel: usbhid: USB HID core driver",
	"2026-08-27T21:47:11+0800 baibai kernel: misc dxg: dxgk: dxgkio_query_adapter_info: Ioctl failed: -2",
	"2026-08-27T21:47:11+0800 baibai kernel: cdc_acm: USB Abstract Control Model driver for USB modems and ISDN adapters",
}

// usbTestRef/usbTestBoot 供解析用的参考时刻与开机时刻。
var (
	usbTestRef  = time.Date(2026, 8, 27, 22, 0, 0, 0, time.Local)
	usbTestBoot = time.Date(2026, 8, 27, 21, 47, 11, 0, time.Local)
)

// storageSeq 造一段 U 盘接入序列。addr 为总线地址，remove 决定是否带 disconnect 行。
func storageSeq(addr, num, vid, pid, vendor, product, serial string, remove bool) []string {
	p := "usb " + addr + ": "
	out := []string{
		p + "new high-speed USB device number " + num + " using xhci_hcd",
		p + "New USB device found, idVendor=" + vid + ", idProduct=" + pid + ", bcdDevice= 1.00",
		p + "New USB device strings: Mfr=1, Product=2, SerialNumber=3",
		p + "Product: " + product,
		p + "Manufacturer: " + vendor,
	}
	if serial != "" {
		out = append(out, p+"SerialNumber: "+serial)
	}
	out = append(out,
		"usb-storage "+addr+":1.0: USB Mass Storage device detected",
		"scsi host2: usb-storage "+addr+":1.0",
	)
	if remove {
		out = append(out, p+"USB disconnect, device number "+num)
	}
	return out
}

func TestParseKernelLogLineTimestampFormats(t *testing.T) {
	// 四种来源的前缀，读取层会按可用性回退，同一次扫描里都可能出现。
	// 赌错一种的后果不是报错而是那一批记录全都没有时刻——正好长得像「日志里没写时间」。
	cst := time.FixedZone("CST", 8*3600)
	cases := []struct {
		name string
		line string
		want time.Time
		text string
	}{
		{
			name: "journalctl -o short-iso（实机原文）",
			line: "2026-08-27T21:47:11+0800 baibai kernel: usb usb1: Product: USB/IP Virtual Host Controller",
			want: time.Date(2026, 8, 27, 21, 47, 11, 0, cst),
			text: "usb usb1: Product: USB/IP Virtual Host Controller",
		},
		{
			name: "journalctl 默认 short：syslog 时间戳且无 [秒数]（实机原文）",
			line: "Aug 27 21:47:11 baibai kernel: usb usb1: New USB device found, idVendor=1d6b, idProduct=0002, bcdDevice= 5.15",
			want: time.Date(2026, 8, 27, 21, 47, 11, 0, time.Local),
			text: "usb usb1: New USB device found, idVendor=1d6b, idProduct=0002, bcdDevice= 5.15",
		},
		{
			// kern.log 是唯一同时带 syslog 墙钟与 [秒数] 的来源，两个前缀要一次剥干净。
			name: "kern.log：syslog 时间戳 + [秒数] 双前缀（实机原文）",
			line: "Aug 27 09:03:56 baibai kernel: [    0.282297] usb usb1: SerialNumber: vhci_hcd.0",
			want: time.Date(2026, 8, 27, 9, 3, 56, 0, time.Local),
			text: "usb usb1: SerialNumber: vhci_hcd.0",
		},
		{
			name: "dmesg：只有相对秒数，靠开机时刻换算（实机原文）",
			line: "[    0.207931] usb usb1: New USB device found, idVendor=1d6b, idProduct=0002, bcdDevice= 5.15",
			want: usbTestBoot.Add(207931 * time.Microsecond),
			text: "usb usb1: New USB device found, idVendor=1d6b, idProduct=0002, bcdDevice= 5.15",
		},
		{
			// journalctl 输出的头行。断言它不会被误解析成某个时刻——
			// 一条编造的时刻比没有时刻有害得多。
			name: "journalctl 头行：不产出时刻也不产出设备（实机原文）",
			line: "-- Logs begin at Fri 2026-05-29 03:12:35 CST, end at Thu 2026-08-27 21:43:17 CST. --",
			want: time.Time{},
			text: "-- Logs begin at Fri 2026-05-29 03:12:35 CST, end at Thu 2026-08-27 21:43:17 CST. --",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseKernelLogLine(c.line, usbTestRef, usbTestBoot)
			if !got.At.Equal(c.want) {
				t.Errorf("时刻解析错误\n行: %s\n得到: %v\n期望: %v", c.line, got.At, c.want)
			}
			if got.Text != c.text {
				t.Errorf("正文剥离错误\n得到: %q\n期望: %q", got.Text, c.text)
			}
		})
	}
}

func TestParseKernelLogLineWithoutBootTime(t *testing.T) {
	// 拿不到开机时刻时，dmesg 的相对秒数必须留零值而不是当成 1970 年的偏移——
	// 那会让整批记录排到时间线最前面，并且「非工作时段」判据拿到 1970 年的小时数。
	got := parseKernelLogLine("[    0.207931] usb 1-4: USB disconnect, device number 5", usbTestRef, time.Time{})
	if !got.At.IsZero() {
		t.Errorf("无开机时刻时不应猜测时刻，得到 %v", got.At)
	}
	if got.Text != "usb 1-4: USB disconnect, device number 5" {
		t.Errorf("正文剥离错误: %q", got.Text)
	}
}

func TestUSBKernelResolveYear(t *testing.T) {
	// syslog 时间戳没有年份，ParseInLocation 会填公元 0 年。
	ref := time.Date(2026, 1, 3, 10, 0, 0, 0, time.Local)
	cases := []struct {
		name       string
		mon        time.Month
		day        int
		ref        time.Time
		wantYear   int
		wantIsZero bool
	}{
		{name: "同年", mon: time.January, day: 2, ref: ref, wantYear: 2026},
		{
			// 跨年：12 月的记录躺在 1 月才轮转的文件里。按参考年份填会得到
			// 2026-12-30 这个未来时刻，而报告里出现未来时间会让整份结果失去可信度。
			name: "跨年回退到上一年", mon: time.December, day: 30, ref: ref, wantYear: 2025,
		},
		{
			// 允许晚出一天，给时区与写入延迟留余量：日志最后一行的时刻可以略晚于
			// mtime 被观测到的那一刻，那种不该被当成跨年。
			name: "晚出数小时仍算同年", mon: time.January, day: 3, ref: ref, wantYear: 2026,
		},
		{
			name: "无参考年份则不猜", mon: time.December, day: 30, ref: time.Time{}, wantIsZero: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := time.Date(0, c.mon, c.day, 23, 30, 0, 0, time.Local)
			got := usbKernelResolveYear(in, c.ref)
			if c.wantIsZero {
				if !got.IsZero() {
					t.Fatalf("无参考年份时应返回零值，得到 %v", got)
				}
				return
			}
			if got.Year() != c.wantYear {
				t.Errorf("年份错误: 得到 %d，期望 %d（%v）", got.Year(), c.wantYear, got)
			}
			if got.After(c.ref.AddDate(0, 0, 1)) {
				t.Errorf("解析出了未来时刻 %v（参考 %v）", got, c.ref)
			}
		})
	}
}

func TestUSBKernelRootHubIsParsedButNotReported(t *testing.T) {
	scan := ParseUSBKernelLog(liveWSLRootHub, usbTestRef, usbTestBoot)

	// 两件事分开断言。合成一件（「结果里没有 1d6b」）去验，「漏掉过滤」和
	// 「压根没解析出来」就长得一样了——而后者意味着解析器对真实数据整体失效。
	if len(scan.Devices) != 2 {
		t.Fatalf("应从实机 root hub 序列里解析出 2 条总线，得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	for _, d := range scan.Devices {
		if d.VID != usbLinuxFoundationVID {
			t.Errorf("实机 root hub 的 VID 应为 %s，得到 %s", usbLinuxFoundationVID, d.VID)
		}
		if d.Product != "USB/IP Virtual Host Controller" {
			t.Errorf("Product 字段未正确重建: %q", d.Product)
		}
		if d.Serial != "vhci_hcd.0" {
			t.Errorf("SerialNumber 字段未正确重建: %q", d.Serial)
		}
		// 没有 disconnect 行也必须上报：一块还插在机器上的盘是最容易取证的那种。
		if d.Connects != 1 {
			t.Errorf("无 disconnect 的会话应计一次接入，得到 %d", d.Connects)
		}
		if score, reasons := usbKernelVerdict(d); score != 0 || len(reasons) != 0 {
			t.Errorf("内核虚拟 root hub 必须 0 分不上报（每台机器都有，不排除即必然误报），"+
				"得到 %d 分: %v", score, reasons)
		}
	}
}

func TestUSBKernelIgnoresNoiseLines(t *testing.T) {
	scan := ParseUSBKernelLog(liveWSLNoise, usbTestRef, usbTestBoot)
	if len(scan.Devices) != 0 {
		t.Errorf("实机噪声行不应产出任何设备，得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	if scan.UASSeen {
		t.Error("噪声行里没有 UAS 绑定，不应置 UASSeen")
	}
}

func TestUSBKernelIgnoresNonStorageDevices(t *testing.T) {
	// 内核日志里躺着这台机器上所有 USB 设备。全报出来这个维度就成了硬件清单，
	// 而真正的存储接入会被淹掉。
	cases := []struct {
		name string
		dev  usbKernelDevice
	}{
		{name: "USB 键盘", dev: usbKernelDevice{VID: "1a2c", PID: "2124", Vendor: "SEMICO", Product: "USB Keyboard", IsHID: true, Connects: 1}},
		{name: "USB 鼠标", dev: usbKernelDevice{VID: "046d", PID: "c077", Vendor: "Logitech", Product: "USB Optical Mouse", IsHID: true, Connects: 1}},
		{name: "USB 网卡", dev: usbKernelDevice{VID: "0bda", PID: "8153", Vendor: "Realtek", Product: "USB 10/100/1000 LAN", Connects: 1}},
		{name: "USB 摄像头", dev: usbKernelDevice{VID: "046d", PID: "0825", Vendor: "Logitech", Product: "HD Webcam C270", Connects: 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if score, reasons := usbKernelVerdict(c.dev); score != 0 || len(reasons) != 0 {
				t.Errorf("非存储非移动设备不应上报，得到 %d 分: %v", score, reasons)
			}
		})
	}
}

func TestUSBKernelBusAddressReuseDoesNotMixDevices(t *testing.T) {
	// 总线地址会被复用：拔掉 1-4 再插另一块盘还是 1-4。聚合只按地址就会把前后
	// 两块盘的字段混进同一条记录，报出一个「SanDisk 的 VID 配金士顿的序列号」
	// 这样根本不存在的设备——而那条记录看起来完全正常，没人能发现它是错的。
	var lines []string
	lines = append(lines, storageSeq("1-4", "5", "0781", "5567", "SanDisk", "Cruzer Blade", "4C530001111111111111", true)...)
	lines = append(lines, storageSeq("1-4", "6", "0951", "1666", "Kingston", "DataTraveler 3.0", "E0D55EA57430F2A0", true)...)

	scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
	if len(scan.Devices) != 2 {
		t.Fatalf("同一地址上前后两块盘应各成一条，得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	want := map[string]struct{ vendor, product, serial string }{
		"0781:5567": {"SanDisk", "Cruzer Blade", "4C530001111111111111"},
		"0951:1666": {"Kingston", "DataTraveler 3.0", "E0D55EA57430F2A0"},
	}
	for _, d := range scan.Devices {
		w, ok := want[d.VID+":"+d.PID]
		if !ok {
			t.Errorf("出现了未预期的设备 %s:%s", d.VID, d.PID)
			continue
		}
		if d.Vendor != w.vendor || d.Product != w.product || d.Serial != w.serial {
			t.Errorf("%s:%s 的字段被混进了另一块盘的内容\n得到: 厂商=%q 型号=%q 序列号=%q\n期望: 厂商=%q 型号=%q 序列号=%q",
				d.VID, d.PID, d.Vendor, d.Product, d.Serial, w.vendor, w.product, w.serial)
		}
		if !d.IsStorage {
			t.Errorf("%s:%s 应识别为存储设备", d.VID, d.PID)
		}
	}
}

func TestUSBKernelRebuildsFromTruncatedLog(t *testing.T) {
	// 日志轮转、dmesg 环形缓冲区被覆盖，都会让记录从中间开始——第一行是
	// announce 而不是「new ... USB device number」。整条设备丢掉是不可接受的：
	// 被截断的恰恰是最早那批记录，也就是最可能属于事发时段的那批。
	lines := storageSeq("2-1", "7", "0781", "5581", "SanDisk", "Ultra", "4C530012345678901234", true)
	scan := ParseUSBKernelLog(lines[1:], usbTestRef, usbTestBoot)

	if len(scan.Devices) != 1 {
		t.Fatalf("缺少接入起始行时仍应重建出设备，得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	d := scan.Devices[0]
	if d.VID != "0781" || d.PID != "5581" || d.Serial != "4C530012345678901234" {
		t.Errorf("字段重建错误: %+v", d)
	}
	if !d.IsStorage {
		t.Error("截断后的序列里 usb-storage 行仍在，应识别为存储设备")
	}
	if score, _ := usbKernelVerdict(d); score <= 0 {
		t.Errorf("重建出的存储设备应上报，得到 %d 分", score)
	}
}

func TestUSBKernelResetLineIsNotNewConnect(t *testing.T) {
	// hub_port_connect 用同一条 printk 打印 new 与 reset：
	//   usb 1-4: new high-speed USB device number 5 using xhci_hcd
	//   usb 1-4: reset high-speed USB device number 5 using xhci_hcd
	// reset 是同一次接入里的总线复位（USB3 协商速度、挂起唤醒、供电抖动、错误恢复
	// 都会触发），不是新接入。
	//
	// reset 出现的位置决定了错判的后果，所以两个位置都要测——第一版这条测试只放了
	// 「属性行之后」那个位置，破坏点漏网了：那个位置上 flush 拿到的会话字段已经齐全，
	// 提前 flush 恰好无害，而紧随其后的空会话又被 flush 里的 VID 守卫拦掉，
	// 三个断言全都照过。真正危险的是「announce 之后、属性行之前」。
	base := []string{
		"usb 1-4: new high-speed USB device number 5 using xhci_hcd",
		"usb 1-4: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
		"usb 1-4: Product: Cruzer Blade",
		"usb 1-4: Manufacturer: SanDisk",
		"usb 1-4: SerialNumber: 4C530001111111111111",
		"usb-storage 1-4:1.0: USB Mass Storage device detected",
		"usb 1-4: USB disconnect, device number 5",
	}
	const resetLine = "usb 1-4: reset high-speed USB device number 5 using xhci_hcd"
	cases := []struct {
		name string
		at   int // reset 行插入的位置
		why  string
	}{
		{
			name: "reset 在 announce 之后、属性行之前", at: 2,
			// 这里被误判成新接入的话：announce 行给的 VID 已经过了 flush 的守卫，
			// 于是产出一条只有 VID/PID 的空壳记录；而 Product、SerialNumber、
			// usb-storage 全写进了紧随其后的新会话，那个会话没有 VID，
			// 在 disconnect 时被守卫整个丢掉。结果是一块真盘变成 0 分不上报——
			// 静默消失，报告里连痕迹都没有。
			why: "USB3 设备协商速度时常在这个位置 reset",
		},
		{
			name: "reset 在属性行之后", at: 6,
			why: "挂起唤醒与错误恢复在这个位置 reset",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lines := append(append([]string{}, base[:c.at]...), resetLine)
			lines = append(lines, base[c.at:]...)

			scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
			if len(scan.Devices) != 1 {
				t.Fatalf("reset 不该产生第二条设备（%s），得到 %d 条: %+v", c.why, len(scan.Devices), scan.Devices)
			}
			d := scan.Devices[0]
			if d.Connects != 1 {
				t.Errorf("reset 不该计入接入次数，得到 %d 次", d.Connects)
			}
			// 逐个字段断言：reset 被误判时，字段会散落到那个随后被丢弃的会话里，
			// 只查条数和次数是查不出来的。
			if d.Serial != "4C530001111111111111" || d.Product != "Cruzer Blade" || d.Vendor != "SanDisk" {
				t.Errorf("reset 打断了字段重建: %+v", d)
			}
			if !d.IsStorage {
				t.Error("reset 打断了存储接口识别——设备会被判成非存储而完全不上报")
			}
			if score, _ := usbKernelVerdict(d); score <= 0 {
				t.Errorf("这块盘应当上报，得到 %d 分（reset 处理错误会让它静默消失）", score)
			}
		})
	}
}

func TestUSBKernelMergesRepeatConnects(t *testing.T) {
	// 同一块盘插拔多次合并成一条，与 Windows 侧一个设备一条的语义对齐。
	// 插了 50 次产出 50 条会把这个维度冲成噪声，而首次/末次/次数已覆盖取证所需。
	var lines []string
	for i, num := range []string{"5", "6", "7"} {
		seq := storageSeq("1-4", num, "0781", "5567", "SanDisk", "Cruzer Blade", "4C530001111111111111", true)
		// 给三次接入错开时刻，验首次/末次取的是两端而不是随手一个。
		for _, l := range seq {
			lines = append(lines, "Aug "+shared.Itoa(20+i)+" 14:30:00 host kernel: "+l)
		}
	}
	scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
	if len(scan.Devices) != 1 {
		t.Fatalf("同一块盘的三次接入应合并成一条，得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	d := scan.Devices[0]
	if d.Connects != 3 {
		t.Errorf("接入次数应为 3，得到 %d", d.Connects)
	}
	if d.FirstConnect.Day() != 20 || d.LastConnect.Day() != 22 {
		t.Errorf("首次/末次接入应取两端，得到 首次=%v 末次=%v", d.FirstConnect, d.LastConnect)
	}
	_, reasons := usbKernelVerdict(d)
	if !hasReasonContaining(reasons, "共接入 3 次") {
		t.Errorf("多次接入应在理由里给出次数，得到: %v", reasons)
	}
}

func TestUSBKernelDetectsHIDBindByVIDPID(t *testing.T) {
	// 现代内核给 USB 键鼠绑的是 hid-generic，用的是「总线类型:厂商:产品.实例」
	// 四段式地址，不是 USB 总线地址。按总线地址去解只会得到 "0003"，IsHID 永远
	// 标不上，那条 BadUSB 判据就在真实机器上永远不触发——且失效是静默的：
	// 一台被 Rubber Ducky 插过的机器，报告里只显示「接入过存储设备」。
	lines := []string{
		"usb 1-4: new full-speed USB device number 7 using xhci_hcd",
		"usb 1-4: New USB device found, idVendor=03eb, idProduct=2401, bcdDevice= 1.00",
		"usb 1-4: Product: HID Keyboard",
		"usb 1-4: Manufacturer: ATMEL",
		"input: ATMEL HID Keyboard as /devices/pci0000:00/0000:00:14.0/usb1/1-4/1-4:1.0/0003:03EB:2401.0004/input/input12",
		"hid-generic 0003:03EB:2401.0004: input,hidraw2: USB HID v1.11 Keyboard [ATMEL HID Keyboard] on usb-0000:00:14.0-4/input0",
		"usb-storage 1-4:1.1: USB Mass Storage device detected",
		"usb 1-4: USB disconnect, device number 7",
	}
	scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
	if len(scan.Devices) != 1 {
		t.Fatalf("应重建出 1 条复合设备，得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	d := scan.Devices[0]
	if !d.IsHID {
		t.Fatal("hid-generic 的四段式地址（大写十六进制 VID:PID）未能标上 IsHID，" +
			"BadUSB 判据会静默失效")
	}
	if !d.IsStorage {
		t.Error("同一设备的 usb-storage 接口应识别为存储")
	}
	score, reasons := usbKernelVerdict(d)
	if !hasReasonContaining(reasons, "BadUSB") {
		t.Errorf("存储+HID 复合应给出 BadUSB 理由，得到: %v", reasons)
	}
	// 合法复合设备（带读卡器的键盘）也是这个形态，所以理由里必须写明需人工核实，
	// 不能让分数替人做判断。
	if !hasReasonContaining(reasons, "人工核实") {
		t.Errorf("BadUSB 理由必须写明需人工核实（存在合法复合设备），得到: %v", reasons)
	}
	if score < 12+25 {
		t.Errorf("复合设备分数应含 BadUSB 加分，得到 %d", score)
	}
}

func TestUSBKernelHIDBindOnBusAddressForm(t *testing.T) {
	// 老内核与 usbkbd/usbmouse 打印的是总线地址形式。两条路都要留：内核版本跨度大，
	// 赌一个就等于对另一批机器失明。
	lines := []string{
		"usb 3-2: new low-speed USB device number 4 using ehci-pci",
		"usb 3-2: New USB device found, idVendor=413c, idProduct=2107, bcdDevice= 1.00",
		"usb 3-2: Product: Dell KB216 Wired Keyboard",
		"usbhid 3-2:1.0: couldn't find an input interrupt endpoint",
		"usb-storage 3-2:1.1: USB Mass Storage device detected",
	}
	scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
	if len(scan.Devices) != 1 {
		t.Fatalf("得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	if !scan.Devices[0].IsHID {
		t.Error("usbhid 的总线地址形式未能标上 IsHID")
	}
}

func TestUSBKernelHIDBindRejectsMalformed(t *testing.T) {
	// 形状不对的字段说明这行不是我以为的那种行。放过去会把某个无关字段当成 VID
	// 去匹配设备，给一台机器凭空标上 HID 接口——而 IsHID 一旦为真就会把那条
	// BadUSB 理由带进报告。
	cases := []struct {
		name string
		line string
		ok   bool
		vid  string
		pid  string
	}{
		{name: "标准四段式", line: "hid-generic 0003:03EB:2401.0004: input,hidraw2: USB HID v1.11 Keyboard", ok: true, vid: "03eb", pid: "2401"},
		{name: "蓝牙总线（0005）不是 USB", line: "hid-generic 0005:046D:B33D.0007: input,hidraw3: BLUETOOTH HID v1.11 Keyboard"},
		{name: "I2C 总线（0018）不是 USB", line: "hid-multitouch 0018:06CB:CD3D.0001: input,hidraw0: I2C HID v1.00 Mouse"},
		{name: "VID 段不是四位十六进制", line: "hid-generic 0003:ZZZZ:2401.0004: input,hidraw2: USB HID"},
		{name: "PID 段位数不对", line: "hid-generic 0003:03EB:24.0004: input,hidraw2: USB HID"},
		{name: "不是 HID 驱动", line: "usb-storage 0003:03EB:2401.0004: USB Mass Storage device detected"},
		{name: "总线地址形式交给 usbKernelAddr", line: "usbhid 3-2:1.0: couldn't find an input interrupt endpoint"},
		{name: "字段不足三段", line: "hid-generic 0003:03EB"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vid, pid, ok := usbKernelHIDBind(c.line)
			if ok != c.ok {
				t.Fatalf("命中判定错误: 得到 ok=%v，期望 %v（vid=%q pid=%q）", ok, c.ok, vid, pid)
			}
			if ok && (vid != c.vid || pid != c.pid) {
				t.Errorf("得到 %s:%s，期望 %s:%s（大写十六进制须转小写以与 announce 行一致）",
					vid, pid, c.vid, c.pid)
			}
		})
	}
}

func TestUSBKernelHIDBindDoesNotCrossAttribute(t *testing.T) {
	// hid-generic 行按 VID/PID 找会话。同时插着两个不同设备时，不能把键盘的
	// HID 接口标到那块 U 盘头上——那会让一块普通 U 盘背上 BadUSB 的理由。
	var lines []string
	lines = append(lines, storageSeq("1-4", "5", "0781", "5567", "SanDisk", "Cruzer Blade", "4C5300011111", false)...)
	lines = append(lines,
		"usb 1-5: new low-speed USB device number 6 using xhci_hcd",
		"usb 1-5: New USB device found, idVendor=046d, idProduct=c077, bcdDevice= 72.00",
		"usb 1-5: Product: USB Optical Mouse",
		"usb 1-5: Manufacturer: Logitech",
		"hid-generic 0003:046D:C077.0002: input,hidraw0: USB HID v1.11 Mouse [Logitech USB Optical Mouse] on usb-0000:00:14.0-5/input0",
	)
	scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
	for _, d := range scan.Devices {
		switch d.VID {
		case "0781":
			if d.IsHID {
				t.Errorf("U 盘被错标了 HID 接口（应只标到鼠标上）: %+v", d)
			}
			if _, reasons := usbKernelVerdict(d); hasReasonContaining(reasons, "BadUSB") {
				t.Errorf("普通 U 盘不应背上 BadUSB 理由: %v", reasons)
			}
		case "046d":
			if !d.IsHID {
				t.Errorf("鼠标应标上 HID: %+v", d)
			}
		}
	}
}

func TestUSBKernelDetectsUASBlindSpot(t *testing.T) {
	// UAS（USB Attached SCSI）是移动固态硬盘与多数 USB3 硬盘盒走的驱动，而它在
	// 自己的日志行里不写 USB 总线地址（只有 "scsi hostN: uas"），关联不回任何设备。
	// 后果是这类盘被判成「非存储」而完全消失——它恰恰是外带大量数据最好用的介质。
	// 所以必须把这个盲区报出来，而不是让结果悄悄变空。
	lines := []string{
		"usb 2-2: new SuperSpeed USB device number 3 using xhci_hcd",
		"usb 2-2: New USB device found, idVendor=0bda, idProduct=9210, bcdDevice= 1.00",
		"usb 2-2: Product: RTL9210B-CG",
		"usb 2-2: Manufacturer: Realtek",
		"usb 2-2: SerialNumber: 012345678904",
		"scsi host2: uas",
		"scsi 2:0:0:0: Direct-Access     Realtek  RTL9210B-CG      1.00 PQ: 0 ANSI: 6",
	}
	scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
	if !scan.UASSeen {
		t.Fatal("日志里有 \"scsi hostN: uas\" 时必须置 UASSeen——" +
			"否则走 UAS 的移动硬盘会在这个维度里静默消失")
	}
	// 同时确认这条盲区不是靠猜关联糊过去的：设备本身仍未被标成存储。
	for _, d := range scan.Devices {
		if d.VID == "0bda" && d.IsStorage {
			t.Error("UAS 设备不该被猜成存储——内核没给出关联依据，" +
				"猜出来的关联会在并发插拔时错配到别的设备上")
		}
	}
	if !ParseUSBKernelLog(liveWSLRootHub, usbTestRef, usbTestBoot).UASSeen {
		return // 下一行的断言只在实机数据不含 UAS 时才有意义
	}
	t.Error("实机 root hub 序列不含 UAS，不该置 UASSeen")
}

func TestUSBKernelNoSerialMergesByVIDPID(t *testing.T) {
	// 无序列号时按 VID+PID 合并。这会把两块同型号的盘并成一条——必须如此而不是
	// 拆开：拆开会得到两条无法区分的记录，读的人没有任何办法判断那是一块盘插了
	// 两次还是两块盘各插一次，而合并至少不暗示一个不存在的区别。
	var lines []string
	lines = append(lines, storageSeq("1-4", "5", "1234", "5678", "Generic", "Flash Disk", "", true)...)
	lines = append(lines, storageSeq("1-7", "6", "1234", "5678", "Generic", "Flash Disk", "", true)...)

	scan := ParseUSBKernelLog(lines, usbTestRef, usbTestBoot)
	if len(scan.Devices) != 1 {
		t.Fatalf("同型号无序列号的盘应合并成一条，得到 %d 条: %+v", len(scan.Devices), scan.Devices)
	}
	if scan.Devices[0].Connects != 2 {
		t.Errorf("合并后接入次数应为 2，得到 %d", scan.Devices[0].Connects)
	}
	_, reasons := usbKernelVerdict(scan.Devices[0])
	// 不说明的话，使用者会拿 VID/PID 去跨机比对，把两块同型号的盘认成同一块。
	if !hasReasonContaining(reasons, "未上报序列号") {
		t.Errorf("无序列号必须在理由里声明（否则会被拿去跨机关联），得到: %v", reasons)
	}
	if !hasReasonContaining(reasons, "1234:5678") {
		t.Errorf("理由里应给出可用于识别型号的 VID:PID，得到: %v", reasons)
	}
}

func TestUSBKernelVerdictStaysBelowHighThreshold(t *testing.T) {
	// 上限必须压在 high 阈值以下，与 Windows 侧 usbVerdict 同一条线。
	//
	// 这条测试盯的是判据叠加：BadUSB 那 +25 会让「复合设备 + 深夜 + 即插即拔」
	// 累到 82，直接进高危区。而带读卡器的键盘是常驻设备、开机即算一次接入，
	// 一台凌晨重启的服务器同时满足复合与深夜两条——那是每次重启都复现的稳定误报。
	// 高危区一旦掺进需要人工判断的条目，整个高危区就不再值得优先处理了。
	night := time.Date(2026, 8, 27, 2, 30, 0, 0, time.Local)
	var worst int
	var worstReasons []string
	for _, vid := range []string{"0781", "05ac"} { // 普通存储厂商 / 移动设备厂商
		for _, storage := range []bool{true, false} {
			for _, hid := range []bool{true, false} {
				for _, quick := range []bool{true, false} {
					for _, n := range []int{1, 50} {
						d := usbKernelDevice{
							VID: vid, PID: "5567", Vendor: "V", Product: "P",
							IsStorage: storage, IsHID: hid, Connects: n, LastConnect: night,
						}
						if quick {
							d.LastRemove = night.Add(2 * time.Minute)
						}
						score, reasons := usbKernelVerdict(d)
						if score >= shared.RiskHighMin {
							t.Errorf("判据叠加突破了 high 阈值 %d：得到 %d 分\n设备: %+v\n理由: %v",
								shared.RiskHighMin, score, d, reasons)
						}
						if score > worst {
							worst, worstReasons = score, reasons
						}
					}
				}
			}
		}
	}
	// 反向守卫：如果压制写成了「一律 0 分」，上面的循环也会全绿。
	if worst == 0 {
		t.Fatal("穷举下来没有任何组合上报，压制逻辑写过头了")
	}
	t.Logf("最坏组合 %d 分（阈值 %d）: %v", worst, shared.RiskHighMin, worstReasons)
}

func TestUSBKernelVerdictOffHoursAndQuickRemove(t *testing.T) {
	base := usbKernelDevice{VID: "0781", PID: "5567", Vendor: "SanDisk", Product: "Cruzer Blade", Serial: "S1", IsStorage: true, Connects: 1}

	day := base
	day.LastConnect = time.Date(2026, 8, 27, 14, 30, 0, 0, time.Local)
	dayScore, dayReasons := usbKernelVerdict(day)
	if hasReasonContaining(dayReasons, "非工作时段") {
		t.Errorf("工作时段接入不应命中深夜判据: %v", dayReasons)
	}

	night := base
	night.LastConnect = time.Date(2026, 8, 27, 2, 30, 0, 0, time.Local)
	night.LastRemove = night.LastConnect.Add(90 * time.Second)
	nightScore, nightReasons := usbKernelVerdict(night)
	if !hasReasonContaining(nightReasons, "非工作时段") {
		t.Errorf("深夜接入应命中: %v", nightReasons)
	}
	if !hasReasonContaining(nightReasons, "即移除") {
		t.Errorf("接入后 90 秒即拔应命中即插即拔: %v", nightReasons)
	}
	if nightScore != dayScore+30+15 {
		t.Errorf("分数线应与 Windows 侧 usbVerdict 对齐（深夜 +30、即插即拔 +15）："+
			"白天 %d，深夜+速拔 %d", dayScore, nightScore)
	}

	// 无时刻的记录仍是证据，但进不了时间线。说出来，否则读的人会以为
	// 时间列空着是「刚刚」或是显示故障。
	noTime := base
	_, noTimeReasons := usbKernelVerdict(noTime)
	if !hasReasonContaining(noTimeReasons, "无可用时刻") {
		t.Errorf("无时刻必须显式声明，得到: %v", noTimeReasons)
	}
}

func TestUSBKernelOutputOrderIsStable(t *testing.T) {
	// 仍在接入中的设备存在 map 里，直接遍历会让结果顺序每次运行都不同。后果有两个：
	// 同一台机器两次扫描的报告对不上，以及断言顺序的测试会随机失败——
	// 而随机失败的测试最终会被当成噪声忽略掉。
	var lines []string
	lines = append(lines, liveWSLRootHub...)
	// 三块都还插着的盘（无 disconnect），走的正是 map 兜底那条路。
	lines = append(lines, storageSeq("1-4", "5", "0781", "5567", "SanDisk", "Cruzer", "S1", false)...)
	lines = append(lines, storageSeq("1-5", "6", "0951", "1666", "Kingston", "DT", "S2", false)...)
	lines = append(lines, storageSeq("1-6", "7", "090c", "1000", "Samsung", "Flash", "S3", false)...)

	first := usbKeyOrder(ParseUSBKernelLog(lines, usbTestRef, usbTestBoot).Devices)
	for i := 0; i < 30; i++ {
		got := usbKeyOrder(ParseUSBKernelLog(lines, usbTestRef, usbTestBoot).Devices)
		if got != first {
			t.Fatalf("第 %d 次解析的设备顺序与首次不同（map 遍历顺序泄漏到了结果里）\n首次: %s\n本次: %s",
				i+1, first, got)
		}
	}
}

func TestUSBKernelDetailIsReadable(t *testing.T) {
	d := usbKernelDevice{
		VID: "0781", PID: "5567", Vendor: "SanDisk", Product: "Cruzer Blade",
		Serial: "4C5300011111", IsStorage: true, Connects: 2,
		FirstConnect: time.Date(2026, 8, 20, 14, 0, 0, 0, time.Local),
		LastConnect:  time.Date(2026, 8, 27, 2, 30, 0, 0, time.Local),
		LastRemove:   time.Date(2026, 8, 27, 2, 32, 0, 0, time.Local),
	}
	got := usbKernelDetail(d)
	for _, want := range []string{"SanDisk", "Cruzer Blade", "0781:5567", "4C5300011111", "类型=存储", "首次接入=", "末次接入=", "末次移除="} {
		if !strings.Contains(got, want) {
			t.Errorf("展示行缺少 %q: %s", want, got)
		}
	}
	// 厂商与型号都读不出时不能返回空——报告里一行没有名字的记录等于没有信息。
	bare := usbKernelDetail(usbKernelDevice{VID: "1234", PID: "5678", IsStorage: true})
	if strings.TrimSpace(bare) == "" || !strings.Contains(bare, "1234:5678") {
		t.Errorf("无厂商无型号时仍应可读: %q", bare)
	}
}

// usbKeyOrder 把设备清单压成一行「vid:pid」串，用于比对顺序。
func usbKeyOrder(ds []usbKernelDevice) string {
	var b []string
	for _, d := range ds {
		b = append(b, d.VID+":"+d.PID)
	}
	return strings.Join(b, ",")
}

// hasReasonContaining 判断理由列表里有没有哪一条含指定子串。
func hasReasonContaining(reasons []string, sub string) bool {
	for _, r := range reasons {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}
