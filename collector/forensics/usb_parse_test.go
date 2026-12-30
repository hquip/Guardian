package forensics

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// TestFiletimeToTime 纪元换算是「错了不报错、只是全错」的典型：漏掉 1601 基准
// 得到的仍是格式正常的时间串，只是每个都偏 369 年。用已知答案钉住。
func TestFiletimeToTime(t *testing.T) {
	le := func(v uint64) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, v)
		return b
	}
	cases := []struct {
		name    string
		in      []byte
		wantUTC string
		wantOK  bool
	}{
		// 1970-01-01T00:00:00Z 正好是 epochDiff，视为未填充（见下一条用例的理由）。
		{"1970 纪元点判为无效", le(shared.FiletimeEpochDiff), "", false},
		// 两个独立算出的点位。取两个而不是一个：单点对得上有可能是偏移和缩放
		// 恰好互相抵消，两个不同年份都对得上才能说明纪元与 100ns 刻度都没错。
		// 132552288000000000 = 116444736000000000 + 1610755200*1e7
		{"已知时间点 2021", le(132552288000000000), "2021-01-16 00:00:00", true},
		// 132480000000000000 = 116444736000000000 + 1603526400*1e7
		{"已知时间点 2020", le(132480000000000000), "2020-10-24 08:00:00", true},
		// 未填充的字段是全零，换算出来是 1601 年。这种值混进时间线会把整条
		// 时间轴拉到几百年跨度，真实事件全被压成一个点。
		{"全零判为无效而不是 1601 年", le(0), "", false},
		{"长度不足", []byte{1, 2, 3}, "", false},
		{"空输入", nil, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := shared.FiletimeToTime(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if s := got.UTC().Format("2006-01-02 15:04:05"); s != tc.wantUTC {
				t.Errorf("时间 = %q, want %q", s, tc.wantUTC)
			}
		})
	}
}

func TestParseUSBStorKey(t *testing.T) {
	cases := []struct {
		name                        string
		key                         string
		class, vendor, product, rev string
	}{{
		name:  "标准 U 盘键名",
		key:   "Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00",
		class: "Disk", vendor: "SanDisk", product: "Cruzer Blade", rev: "1.00",
	}, {
		// 大量廉价 U 盘不填厂商，空段不能让后面的字段错位。
		name:  "厂商为空",
		key:   "Disk&Ven_&Prod_USB_DISK&Rev_",
		class: "Disk", vendor: "", product: "USB DISK", rev: "",
	}, {
		name:  "移动硬盘多词型号",
		key:   "Disk&Ven_WD&Prod_My_Passport_25E2&Rev_4004",
		class: "Disk", vendor: "WD", product: "My Passport 25E2", rev: "4004",
	}, {
		// U 盘伪装成光驱是绕过「禁用可移动存储」策略的常见手法，类型要如实解析出来。
		name:  "光驱类设备",
		key:   "CdRom&Ven_TSSTcorp&Prod_CDDVDW&Rev_SB01",
		class: "CdRom", vendor: "TSSTcorp", product: "CDDVDW", rev: "SB01",
	}, {
		name:  "非预期格式不 panic",
		key:   "garbage",
		class: "garbage",
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := parseUSBStorKey(tc.key)
			if d.Class != tc.class || d.Vendor != tc.vendor || d.Product != tc.product || d.Rev != tc.rev {
				t.Errorf("解析 = %+v, want class=%q vendor=%q product=%q rev=%q",
					d, tc.class, tc.vendor, tc.product, tc.rev)
			}
		})
	}
}

// TestUSBSerialIsGenerated 这个区分决定了序列号能不能用来跨机器关联同一块盘。
// 判错的后果是拿本机生成的 ID 去比对，对同一个设备得出「不是同一个」的结论。
func TestUSBSerialIsGenerated(t *testing.T) {
	generated := []string{"7&1e4a2b8c&0", "9&38dd1cd5&0", "a&2f1b3c4d&1"}
	for _, s := range generated {
		if !usbSerialIsGenerated(s) {
			t.Errorf("%q 应判为系统生成", s)
		}
	}
	real := []string{"4C530001071118117522&0", "AA00000000000489&0", "0123456789ABCDEF"}
	for _, s := range real {
		if usbSerialIsGenerated(s) {
			t.Errorf("%q 应判为设备自报序列号", s)
		}
	}
	// 边界：长度不足时不能越界。
	for _, s := range []string{"", "7", "&"} {
		_ = usbSerialIsGenerated(s)
	}
}

func TestUSBDeviceLabel(t *testing.T) {
	cases := []struct {
		name string
		in   usbDevice
		want string
	}{
		{"厂商+型号", usbDevice{Vendor: "SanDisk", Product: "Cruzer Blade"}, "SanDisk Cruzer Blade"},
		{"只有型号", usbDevice{Product: "USB DISK"}, "USB DISK"},
		// 报告里一行没有名字的记录等于没有信息，必须退回到序列号。
		{"全空退回序列号", usbDevice{Serial: "AA00000000000489&0"}, "未知设备 AA00000000000489&0"},
		{"彻底为空也有名字", usbDevice{}, "未知 USB 存储设备"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := usbDeviceLabel(tc.in); got != tc.want {
				t.Errorf("= %q, want %q", got, tc.want)
			}
		})
	}
}

// TestParseWPDKey 样本取自真实注册表（一加手机与 Apple 设备各一条）。
// MTP 设备完全不进 USBSTOR，只查 USBSTOR 会把这条外带通道整个漏掉。
func TestParseWPDKey(t *testing.T) {
	cases := []struct {
		name             string
		key              string
		vid, pid, serial string
	}{{
		name: "一加手机（设备自报序列号）",
		key:  "USB#VID_22D9&PID_2764#E0B3990F",
		vid:  "22D9", pid: "2764", serial: "E0B3990F",
	}, {
		// 序列号段自身含 &，按 # 切完之后不能再按 & 拆，否则序列号会被截断。
		name: "Apple 设备（多接口，系统生成实例 ID）",
		key:  "USB#VID_05AC&PID_12A8&MI_00#6&3AB2838D&2&0000",
		vid:  "05AC", pid: "12A8", serial: "6&3AB2838D&2&0000",
	}, {
		name: "字段不全时不 panic",
		key:  "USB#VID_1234",
		vid:  "", pid: "", serial: "",
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vid, pid, serial := parseWPDKey(tc.key)
			if vid != tc.vid || pid != tc.pid || serial != tc.serial {
				t.Errorf("= (%q,%q,%q), want (%q,%q,%q)", vid, pid, serial, tc.vid, tc.pid, tc.serial)
			}
		})
	}
}

func TestWPDVerdict(t *testing.T) {
	day := time.Date(2026, 6, 1, 14, 0, 0, 0, time.Local)
	night := time.Date(2026, 6, 1, 2, 30, 0, 0, time.Local)

	// 办公终端上接手机充电就会产生记录，白天接入必须停在 low。
	if score, _ := wpdVerdict("22D9", day); shared.LevelFromScore(score) != model.RiskLow {
		t.Errorf("白天接手机 = %v(%d), want low——手机充电就会留记录，"+
			"报成 medium 会让这个维度天天刷屏", shared.LevelFromScore(score), score)
	}
	if score, _ := wpdVerdict("22D9", night); shared.LevelFromScore(score) != model.RiskMedium {
		t.Errorf("深夜接手机 = %v(%d), want medium", shared.LevelFromScore(score), score)
	}
	// 时间只是注册表写入时间，不是精确接入时刻——必须在理由里说清，
	// 否则使用者会拿它去和其它证据做分钟级对齐，得出错误结论。
	_, reasons := wpdVerdict("22D9", day)
	if !strings.Contains(strings.Join(reasons, " "), "非精确接入时刻") {
		t.Error("必须声明该时间是近似值")
	}
}

func TestUSBVerdict(t *testing.T) {
	// 用本地时区构造，因为深夜判定读的是本地小时数——使用者关心的是「本地时间凌晨三点」。
	at := func(h, m int) time.Time {
		return time.Date(2026, 6, 1, h, m, 0, 0, time.Local)
	}

	t.Run("工作时间正常使用不构成风险", func(t *testing.T) {
		d := usbDevice{Vendor: "SanDisk", Serial: "4C53000107&0",
			FirstConnect: at(9, 30), LastConnect: at(14, 20), LastRemove: at(17, 0)}
		score, _ := usbVerdict(d)
		if lvl := shared.LevelFromScore(score); lvl != model.RiskLow {
			t.Errorf("等级 = %v(%d), 想要 low——绝大多数机器都合法用过 U 盘，"+
				"把正常使用报成 medium 会让使用者关掉整个维度", lvl, score)
		}
	})

	t.Run("深夜接入后即拔升级为关注", func(t *testing.T) {
		d := usbDevice{Vendor: "SanDisk", Serial: "4C53000107&0",
			FirstConnect: at(3, 12), LastConnect: at(3, 12), LastRemove: at(3, 17)}
		score, reasons := usbVerdict(d)
		if shared.LevelFromScore(score) != model.RiskMedium {
			t.Errorf("等级 = %v(%d), want medium", shared.LevelFromScore(score), score)
		}
		joined := strings.Join(reasons, " | ")
		for _, want := range []string{"非工作时段", "即移除", "仅接入过一次"} {
			if !strings.Contains(joined, want) {
				t.Errorf("理由缺少 %q: %s", want, joined)
			}
		}
	})

	t.Run("系统生成序列号只说明不加分", func(t *testing.T) {
		base := usbDevice{Serial: "4C53000107&0", LastConnect: at(14, 0)}
		gen := usbDevice{Serial: "7&1e4a2b8c&0", SerialIsGenerated: true, LastConnect: at(14, 0)}
		bs, _ := usbVerdict(base)
		gs, reasons := usbVerdict(gen)
		if bs != gs {
			t.Errorf("系统生成序列号改变了分数(%d→%d)——大量廉价 U 盘都不上报序列号，"+
				"按此加分会制造一整类误报", bs, gs)
		}
		if !strings.Contains(strings.Join(reasons, " "), "不能用于跨机器关联") {
			t.Error("必须提示该 ID 不可跨机比对，否则使用者会拿它得出错误结论")
		}
	})

	t.Run("无时间记录时明说查不到而不是留空", func(t *testing.T) {
		_, reasons := usbVerdict(usbDevice{Vendor: "Generic", Serial: "AA0000&0"})
		if !strings.Contains(strings.Join(reasons, " "), "setupapi.dev.log") {
			t.Error("Windows 7 无 0064-0067 属性，必须给出替代取证位置，" +
				"否则空时间列会被读成「记录缺失」或「刚刚接入」")
		}
	})
}
