//go:build linux

package forensics

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// Linux USB 读取层的测试。判据层的测试在 usbkernel_parse_test.go（无 tag，双平台跑）。
//
// 这里全部用 t.TempDir() 造数据，不碰真机的 /var/log 与 /sys：读取层的分支大多在
// 「文件超上限」「归档压坏了」「权限不够」这些真机上不好复现、复现了也不该由测试
// 去制造的状态上。唯一读真机的是 /proc/uptime，那是只读的。
//
// 另有两件事测试覆盖不到，只能靠实机跑（见 memory 里那条「判据改动必须实机 A/B 实测」）：
//
//   - 非 root 的受限声明。开发机和 CI 都是 root，root 读得到一切，denied 那条分支
//     永远是绿的。实机已确认非 root 时 journalctl -k 与 /var/log/kern.log 两条路
//     全读不到——这个维度会整个空掉，必须降权跑一遍确认声明真的出来了。
//   - 真实 U 盘/UAS 硬盘的日志行。本机没有 usbipd，挂不进 WSL。

// usbTestWriteLog 在 dir 下写一个日志文件并把 mtime 设成 mod，返回完整路径。
func usbTestWriteLog(t *testing.T, dir, name string, mod time.Time, lines ...string) string {
	t.Helper()
	fp := filepath.Join(dir, name)
	body := ""
	if len(lines) > 0 {
		body = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(fp, []byte(body), 0o644); err != nil {
		t.Fatalf("写测试日志 %s 失败: %v", fp, err)
	}
	if err := os.Chtimes(fp, mod, mod); err != nil {
		t.Fatalf("设置 mtime 失败: %v", err)
	}
	return fp
}

// usbTestWriteGz 同上，但写成 gzip 归档（模拟 logrotate 的 kern.log.2.gz）。
func usbTestWriteGz(t *testing.T, dir, name string, mod time.Time, lines ...string) string {
	t.Helper()
	fp := filepath.Join(dir, name)
	f, err := os.Create(fp)
	if err != nil {
		t.Fatalf("创建 %s 失败: %v", fp, err)
	}
	zw := gzip.NewWriter(f)
	for _, l := range lines {
		if _, err := zw.Write([]byte(l + "\n")); err != nil {
			t.Fatalf("写 gz 失败: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("关闭 gz 失败: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("关闭文件失败: %v", err)
	}
	if err := os.Chtimes(fp, mod, mod); err != nil {
		t.Fatalf("设置 mtime 失败: %v", err)
	}
	return fp
}

// TestUSBScanLogFileWindowIsWhatWasActuallyRead 时间窗必须是实际读到的范围。
//
// 这条测试是补上一个具体缺陷的：最早时刻原本由 win.note(mtime) 之后的
// `if win.earliest.IsZero()` 来记，而那句在 note 之后永远为假——声明出去的
// 「本次能看到的最早内核日志记录」其实是文件最后一次写入的时刻。
// 那不是缺一句说明，是给了一句具体的、可信的假话，使用者会照它去判断
// 「这台机器 X 之后没插过盘」的适用范围。
func TestUSBScanLogFileWindowIsWhatWasActuallyRead(t *testing.T) {
	dir := t.TempDir()
	mod := time.Date(2026, 8, 27, 21, 47, 11, 0, time.Local)
	fp := usbTestWriteLog(t, dir, "kern.log", mod,
		"Aug  1 03:12:44 host kernel: [    0.282297] usb usb1: New USB device found, idVendor=1d6b, idProduct=0002, bcdDevice= 5.15",
		"Aug 15 10:00:00 host kernel: [ 1200.000000] usb 1-4: new high-speed USB device number 5 using xhci_hcd",
		"Aug 27 21:47:11 host kernel: [    0.290000] usb 1-4: USB disconnect, device number 5",
	)

	_, win, trunc, capped, err := usbScanLogFile(fp, mod)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if trunc || capped {
		t.Fatalf("小文件不该触发截断，得到 trunc=%v capped=%v", trunc, capped)
	}
	want := time.Date(2026, 8, 1, 3, 12, 44, 0, time.Local)
	if !win.earliest.Equal(want) {
		t.Errorf("最早时刻应为文件里第一条记录 %v，得到 %v", want, win.earliest)
	}
	if win.earliest.Equal(mod) {
		t.Error("最早时刻等于 mtime——说明它取的是文件最后写入时刻，而不是实际读到的最早记录")
	}
	if !win.latest.Equal(mod) {
		t.Errorf("最晚时刻应为 mtime %v，得到 %v", mod, win.latest)
	}
}

// TestUSBScanLogFileTailReadWindowExcludesUnreadHead 超上限读尾部时，
// 声明的最早时刻必须是**读到的那一段**里最早的那条。
//
// 三个错误答案都要排掉，它们分别对应三种写法：
//
//   - mtime（21:47:11）——原先的实现就是这个。win.note(mtime) 之后 earliest 已非零，
//     循环里那句 IsZero 判空永远为假，于是「最早记录」实际是最后一次写入的时刻。
//   - 文件头部那条（8 月 1 日）——事后另开文件读头几 KB 会得到它，而那一段根本没被读。
//   - 零值——读到了内容却不给窗口，使用者无从判断结论覆盖多长区间。
//
// 尾部这批行故意共用同一个时刻：Seek 落点由字节数决定，哪一行是第一条完整行不稳定，
// 时刻相同才能断言出一个确定值。
func TestUSBScanLogFileTailReadWindowExcludesUnreadHead(t *testing.T) {
	defer usbTestShrinkBytes(t, 4096)()

	dir := t.TempDir()
	mod := time.Date(2026, 8, 27, 21, 47, 11, 0, time.Local)
	var lines []string
	for i := 0; i < 200; i++ {
		lines = append(lines, "Aug  1 03:12:44 host kernel: [    0.282297] systemd[1]: 这是一条不该被读到的早期记录，用来把文件撑过读取上限 #"+shared.Itoa(i))
	}
	// 60 行 × 约 110 字节 ≈ 6.6KB，稳稳超过 4KB 的读取上限，读到的一段全是这批。
	for i := 0; i < 60; i++ {
		lines = append(lines, "Aug 27 21:40:00 host kernel: [ 1200.000000] usb 1-4: new high-speed USB device number 5 using xhci_hcd #"+shared.Itoa(i))
	}
	fp := usbTestWriteLog(t, dir, "syslog", mod, lines...)

	got, win, trunc, _, err := usbScanLogFile(fp, mod)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if !trunc {
		t.Fatal("文件已超出读取上限，truncated 必须为真——不声明的话使用者会以为读了全文")
	}
	if len(got) == 0 {
		t.Fatal("读尾部却一条 USB 行都没拿到，尾部定位算错了")
	}
	if len(got) >= 60 {
		t.Fatalf("读到了 %d 条 USB 行，说明整个文件都读了，这条测试没在验截断", len(got))
	}
	want := time.Date(2026, 8, 27, 21, 40, 0, 0, time.Local)
	if !win.earliest.Equal(want) {
		t.Errorf("最早时刻应为读到的那段里最早的记录 %v，得到 %v", want, win.earliest)
	}
	if win.earliest.Equal(mod) {
		t.Error("最早时刻等于 mtime，说明它取的是最后写入时刻而不是实际读到的记录")
	}
	if win.earliest.Month() == time.August && win.earliest.Day() == 1 {
		t.Errorf("声明的最早时刻 %v 落在了未被读取的文件头部，这是一句可信的假话", win.earliest)
	}
}

// TestUSBScanLogFileReadsGzArchive 轮转归档要能读，否则历史只剩当前这一个文件。
func TestUSBScanLogFileReadsGzArchive(t *testing.T) {
	dir := t.TempDir()
	mod := time.Date(2026, 7, 30, 6, 25, 1, 0, time.Local)
	fp := usbTestWriteGz(t, dir, "kern.log.2.gz", mod,
		"Jul 10 22:03:11 host kernel: [ 500.000000] usb 1-4: new high-speed USB device number 3 using xhci_hcd",
		"Jul 10 22:03:11 host kernel: [ 500.100000] usb 1-4: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
		"Jul 10 22:03:12 host kernel: [ 500.200000] systemd[1]: Started Daily apt download activities.",
	)
	got, win, trunc, _, err := usbScanLogFile(fp, mod)
	if err != nil {
		t.Fatalf("读 gz 失败: %v", err)
	}
	if trunc {
		t.Error("96KB 级别的归档不该被判为截断")
	}
	if len(got) != 2 {
		t.Fatalf("应过滤出 2 条 USB 行，得到 %d 条: %v", len(got), got)
	}
	want := time.Date(2026, 7, 10, 22, 3, 11, 0, time.Local)
	if !win.earliest.Equal(want) {
		t.Errorf("gz 的最早时刻应为 %v，得到 %v", want, win.earliest)
	}
}

func TestUSBReadLogFilePreservesPartialArchive(t *testing.T) {
	dir := t.TempDir()
	ref := time.Date(2026, 7, 30, 6, 25, 1, 0, time.Local)
	line := "Jul 10 22:03:11 host kernel: usb 1-4: new high-speed USB device number 3 using xhci_hcd"
	path := usbTestWriteGz(t, dir, "kern.log.2.gz", ref, line)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)-8] ^= 1
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	tr := model.NewSourceTracker()
	r := usbLogRead{refTime: ref}
	usbReadLogFile(&r, tr.Scope(model.DimLogAudit, shared.PartSysLog), path)
	if len(r.lines) != 1 || r.lines[0] != line || len(r.files) != 1 || r.window.earliest.IsZero() {
		t.Fatalf("decoded USB evidence lost: %+v", r)
	}
	dbAssertState(t, tr.List(), path, model.SourceHitLimit)
}

// TestUSBScanLogFileGzOverLimitIsDeclared 归档解压后超上限时必须声明。
//
// 方向和普通文件相反：gz 只能从头解压，砍掉的是**较新**的记录。悄悄砍掉的话，
// 一次刚发生的接入会从报告里消失，而报告本身看起来完好无损。
func TestUSBScanLogFileGzOverLimitIsDeclared(t *testing.T) {
	defer usbTestShrinkGz(t, 2048)()

	dir := t.TempDir()
	mod := time.Date(2026, 7, 30, 6, 25, 1, 0, time.Local)
	var lines []string
	for i := 0; i < 200; i++ {
		lines = append(lines, "Jul 10 22:03:11 host kernel: [ 500.000000] usb 1-4: new high-speed USB device number 3 using xhci_hcd #"+shared.Itoa(i))
	}
	fp := usbTestWriteGz(t, dir, "kern.log.3.gz", mod, lines...)

	_, _, trunc, _, err := usbScanLogFile(fp, mod)
	if err != nil {
		t.Fatalf("读 gz 失败: %v", err)
	}
	if !trunc {
		t.Fatal("归档解压后超出上限，必须声明为截断——被砍掉的是更晚的记录")
	}
}

// TestUSBScanLogFileLineCapKeepsLatest 行数触顶时保留的必须是最近的那批。
func TestUSBScanLogFileLineCapKeepsLatest(t *testing.T) {
	old := usbLogMaxLines
	usbLogMaxLines = 10
	defer func() { usbLogMaxLines = old }()

	dir := t.TempDir()
	mod := time.Date(2026, 8, 27, 21, 47, 11, 0, time.Local)
	var lines []string
	for i := 0; i < 40; i++ {
		lines = append(lines, "Aug 27 21:00:00 host kernel: usb 1-4: new high-speed USB device number "+shared.Itoa(i)+" using xhci_hcd")
	}
	fp := usbTestWriteLog(t, dir, "kern.log", mod, lines...)

	got, _, _, capped, err := usbScanLogFile(fp, mod)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if !capped {
		t.Fatal("USB 行数已超上限，capped 必须为真")
	}
	if len(got) > usbLogMaxLines {
		t.Fatalf("保留行数 %d 超过上限 %d", len(got), usbLogMaxLines)
	}
	last := got[len(got)-1]
	if !strings.Contains(last, "device number 39 ") {
		t.Errorf("触顶后应保留最近的记录，末行却是: %s", last)
	}
	if strings.Contains(strings.Join(got, "\n"), "device number 0 ") {
		t.Error("触顶后仍保留着最早的记录，说明丢的是新记录而不是旧记录")
	}
}

// TestUSBLogFilesSortedOldestFirst 文件顺序影响首次/末次接入的判定，必须由旧到新。
func TestUSBLogFilesSortedOldestFirst(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 8, 1, 0, 0, 0, 0, time.Local)
	cur := usbTestWriteLog(t, dir, "kern.log", base.AddDate(0, 0, 20), "x")
	r1 := usbTestWriteLog(t, dir, "kern.log.1", base.AddDate(0, 0, 10), "x")
	r2 := usbTestWriteGz(t, dir, "kern.log.2.gz", base, "x")

	// 空文件与目录不该进清单：空文件没有内容，目录会让 os.Open 成功而 Scan 立刻出错。
	usbTestWriteLog(t, dir, "kern.log.9", base)
	if err := os.Mkdir(filepath.Join(dir, "kern.log.d"), 0o755); err != nil {
		t.Fatalf("建目录失败: %v", err)
	}

	// 通配有重叠（kern.log 同时匹配前两个模式），不能因此读两遍。
	got := usbLogFiles([]string{
		filepath.Join(dir, "kern.log"),
		filepath.Join(dir, "kern.log*"),
		filepath.Join(dir, "kern.log.*"),
	})
	want := []string{r2, r1, cur}
	if len(got) != len(want) {
		t.Fatalf("应得到 %d 个文件，得到 %d 个: %v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 个应为 %s，得到 %s（顺序错会把首次接入算成末次）", i, want[i], got[i])
		}
	}
}

// TestUSBDedupLinesKeepsConnectCountHonest 两个来源覆盖同一次插拔时，接入次数不能翻倍。
//
// 断言的是最终后果而不是去重函数本身：报告里那句「日志窗口内共接入 N 次」会被拿去
// 区分「插过一次」和「插过四十次」，凭数据源重叠把它翻一倍比不给次数更糟。
func TestUSBDedupLinesKeepsConnectCountHonest(t *testing.T) {
	ref := time.Date(2026, 8, 27, 23, 0, 0, 0, time.Local)
	// 同一次插拔，journalctl short-iso 与 kern.log syslog 两种版式各记一遍。
	const shortISO = "2006-01-02T15:04:05-0700"
	connected := time.Date(2026, 8, 27, 21, 47, 11, 0, ref.Location()).Format(shortISO)
	disconnected := time.Date(2026, 8, 27, 21, 52, 30, 0, ref.Location()).Format(shortISO)
	journal := []string{
		connected + " host kernel: usb 1-4: new high-speed USB device number 5 using xhci_hcd",
		connected + " host kernel: usb 1-4: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
		connected + " host kernel: usb 1-4: SerialNumber: 4C530001111111111111",
		connected + " host kernel: usb-storage 1-4:1.0: USB Mass Storage device detected",
		disconnected + " host kernel: usb 1-4: USB disconnect, device number 5",
	}
	file := []string{
		"Aug 27 21:47:11 host kernel: [ 100.000000] usb 1-4: new high-speed USB device number 5 using xhci_hcd",
		"Aug 27 21:47:11 host kernel: [ 100.100000] usb 1-4: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
		"Aug 27 21:47:11 host kernel: [ 100.200000] usb 1-4: SerialNumber: 4C530001111111111111",
		"Aug 27 21:47:11 host kernel: [ 100.300000] usb-storage 1-4:1.0: USB Mass Storage device detected",
		"Aug 27 21:52:30 host kernel: [ 419.000000] usb 1-4: USB disconnect, device number 5",
	}

	raw := append(append([]string{}, journal...), file...)
	if got := ParseUSBKernelLog(raw, ref, time.Time{}); len(got.Devices) != 1 || got.Devices[0].Connects != 2 {
		// 先确认这条测试确实在验一个真问题：不去重就是会翻倍。
		t.Fatalf("前提不成立：未去重时应重复计为 2 次，得到 %d 台设备 %+v", len(got.Devices), got.Devices)
	}

	dedup, dropped := usbDedupLines(raw, ref)
	if dropped != len(file) {
		t.Errorf("应去掉 %d 行重复，实际去掉 %d 行", len(file), dropped)
	}
	scan := ParseUSBKernelLog(dedup, ref, time.Time{})
	if len(scan.Devices) != 1 {
		t.Fatalf("应重建出 1 台设备，得到 %d 台", len(scan.Devices))
	}
	if scan.Devices[0].Connects != 1 {
		t.Errorf("同一次插拔被两个来源各记一遍，去重后接入次数应为 1，得到 %d", scan.Devices[0].Connects)
	}
	if scan.Devices[0].Serial != "4C530001111111111111" {
		t.Errorf("去重不该丢字段，序列号得到 %q", scan.Devices[0].Serial)
	}
}

// TestUSBDedupLinesKeepsTimelessLines 无时刻的行原样保留。
//
// dmesg 在开机时刻不可读时整批行的 At 都是零值。此时按正文去重会把一块反复插拔了
// 四十次的盘并成一次——那是反方向的、比翻倍更严重的失真。
func TestUSBDedupLinesKeepsTimelessLines(t *testing.T) {
	var lines []string
	for i := 0; i < 6; i++ {
		lines = append(lines,
			"[  100.000000] usb 1-4: new high-speed USB device number 5 using xhci_hcd",
			"[  100.100000] usb 1-4: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
			"[  100.200000] usb 1-4: USB disconnect, device number 5",
		)
	}
	// refTime 给零值，bootTime 也给零值：dmesg 且 /proc/uptime 读不到的情形。
	got, dropped := usbDedupLines(lines, time.Time{})
	if dropped != 0 {
		t.Errorf("无时刻的行不该参与去重，却去掉了 %d 行", dropped)
	}
	if len(got) != len(lines) {
		t.Fatalf("行数从 %d 变成了 %d", len(lines), len(got))
	}
	scan := ParseUSBKernelLog(got, time.Time{}, time.Time{})
	if len(scan.Devices) != 1 || scan.Devices[0].Connects != 6 {
		t.Errorf("六次插拔应重建为 1 台设备 6 次接入，得到 %+v", scan.Devices)
	}
}

// TestUSBFilterLinesDoesNotChangeParseResult 廉价预筛不能改变解析结果。
//
// 预筛是为了不在 1.13GB 的 syslog 上跑完整解析而加的，它漏掉一种行的表现是
// 「设备静默消失」——报告看起来完好，只是少了一台设备。所以不逐条列关键词去验，
// 而是直接断言「过滤前后解析出来的东西一模一样」：将来给解析层加了新分支却忘了
// 更新预筛，这条测试会立刻红。
func TestUSBFilterLinesDoesNotChangeParseResult(t *testing.T) {
	ref := time.Date(2026, 8, 27, 23, 0, 0, 0, time.Local)
	full := []string{
		"Aug 27 21:47:11 host kernel: [ 100.000000] usb 1-4: new high-speed USB device number 5 using xhci_hcd",
		"Aug 27 21:47:11 host kernel: [ 100.010000] usb 1-4: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00",
		"Aug 27 21:47:11 host kernel: [ 100.020000] usb 1-4: Product: Cruzer Blade",
		"Aug 27 21:47:11 host kernel: [ 100.030000] usb 1-4: Manufacturer: SanDisk",
		"Aug 27 21:47:11 host kernel: [ 100.040000] usb 1-4: SerialNumber: 4C530001111111111111",
		"Aug 27 21:47:12 host kernel: [ 101.000000] usb-storage 1-4:1.0: USB Mass Storage device detected",
		"Aug 27 21:47:12 host kernel: [ 101.100000] scsi host2: uas",
		"Aug 27 21:47:13 host kernel: [ 102.000000] hid-generic 0003:0781:5567.0004: input,hidraw2: USB HID v1.11 Keyboard [SanDisk Cruzer Blade] on usb-0000:00:14.0-4/input0",
		"Aug 27 21:47:14 host kernel: [ 103.000000] usbhid 3-2:1.0: input,hidraw1: USB HID v1.10 Mouse",
		"Aug 27 21:52:30 host kernel: [ 419.000000] usb 1-4: USB disconnect, device number 5",
		// 噪声：预筛丢掉它们不影响结果，留着也不影响结果。
		"Aug 27 21:47:10 host kernel: [  99.000000] systemd[1]: Started Daily apt download activities.",
		"Aug 27 21:47:10 host kernel: [  99.100000] EXT4-fs (sda1): mounted filesystem with ordered data mode",
		"Aug 27 21:47:10 host CRON[1234]: (root) CMD (test -x /usr/sbin/anacron)",
	}

	a := ParseUSBKernelLog(full, ref, time.Time{})
	b := ParseUSBKernelLog(usbFilterLines(full), ref, time.Time{})

	if a.UASSeen != b.UASSeen {
		t.Errorf("预筛改变了 UAS 盲区判定：过滤前 %v，过滤后 %v", a.UASSeen, b.UASSeen)
	}
	if len(a.Devices) != len(b.Devices) {
		t.Fatalf("预筛改变了设备数量：过滤前 %d，过滤后 %d", len(a.Devices), len(b.Devices))
	}
	for i := range a.Devices {
		if a.Devices[i] != b.Devices[i] {
			t.Errorf("预筛改变了第 %d 台设备：\n过滤前 %+v\n过滤后 %+v", i, a.Devices[i], b.Devices[i])
		}
	}
	if len(a.Devices) == 0 {
		t.Fatal("测试数据一台设备都没解析出来，这条测试其实什么都没验")
	}
}

// TestUSBSysfsDevicesReadsInterfaceClass sysfs 补采要能认出存储与 HID 接口。
//
// 这条路是 UAS 移动固态硬盘唯一的发现途径：UAS 驱动的日志行不带 USB 总线地址，
// 关联不回设备，而 sysfs 的 bInterfaceClass 会直说那是存储接口。
func TestUSBSysfsDevicesReadsInterfaceClass(t *testing.T) {
	root := t.TempDir()
	mk := func(name string, attrs map[string]string) {
		t.Helper()
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("建 %s 失败: %v", dir, err)
		}
		for k, v := range attrs {
			if err := os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o644); err != nil {
				t.Fatalf("写 %s/%s 失败: %v", dir, k, err)
			}
		}
	}
	mk("usb1", map[string]string{"idVendor": "1d6b", "idProduct": "0002", "manufacturer": "Linux 5.15.0 xhci-hcd", "product": "xHCI Host Controller", "serial": "0000:00:14.0"})
	mk("usb1:1.0", map[string]string{"bInterfaceClass": "09"})
	mk("1-4", map[string]string{"idVendor": "0781", "idProduct": "5567", "manufacturer": "SanDisk", "product": "Cruzer Blade", "serial": "4C530001111111111111"})
	mk("1-4:1.0", map[string]string{"bInterfaceClass": "08"})
	mk("2-1", map[string]string{"idVendor": "1A2C", "idProduct": "2124", "manufacturer": "SEMICO", "product": "USB Keyboard"})
	mk("2-1:1.0", map[string]string{"bInterfaceClass": "03"})
	mk("2-1:1.1", map[string]string{"bInterfaceClass": "03"})
	// 没有 idVendor 的目录不是设备，必须跳过而不是产出一条空记录。
	mk("power", map[string]string{"control": "auto"})

	got, err := usbSysfsDevices(root)
	if err != nil {
		t.Fatalf("读 sysfs 失败: %v", err)
	}
	byVID := map[string]usbKernelDevice{}
	for _, d := range got {
		byVID[d.VID] = d
	}
	if len(got) != 3 {
		t.Fatalf("应读出 3 台设备（root hub + U 盘 + 键盘），得到 %d 台: %+v", len(got), got)
	}
	disk, ok := byVID["0781"]
	if !ok {
		t.Fatal("没读到 U 盘")
	}
	if !disk.IsStorage || disk.IsHID {
		t.Errorf("bInterfaceClass=08 应判为存储且不是 HID，得到 IsStorage=%v IsHID=%v", disk.IsStorage, disk.IsHID)
	}
	if disk.Serial != "4C530001111111111111" || disk.Product != "Cruzer Blade" || disk.Vendor != "SanDisk" {
		t.Errorf("U 盘字段读错: %+v", disk)
	}
	kb, ok := byVID["1a2c"]
	if !ok {
		t.Fatal("键盘的 VID 没有转成小写，会和日志侧的键对不上")
	}
	if !kb.IsHID || kb.IsStorage {
		t.Errorf("bInterfaceClass=03 应判为 HID，得到 IsStorage=%v IsHID=%v", kb.IsStorage, kb.IsHID)
	}
	if score, _ := usbKernelVerdict(byVID["1d6b"]); score != 0 {
		t.Errorf("sysfs 里的 root hub 也必须判为不上报，得到 %d 分", score)
	}
}

// TestUSBAssembleDoesNotDoubleReportStillPluggedDisk 同一块还插着的盘不能上报两次。
//
// 日志被轮转切断时，SerialNumber 那行常常留在上一个归档里，于是重建出来的记录
// 序列号为空；而 /sys 一定读得到序列号。若按 VID:PID:序列号 去判「见过没有」，
// 两个键对不上，同一块盘就会出现两条——一条带接入时刻，一条写着「日志里没有
// 它的接入记录」，自相矛盾且看起来像两块盘。
func TestUSBAssembleDoesNotDoubleReportStillPluggedDisk(t *testing.T) {
	at := time.Date(2026, 8, 27, 14, 30, 0, 0, time.Local)
	fromLog := usbKernelDevice{
		VID: "0781", PID: "5567", Product: "Cruzer Blade", // 序列号被轮转切掉了
		IsStorage: true, FirstConnect: at, LastConnect: at, Connects: 1,
	}
	fromSysfs := usbKernelDevice{
		VID: "0781", PID: "5567", Vendor: "SanDisk", Product: "Cruzer Blade",
		Serial: "4C530001111111111111", IsStorage: true,
	}
	out := usbAssembleHistory(
		usbLogRead{name: "测试来源"},
		usbKernelScan{Devices: []usbKernelDevice{fromLog}},
		[]usbKernelDevice{fromSysfs}, nil)

	n := 0
	for _, it := range out {
		if it.Category == "USB设备接入" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("同一块盘应只上报 1 条，得到 %d 条:\n%s", n, usbTestDump(out))
	}
}

// TestUSBAssembleSysfsRecordDoesNotClaimOneConnect sysfs 记录不能声称「仅接入过 1 次」。
//
// 那条记录压根不来自日志的接入行，次数无从统计。写「1 次」是凭空编造——那块盘
// 可能插过四十次，只是日志已被轮转掉。
func TestUSBAssembleSysfsRecordDoesNotClaimOneConnect(t *testing.T) {
	out := usbAssembleHistory(
		usbLogRead{name: "测试来源"},
		usbKernelScan{},
		[]usbKernelDevice{{VID: "0781", PID: "5567", Vendor: "SanDisk", Product: "Cruzer Blade", Serial: "S1", IsStorage: true}},
		nil)

	var dev *model.EventLogItem
	for i := range out {
		if out[i].Category == "USB设备接入" {
			dev = &out[i]
		}
	}
	if dev == nil {
		t.Fatalf("/sys 里当前插着的存储设备必须上报:\n%s", usbTestDump(out))
	}
	if dev.Time != "" {
		t.Errorf("sysfs 记录没有接入时刻，Time 必须为空，得到 %q", dev.Time)
	}
	if hasReasonContaining(dev.RiskReasons, "仅接入过 1 次") {
		t.Error("sysfs 记录不来自日志接入行，不能声称只插过 1 次")
	}
	if !hasReasonContaining(dev.RiskReasons, "接入次数未知") {
		t.Errorf("次数无从统计时必须说出来，理由为:\n%s", strings.Join(dev.RiskReasons, "\n"))
	}
	if !hasReasonContaining(dev.RiskReasons, "取自 /sys") {
		t.Errorf("必须写明这条记录的来路，理由为:\n%s", strings.Join(dev.RiskReasons, "\n"))
	}
}

// TestUSBAssembleAlwaysDeclaresScope 一条命中都没有时，采集范围声明照样要给。
//
// 这个维度最容易被误读的不是某条记录，而是它的空。Windows 的 USBSTOR 是持久注册表项，
// 「查不到」接近于「没插过」；Linux 只有会轮转、会被清掉的内核日志，「查不到」什么都
// 不能说明。不写在报告里，同一份模板下两个平台的空结果长得一模一样。
func TestUSBAssembleAlwaysDeclaresScope(t *testing.T) {
	out := usbAssembleHistory(usbLogRead{name: "无可用数据源"}, usbKernelScan{}, nil, nil)
	if len(out) == 0 {
		t.Fatal("什么都没采到时也必须留下声明，否则空结果会被读成「没插过盘」")
	}
	var scope *model.EventLogItem
	for i := range out {
		if out[i].Category == "USB采集范围" {
			scope = &out[i]
		}
	}
	if scope == nil {
		t.Fatalf("缺少采集范围声明:\n%s", usbTestDump(out))
	}
	for _, want := range []string{"数据源：无可用数据源", "不等于", "Windows"} {
		if !hasReasonContaining(scope.RiskReasons, want) {
			t.Errorf("采集范围声明里缺少 %q，理由为:\n%s", want, strings.Join(scope.RiskReasons, "\n"))
		}
	}
}

// TestUSBAssembleDeniedSaysNotCollected 读不到时必须说「未采集」而不是让结果静默变空。
func TestUSBAssembleDeniedSaysNotCollected(t *testing.T) {
	src := usbLogRead{
		name:   "无可用数据源",
		denied: []string{"journalctl -k（需 root）", "/var/log/kern.log（属主 syslog:adm）"},
	}
	out := usbAssembleHistory(src, usbKernelScan{}, nil, nil)

	var denied *model.EventLogItem
	for i := range out {
		if out[i].Category == "USB采集受限" {
			denied = &out[i]
		}
	}
	if denied == nil {
		t.Fatalf("有来源读不到却没有受限声明:\n%s", usbTestDump(out))
	}
	if denied.RiskScore <= 0 {
		t.Error("受限声明必须带分数，0 分的条目在报告里会被排到看不见的地方")
	}
	if !hasReasonContaining(denied.RiskReasons, "「未采集」而非「无接入」") {
		t.Errorf("必须点明这是「未采集」，理由为:\n%s", strings.Join(denied.RiskReasons, "\n"))
	}
	if !hasReasonContaining(denied.RiskReasons, "sudo") {
		t.Errorf("必须给出拿到完整结果的办法，理由为:\n%s", strings.Join(denied.RiskReasons, "\n"))
	}
}

// TestUSBAssembleDeniedListMatchesItsOwnCount 受限声明里的数字必须和它自己列出的清单对得上。
//
// 实机降权跑出来的原话是「有 6 个 USB 日志来源无法读取（……只列了 5 个……）」——旧实现
// 直接 show[:5]，没列出的那个恰好是排在最后的 /var/log/kern.log，也就是当前正在写入、
// 六个里最要紧的那份。一句自相矛盾的话会让读的人先去怀疑自己数错了，而不是去补 sudo。
func TestUSBAssembleDeniedListMatchesItsOwnCount(t *testing.T) {
	for _, n := range []int{6, 12} {
		denied := make([]string, 0, n)
		for i := 0; i < n; i++ {
			denied = append(denied, "来源"+shared.Itoa(i)+"号")
		}
		out := usbAssembleHistory(usbLogRead{name: "无可用数据源", denied: denied}, usbKernelScan{}, nil, nil)

		var text string
		for _, it := range out {
			if it.Category == "USB采集受限" {
				text = strings.Join(it.RiskReasons, "\n")
			}
		}
		if text == "" {
			t.Fatalf("%d 个来源读不到却没有受限声明:\n%s", n, usbTestDump(out))
		}
		shown := 0
		for _, d := range denied {
			if strings.Contains(text, d) {
				shown++
			}
		}
		// 要么全列出来，要么标明省略了——不能报一个数字然后悄悄少列几个。
		if shown < n && !strings.Contains(text, "等 "+shared.Itoa(n)+" 个") {
			t.Errorf("声称 %d 个来源却只列了 %d 个，且未标明省略:\n%s", n, shown, text)
		}
	}
}

// TestUSBJournalRestrictedRecognizesJournaldHint 非 root 的 journalctl 退出码是 0，
// 只在 stderr 留一句提示——必须认出来。
//
// 这条也是实机跑出来的：旧实现只看退出码，于是把那次执行当成一次干净的成功，把 journalctl
// 记进数据源，采集范围声明里就出现了「数据源：journalctl -k + N 个日志文件」这句假话，
// 而 journald 那半边其实一个字节都没读到。用例里的原文逐字取自本机 su 到普通用户跑出来的
// 输出，不是照着文档编的措辞。
func TestUSBJournalRestrictedRecognizesJournaldHint(t *testing.T) {
	cases := []struct {
		name   string
		stderr string
		want   bool
	}{
		{"本机实测原话", "Hint: You are currently not seeing messages from other users and the system.\n" +
			"      Users in groups 'adm', 'systemd-journal' can see all messages.\n" +
			"      Pass -q to turn off this notice.", true},
		{"只剩后半句", "Users in groups 'adm', 'systemd-journal' can see all messages.", true},
		{"干净的成功没有 stderr", "", false},
		// 误报方向：一次正常执行不该被说成权限受限，那既让人白跑一趟 sudo，
		// 也会稀释这条声明本身的可信度。
		{"无关的告警不算受限", "journalctl: Failed to add filter for units: Operation not supported", false},
		{"空结果不算受限", "-- No entries --", false},
	}
	for _, c := range cases {
		if got := usbJournalRestricted(c.stderr); got != c.want {
			t.Errorf("%s: 应为 %v，得到 %v（stderr=%q）", c.name, c.want, got, c.stderr)
		}
	}
}

// TestUSBApplyJournalResultThreeOutcomes journalctl 的三种结局各自该落到哪。
//
// 「退出码 0 但被 journald 按权限过滤」那一条是实机跑出来的漏洞：它同时满足 ran 与
// restricted，旧实现只判 ran，于是把 journalctl 记成数据源，采集范围声明里出现
// 「数据源：journalctl -k + N 个日志文件」——而它一个字节都没读到。
func TestUSBApplyJournalResultThreeOutcomes(t *testing.T) {
	t.Run("退出码0但被权限过滤：不算数据源，进受限清单", func(t *testing.T) {
		var r usbLogRead
		usbApplyJournalResult(&r, usbJournalResult{ran: true, restricted: true})
		if r.name != "" {
			t.Errorf("journald 一条内核消息都没给，却被记成数据源 %q", r.name)
		}
		if len(r.denied) != 1 || !strings.Contains(r.denied[0], "journalctl") {
			t.Errorf("受限清单里应有 journalctl，实际为 %v", r.denied)
		}
	})
	t.Run("跑通了：算数据源，哪怕一条 USB 行都没有", func(t *testing.T) {
		var r usbLogRead
		usbApplyJournalResult(&r, usbJournalResult{ran: true})
		if r.name != "journalctl -k" {
			t.Errorf("跑通了却没记成数据源，name=%q", r.name)
		}
		if len(r.denied) != 0 {
			t.Errorf("跑通了不该进受限清单，实际为 %v", r.denied)
		}
	})
	t.Run("退出码非0且是权限问题：进受限清单", func(t *testing.T) {
		var r usbLogRead
		usbApplyJournalResult(&r, usbJournalResult{err: &usbCmdError{cmd: "journalctl",
			stderr: "No journal files were opened due to insufficient permissions."}})
		if len(r.denied) != 1 {
			t.Errorf("权限不足应进受限清单，实际为 %v", r.denied)
		}
	})
	t.Run("这台机器没装 journalctl：什么都不说", func(t *testing.T) {
		// 不是缺陷也不是受限，是这台机器本来就没有 journald。报一条「读不到」
		// 会让人以为该去补权限，而实际上补了也没有。
		var r usbLogRead
		usbApplyJournalResult(&r, usbJournalResult{err: &usbCmdError{cmd: "journalctl",
			stderr: "exec: \"journalctl\": executable file not found in $PATH"}})
		if r.name != "" || len(r.denied) != 0 {
			t.Errorf("命令不存在不该产生任何声明，name=%q denied=%v", r.name, r.denied)
		}
	})
}

// TestUSBAssembleUASBlindSpotIsDeclared UAS 盲区必须显式声明。
//
// 一块插进来拷走几十 GB 的移动固态硬盘会在这个维度里完全消失——它恰恰是外带
// 大量数据最好用的介质。悄悄漏掉是这份报告最不该犯的错。
func TestUSBAssembleUASBlindSpotIsDeclared(t *testing.T) {
	out := usbAssembleHistory(usbLogRead{name: "测试来源"}, usbKernelScan{UASSeen: true}, nil, nil)
	var uas *model.EventLogItem
	for i := range out {
		if out[i].Category == "USB采集盲区" {
			uas = &out[i]
		}
	}
	if uas == nil {
		t.Fatalf("见到 UAS 绑定记录却没有盲区声明:\n%s", usbTestDump(out))
	}
	if !hasReasonContaining(uas.RiskReasons, "scsi hostN") {
		t.Errorf("必须给出人工核对的办法，理由为:\n%s", strings.Join(uas.RiskReasons, "\n"))
	}
}

// TestUSBAssembleTimelessItemsSortLast 没有时刻的条目排在最后。
//
// 混在时间序列中间会让人以为读到了一个真实的时间点。
func TestUSBAssembleTimelessItemsSortLast(t *testing.T) {
	early := time.Date(2026, 8, 1, 9, 0, 0, 0, time.Local)
	late := time.Date(2026, 8, 26, 9, 0, 0, 0, time.Local)
	scan := usbKernelScan{Devices: []usbKernelDevice{
		{VID: "0781", PID: "5567", Serial: "A", IsStorage: true, LastConnect: early, FirstConnect: early, Connects: 1},
		{VID: "0951", PID: "1666", Serial: "B", IsStorage: true, LastConnect: late, FirstConnect: late, Connects: 1},
	}}
	out := usbAssembleHistory(usbLogRead{name: "测试来源"}, scan,
		[]usbKernelDevice{{VID: "090c", PID: "1000", Serial: "C", IsStorage: true}}, nil)

	seenEmpty := false
	for _, it := range out {
		if it.Time == "" {
			seenEmpty = true
			continue
		}
		if seenEmpty {
			t.Fatalf("带时刻的条目 %q 排在了无时刻条目之后:\n%s", it.Time, usbTestDump(out))
		}
	}
	if !seenEmpty {
		t.Fatal("测试数据里没有无时刻条目，这条测试什么都没验")
	}
	if out[0].Time == "" || !strings.Contains(out[0].Time, "2026-08-26") {
		t.Errorf("有时刻的条目应按时间倒序，首条为 %q", out[0].Time)
	}
}

// TestIsPermissionish 区分「读不到」与「没有」，这是整个声明机制的地基。
//
// 漏判的后果是把权限不足当成「这台机器没有这个来源」，于是声明缺失、结果悄悄变空。
func TestIsPermissionish(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"EACCES", os.ErrPermission, true},
		{"journalctl 非 root 的原话", &usbCmdError{cmd: "journalctl",
			stderr: "No journal files were opened due to insufficient permissions."}, true},
		{"cat 的原话", &usbCmdError{cmd: "cat",
			stderr: "cat: /var/log/kern.log: Permission denied"}, true},
		{"dmesg 受限", &usbCmdError{cmd: "dmesg",
			stderr: "dmesg: read kernel buffer failed: Operation not permitted"}, true},
		{"命令不存在不是权限问题", &usbCmdError{cmd: "journalctl",
			stderr: "exec: \"journalctl\": executable file not found in $PATH"}, false},
		{"文件不存在不是权限问题", os.ErrNotExist, false},
	}
	for _, c := range cases {
		if got := isPermissionish(c.err); got != c.want {
			t.Errorf("%s: 应为 %v，得到 %v", c.name, c.want, got)
		}
	}
}

// TestBootTimeFromUptime 开机时刻必须落在过去且不荒谬。
//
// 拿不到时返回零值而不是当前时刻：dmesg 的相对秒数加上一个编造的基准，
// 会产出一批看起来精确、实际虚构的接入时刻。
func TestBootTimeFromUptime(t *testing.T) {
	got := bootTimeFromUptime()
	if got.IsZero() {
		t.Skip("/proc/uptime 不可读，跳过")
	}
	now := time.Now()
	if got.After(now) {
		t.Errorf("开机时刻 %v 在未来", got)
	}
	if now.Sub(got) > 10*365*24*time.Hour {
		t.Errorf("开机时刻 %v 距今超过十年，明显算错了", got)
	}
}

// usbTestShrinkBytes 临时把单文件字节上限调小，返回还原函数。
func usbTestShrinkBytes(t *testing.T, n int64) func() {
	t.Helper()
	old := usbLogMaxBytes
	usbLogMaxBytes = n
	return func() { usbLogMaxBytes = old }
}

// usbTestShrinkGz 临时把 gz 解压上限调小，返回还原函数。
func usbTestShrinkGz(t *testing.T, n int64) func() {
	t.Helper()
	old := usbGzMaxBytes
	usbGzMaxBytes = n
	return func() { usbGzMaxBytes = old }
}

// usbTestDump 把结果摊平成可读文本，失败时贴出来比只报数字有用得多。
func usbTestDump(items []model.EventLogItem) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString("  [" + it.Time + "] " + it.Category + " | " + it.Detail + " | " + shared.Itoa(it.RiskScore) + "分\n")
		for _, r := range it.RiskReasons {
			b.WriteString("      - " + r + "\n")
		}
	}
	return b.String()
}

func TestUSBLogFileSource(t *testing.T) {
	const messages = "/var/log/messages"
	for _, tt := range []struct {
		name    string
		err     error
		limited bool
		count   int
		state   model.SourceState
	}{
		{"read", nil, false, 2, model.SourceRead},
		{"empty", nil, false, 0, model.SourceRead},
		{"limited", nil, true, 2, model.SourceHitLimit},
		{"denied", os.ErrPermission, false, 0, model.SourceNoPermission},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := model.NewSourceTracker()
			var r usbLogRead
			usbRecordLogFile(&r, tr.Scope(model.DimLogAudit, shared.PartSysLog), messages, tt.count, tt.limited, tt.err)
			dbAssertState(t, tr.List(), messages, tt.state)
			if tt.err != nil && (len(r.denied) != 1 || !strings.Contains(r.denied[0], messages) || strings.Contains(r.denied[0], "syslog:adm")) {
				t.Fatalf("unexpected permission detail: %v", r.denied)
			}
		})
	}
}

func dbAssertState(t *testing.T, statuses []model.SourceStatus, name string, state model.SourceState) {
	t.Helper()
	n := 0
	for _, s := range statuses {
		if s.Source == name {
			if s.Status != state {
				t.Errorf("source %q: got %q, want %q", name, s.Status, state)
			}
			n++
		}
	}
	if n != 1 {
		t.Errorf("source %q: got %d status records, want 1", name, n)
	}
}
