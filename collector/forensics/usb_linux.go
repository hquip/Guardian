//go:build linux

package forensics

import (
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectUSBHistoryLinux Linux USB 接入历史：哪块盘在什么时候插过这台机器。
//
// 与 Windows 侧 CollectUSBHistory 对称，取证目的一样（数据外带、内网摆渡），
// 但**证据强度差一个量级**，这个差别必须一路带到报告里，见 usbLogWindowNotice：
//
// Windows 的 USBSTOR 注册表项是持久的，拔掉设备不消失、重装驱动仍保留。Linux 没有
// 任何对应的持久记录——接入历史只存在于内核日志里，而内核日志会轮转（logrotate 默认
// 留 4 周）、会被 journald 按容量丢弃、也能被 root 一条命令清掉。于是「查不到接入记录」
// 在 Linux 上**不等于**「没插过盘」，而在 Windows 上这个推断要强得多。
//
// 采集范围是全量，不受 -days 时间窗限制：日志能给出多少历史就报多少，本来就已经
// 被轮转削过一轮了，再按时间窗裁一刀只会让窗口更窄而使用者更不知道窄到了哪里。
//
// 返回 EventLogItem 而不是新建维度，与 Windows 侧一致：一次接入单独看意义有限，
// 要和「文件被打包」「日志被清」在同一条时间轴上对齐才构成完整叙事。
func CollectUSBHistoryLinux() []model.EventLogItem {
	src := readUSBKernelLog()
	scan := ParseUSBKernelLog(src.lines, src.refTime, bootTimeFromUptime())
	cur, curErr := usbSysfsDevices(usbSysfsRoot)
	return usbAssembleHistory(src, scan, cur, curErr)
}

// usbAssembleHistory 把日志重建结果、当前连接快照与各类局限装配成最终条目。
//
// 与读取分开，是为了让装配逻辑能被测试覆盖：读取那半边全是 /var/log 与 /sys 这种
// 真机路径，测试进不去；而「同一块盘会不会被上报两次」「无时刻的条目排在哪里」
// 「一条命中都没有时还有没有采集范围声明」这些恰恰是最容易出错、也最需要钉死的部分。
func usbAssembleHistory(src usbLogRead, scan usbKernelScan, cur []usbKernelDevice, sysfsErr error) []model.EventLogItem {
	var out []model.EventLogItem
	seen := make(map[string]bool, len(scan.Devices))
	for _, d := range scan.Devices {
		score, reasons := usbKernelVerdict(d)
		if score <= 0 {
			// root hub、键盘鼠标、网卡摄像头。仍要记进 seen：它们在 sysfs 里也会
			// 出现一遍，不记就会被下面的 sysfs 补采当成「日志里没见过」再报一次。
			seen[usbDevKey(d)] = true
			continue
		}
		seen[usbDevKey(d)] = true
		out = append(out, usbKernelEvent(d, score, reasons, src.name))
	}

	// sysfs 补采：当前还插着、但日志里看不到的设备。
	//
	// 两种情况会走到这里，都很要紧：一是日志被轮转/清掉了而设备还插着，二是走 UAS
	// 驱动的移动固态硬盘——它在日志里根本没有能关联回设备的存储标记（见 UASSeen），
	// 但 sysfs 的 bInterfaceClass 会明确告诉我们那是个存储接口。
	for _, d := range cur {
		if seen[usbDevKey(d)] {
			continue
		}
		score, reasons := usbKernelVerdict(d)
		if score <= 0 {
			continue
		}
		reasons = append(reasons, "该设备取自 /sys（当前仍连接在本机），内核日志里没有它的接入记录——"+
			"日志已被轮转或清除，也可能是走 UAS 驱动而日志无法关联；因此**没有接入时刻**，"+
			"这条记录进不了时间线")
		out = append(out, usbKernelEvent(d, score, reasons, "sysfs"))
	}

	out = append(out, usbCollectNotices(src, scan, sysfsErr)...)
	// 按时刻倒序。Time 是定宽的 "2006-01-02 15:04:05"，字符串序即时间序。
	//
	// 没有时刻的条目（sysfs 补采的设备、各类采集声明）会落到最后，因为空串小于任何
	// 非空串而这里是降序——这是必须成立的性质，不是顺带的效果：它们没有时刻可比，
	// 混在时间序列中间会让人以为读到了一个真实的时间点。
	//
	// 这里不再额外写一个 `if (a=="") != (b=="")` 的分支。写过，但它永远不改变结果，
	// 于是无法被任何测试区分——一个看起来在兜底、实际是死的分支比没有更糟：
	// 下次有人把排序改成升序，注释还在声称「无时间的排在最后」。
	// 这条性质改由 TestUSBAssembleTimelessItemsSortLast 钉住，那条测试对实现方式无所谓。
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time > out[j].Time })
	return out
}

// usbDevKey 判断「这个设备日志里已经出现过」用的键，只取 VID:PID，故意不含序列号。
//
// 比 ParseUSBKernelLog 的合并键（VID:PID:序列号）宽松，是因为两边问的问题不同：
// 那边问「这两条记录是不是同一块盘」，这里问「/sys 里这块盘要不要再补一条」。
//
// 用严格键会重复上报：日志被轮转切断时，Product/SerialNumber 那几行常常留在上一个
// 归档里而 announce 行留在这一个，重建出来的记录序列号为空；而 /sys 一定读得到序列号。
// 两个键对不上，同一块还插在机器上的盘就会出现两次——一次带接入时刻，一次写着
// 「日志里没有它的接入记录」，自相矛盾且看起来像两块盘。
//
// 代价是两块同型号同时插着的盘只补一条。可以接受：解析层本来就把无序列号的同型号
// 设备合并成一条（见 ParseUSBKernelLog 的说明），这里放宽只是与那个语义保持一致。
func usbDevKey(d usbKernelDevice) string { return d.VID + ":" + d.PID }

// usbKernelEvent 把一个设备判定结果装成事件条目。
func usbKernelEvent(d usbKernelDevice, score int, reasons []string, src string) model.EventLogItem {
	var r shared.RiskAccumulator
	r.Merge(score, reasons)
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Time:        shared.FmtLocalTime(d.LastConnect),
		Channel:     "USB",
		Category:    "USB设备接入",
		Detail:      usbKernelDetail(d) + " 来源=" + src,
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// 读取上限。是变量不是常量，只为了测试能把它们调小——超上限的行为（读尾部、丢一半、
// 声明截断）恰恰是最需要验的部分，而按真实值造一个 256MB 的测试文件不现实，
// 于是这几条分支就会永远没有测试覆盖。生产代码不改这些值。
var (
	// usbLogMaxBytes 单个日志文件的读取字节上限。
	//
	// 需要上限是因为实机上 /var/log/syslog 能长到 1.13GB（本机实测），而这个采集
	// 跑在片段超时保护之下——读满一遍会把整个维度拖到超时，结果是**一条都拿不到**。
	// 超限时从尾部读并显式声明，见 usbCollectNotices。
	usbLogMaxBytes int64 = 256 << 20

	// usbGzMaxBytes 单个 .gz 归档解压后的字节上限，防压缩炸弹。
	usbGzMaxBytes int64 = 512 << 20
)

// readUSBKernelLog 按可用性回退地取内核日志里的 USB 相关行。
//
// 优先级的依据是「时间精度」与「历史长度」，不是方便程度：
//
//  1. journalctl -k -o short-iso：带完整年份与时区的墙钟时间，且 journald 持久化时
//     能跨多次开机。最好的来源。
//  2. /var/log/kern.log*：Debian/Ubuntu 系。带 syslog 墙钟时间（无年份，靠 mtime 补）。
//  3. /var/log/messages*：RHEL/CentOS/麒麟/统信系的等价物。
//  4. /var/log/syslog*：只在上面两个都没有时才碰——它是 kern.log 的超集，
//     体积可以大两个数量级（实机 1.13GB vs 1.5MB），代价完全不成比例。
//  5. dmesg：只有本次开机的环形缓冲区，且只有相对秒数，得靠 /proc/uptime 换算。
//
// 不在第一个成功的来源就停：journalctl 只覆盖 journald 保留的部分，而轮转到磁盘上的
// kern.log 常常更长。两个都读、由解析层按设备去重，比二选一得到的历史更完整。
func readUSBKernelLog() usbLogRead {
	r := usbLogRead{refTime: time.Now()}
	src := shared.SourceFor(model.DimLogAudit, shared.PartSysLog)

	usbApplyJournalResult(&r, usbJournalLines())

	// 文件来源：按 mtime 从旧到新读，让解析层拿到的行是时序的。
	groups := [][]string{
		{"/var/log/kern.log", "/var/log/kern.log.*", "/var/log/kern.log-*"},
		{"/var/log/messages", "/var/log/messages.*", "/var/log/messages-*"},
	}
	var files []string
	for _, g := range groups {
		files = append(files, usbLogFiles(g)...)
	}
	if len(files) == 0 {
		// kern.log 与 messages 都不在（rsyslog 只写了 syslog，或该发行版如此）。
		files = usbLogFiles([]string{"/var/log/syslog", "/var/log/syslog.*"})
	}
	for _, fp := range files {
		usbReadLogFile(&r, src, fp)
	}
	if len(r.files) > 0 {
		if r.name != "" {
			r.name += " + "
		}
		r.name += shared.Itoa(len(r.files)) + " 个日志文件"
	}

	// dmesg 兜底：上面全都读不到时才用。它只有本次开机的内容，但一条都没有的报告
	// 比一条只覆盖本次开机的报告糟得多——后者至少说清了自己覆盖到哪。
	if len(r.lines) == 0 {
		if lines, err := usbDmesgLines(); err == nil {
			r.name = "dmesg（仅本次开机的内核环形缓冲区）"
			r.lines = lines
		} else if isPermissionish(err) {
			r.denied = append(r.denied, "dmesg（kernel.dmesg_restrict=1 时需 root）")
		}
	}

	r.lines, r.deduped = usbDedupLines(r.lines, r.refTime)

	if len(r.lines) > usbLogMaxLines {
		// 保留最近的：早期历史更可能已被轮转削掉一半，而近期记录更可能对应正在
		// 调查的这次事件。无论如何都要声明，见 usbCollectNotices。
		r.lines = r.lines[len(r.lines)-usbLogMaxLines:]
		r.lineCap = true
	}
	if r.name == "" {
		r.name = "无可用数据源"
	}
	return r
}

func usbReadLogFile(r *usbLogRead, src model.SourceScope, path string) {
	lines, w, trunc, capped, err := usbScanLogFile(path, r.refTime)
	usbRecordLogFile(r, src, path, len(lines), trunc || capped, err)
	if err != nil && len(lines) == 0 {
		return
	}
	if trunc {
		r.truncated = append(r.truncated, path)
	}
	r.lineCap = r.lineCap || capped
	r.files = append(r.files, path)
	r.lines = append(r.lines, lines...)
	r.window.note(w.earliest)
	r.window.note(w.latest)
}

func usbRecordLogFile(r *usbLogRead, src model.SourceScope, path string, count int, limited bool, err error) {
	switch {
	case isPermissionish(err):
		r.denied = append(r.denied, path+"（当前用户无读取权限）")
		src.NoPermission(path, err.Error())
	case err != nil:
		CollectionFileError(src, path, err)
	default:
		shared.RecordLinuxSnapshot(src, path, count, limited, false)
	}
}

// usbDedupLines 去掉被多个来源重复记录的同一行内核消息。
//
// 必须去重，否则接入次数会翻倍。journalctl 与 /var/log/kern.log 记的是同一批内核消息，
// 两个都读时同一次插拔在行流里出现两遍，解析层按设备合并后 Connects 变成 2——而这个
// 数字会原样进报告（「日志窗口内共接入 2 次」）。「插过一次」和「插过两次」在取证上
// 指向不同的解释，凭数据源重叠把它翻一倍，比不给次数更糟。
//
// 键取「墙钟秒 + 剥掉前缀的正文」：两个来源的前缀版式不同（short-iso vs syslog），
// 但剥完之后的正文逐字相同，时刻也都是秒精度。同一秒内出现两条一模一样的内核消息，
// 只可能是同一条被记了两遍——真实的两次插拔会带不同的 device number。
//
// 无时刻的行原样保留，不参与去重。dmesg 在开机时刻不可读时整批行的 At 都是零值，
// 此时按正文去重会把一块反复插拔了四十次的盘并成一次——那是反方向的、更严重的失真。
func usbDedupLines(lines []string, refTime time.Time) (out []string, dropped int) {
	seen := make(map[string]bool, len(lines))
	out = make([]string, 0, len(lines))
	for _, l := range lines {
		ln := parseKernelLogLine(l, refTime, time.Time{})
		if ln.At.IsZero() || ln.Text == "" {
			out = append(out, l)
			continue
		}
		k := strconv.FormatInt(ln.At.Unix(), 10) + "|" + ln.Text
		if seen[k] {
			dropped++
			continue
		}
		seen[k] = true
		out = append(out, l)
	}
	return out, dropped
}

// usbJournalLines 从 journald 取内核日志的 USB 相关行。
//
// 显式指定 -o short-iso 而不用默认格式：默认的 short 输出是无年份的 syslog 时间戳，
// 得靠参考时间猜年份；short-iso 自带完整年份与时区偏移，跨年那批记录不会错。
// usbApplyJournalResult 把 journalctl 的一次执行结果并进读取结果。
//
// 单独提出来是为了能测：readUSBKernelLog 会真的去跑 journalctl，测试进不去，而这三条
// 分支恰恰是出过错的地方——旧实现只有「成功」「失败」两条，把「退出码 0 但内核消息被
// 权限过滤」归进了成功，于是采集范围声明里凭空多出一个从没读到过内容的数据源。
func usbApplyJournalResult(r *usbLogRead, j usbJournalResult) {
	switch {
	case j.restricted:
		// restricted 必须排在 ran 前面：真机上这两个同时为真（退出码 0 + 一句提示），
		// 顺序反过来就又变回原来那个 bug。
		r.denied = append(r.denied, "journalctl -k（当前用户不在 systemd-journal/adm 组，"+
			"journald 只返回本用户可见的消息，内核消息一条没给）")
	case j.ran:
		// 一条 USB 行都没有也算数据源：「journald 覆盖了这段历史、里面没有 USB 记录」
		// 本身就是结论，把它从数据源里抹掉会让报告显得比实际查得少。
		r.name = "journalctl -k"
		r.lines = append(r.lines, j.lines...)
	case isPermissionish(j.err):
		// 另一种拒绝方式：退出码非 0，stderr 写「No journal files were opened due to
		// insufficient permissions.」。
		r.denied = append(r.denied, "journalctl -k（需 root 或 systemd-journal/adm 组）")
	}
}

// 拆成三个字段而不是沿用 ([]string, error)，是因为 journalctl 有第三种结局：
// 退出码 0、却一条内核消息都不给。见 usbJournalLines。
type usbJournalResult struct {
	lines      []string // USB 相关行（已预筛）
	ran        bool     // 命令跑通了；不代表有内容
	restricted bool     // journald 明说了当前用户看不到系统消息
	err        error
}

func usbJournalLines() usbJournalResult {
	out, errOut, err := usbRunCmd(45*time.Second, "journalctl", "-k", "--no-pager", "-o", "short-iso")
	r := usbJournalResult{err: err, ran: err == nil, restricted: usbJournalRestricted(errOut)}
	if err == nil {
		r.lines = usbFilterLines(strings.Split(out, "\n"))
	}
	return r
}

// usbJournalRestricted 判断 journald 是否明说了当前用户看不到系统消息。
//
// 非 root 跑 journalctl -k 有两种表现，都得认出来，否则「没查」会被当成「没事」：
//
//   - 退出码非 0，stderr 写「No journal files were opened due to insufficient
//     permissions.」——那种由 isPermissionish 认。
//   - 退出码 0，stderr 只给一句提示：「Hint: You are currently not seeing messages
//     from other users and the system. Users in groups 'adm', 'systemd-journal'
//     can see all messages.」，而内核消息一条不给。本机实测就是这一种。
//
// 第二种更危险，因为它伪装成成功。旧实现据此把 journalctl 记成数据源，采集范围声明里
// 白纸黑字写着「数据源：journalctl -k + N 个日志文件」——而 journald 那半边其实一个
// 字节都没读到。在一台 kern.log 恰好可读（用户在 adm 组）的机器上，结果不空、声明也
// 不空，这句假话就会一直挂着，没人有理由去核对。
//
// 匹配 journald 的提示原文，不做模糊猜测：宁可漏判一种没见过的措辞，也不能把一次正常的
// 空结果误报成权限受限——那既让人白跑一趟 sudo，也会稀释这条声明本身的可信度。
func usbJournalRestricted(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "not seeing messages from other users") ||
		strings.Contains(s, "can see all messages")
}

// usbDmesgLines 从内核环形缓冲区取 USB 相关行。
func usbDmesgLines() ([]string, error) {
	out, _, err := usbRunCmd(20*time.Second, "dmesg")
	if err != nil {
		return nil, err
	}
	return usbFilterLines(strings.Split(out, "\n")), nil
}

// usbRunCmd 执行命令并返回 stdout。
//
// 不复用 forensics_compat_linux.go 的 runCmd：那个把错误吞成空串，而这里必须区分
// 「命令不存在」（这台机器没有 systemd，正常）与「权限不足」（读不到，必须声明）。
// 两者都返回空串的话，一台非 root 跑的机器和一台无 systemd 的机器在报告里长得一样。
//
// 成功时也把 stderr 交出去，不是顺手：journalctl 会在退出码 0 的情况下用 stderr 说
// 「你看不到系统消息」，只看退出码就会把那次执行当成一次干净的成功。见 usbJournalRestricted。
func usbRunCmd(timeout time.Duration, name string, args ...string) (stdout, stderr string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	out, err := cmd.Output()
	stderr = strings.TrimSpace(errBuf.String())
	if err != nil {
		// journalctl 权限不足时退出码非 0，权限信息只在 stderr 里
		// （「No journal files were opened due to insufficient permissions.」）。
		// 把它并进错误，让 isPermissionish 能认出来。
		if stderr != "" {
			return "", stderr, &usbCmdError{cmd: name, stderr: stderr, err: err}
		}
		return "", "", err
	}
	return string(out), stderr, nil
}

// usbCmdError 带 stderr 的命令错误。
type usbCmdError struct {
	cmd    string
	stderr string
	err    error
}

func (e *usbCmdError) Error() string { return e.cmd + ": " + e.stderr }
func (e *usbCmdError) Unwrap() error { return e.err }

// isPermissionish 判断错误是否属于「读不到」而非「没有」。
//
// 这个区分是整个声明机制的地基：os.IsPermission 认得 EACCES，但 journalctl 是靠
// 退出码 + stderr 文字表达权限不足的，errors.Is 抓不到。漏判的后果是把「权限不足」
// 当成「这台机器没有这个来源」，于是声明缺失、结果悄悄变空。
func isPermissionish(err error) bool {
	if err == nil {
		return false
	}
	if os.IsPermission(err) {
		return true
	}
	var ce *usbCmdError
	if asUSBCmdError(err, &ce) {
		s := strings.ToLower(ce.stderr)
		for _, k := range []string{"insufficient permission", "permission denied", "operation not permitted", "not permitted", "must be root"} {
			if strings.Contains(s, k) {
				return true
			}
		}
	}
	return false
}

// asUSBCmdError 是 errors.As 的窄化版本，避免为一处类型断言引入 errors 依赖。
func asUSBCmdError(err error, target **usbCmdError) bool {
	if ce, ok := err.(*usbCmdError); ok {
		*target = ce
		return true
	}
	return false
}

// usbLogFiles 展开日志路径通配并按 mtime 从旧到新排序。
//
// 时序很要紧：解析层按「日志出现顺序」重建插拔会话，把新文件排在旧文件前面会让
// 同一块盘的接入次序颠倒，进而把首次接入算成末次。
func usbLogFiles(pats []string) []string {
	type ent struct {
		path string
		mod  time.Time
	}
	var es []ent
	seen := map[string]bool{}
	for _, p := range pats {
		ms, _ := filepath.Glob(p)
		for _, m := range ms {
			if seen[m] {
				continue
			}
			fi, err := os.Stat(m)
			if err != nil || fi.IsDir() || fi.Size() == 0 {
				continue
			}
			seen[m] = true
			es = append(es, ent{path: m, mod: fi.ModTime()})
		}
	}
	sort.Slice(es, func(i, j int) bool {
		if !es[i].mod.Equal(es[j].mod) {
			return es[i].mod.Before(es[j].mod)
		}
		return es[i].path < es[j].path
	})
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.path)
	}
	return out
}

// usbScanLogFile 流式扫一个日志文件，只留 USB 相关行，同时记下**实际读到的**时间窗。
//
// 流式而不是整文件读进内存：这些文件的大小跨了三个数量级（实机上 kern.log 1.5MB、
// syslog 1.13GB）。而 USB 相关行在其中占比极低，先过滤再交给解析层，内存占用
// 与文件大小基本无关。
//
// 时间窗必须在这一遍里顺手算出来，不能事后另开文件读头部。文件头给的是这个文件
// 最早的记录，而超上限时读的是尾部——拿文件头的时刻去声明「本次能看到的最早记录」
// 会得到一个从未被读过的时刻。那比不给声明更糟：它是一句具体的、可信的假话，
// 使用者会照它去判断结论的适用范围。
func usbScanLogFile(fp string, ref time.Time) (lines []string, win usbLogWindow, truncated, capped bool, err error) {
	f, err := os.Open(fp)
	if err != nil {
		return nil, win, false, false, err
	}
	defer f.Close()

	var mtime time.Time
	var rd io.Reader = f
	gz := strings.HasSuffix(strings.ToLower(fp), ".gz")
	if gz {
		zr, zerr := gzip.NewReader(f)
		if zerr != nil {
			return nil, win, false, false, zerr
		}
		defer zr.Close()
		// 压缩归档没法 Seek 到尾部，只能从头解压。限量是防压缩炸弹，
		// 不是防大文件——轮转归档本身都不大（实机最大 96KB）。
		// 多读一个字节：读满 usbGzMaxBytes+1 才能区分「正好这么大」与「被截断了」。
		rd = io.LimitReader(zr, usbGzMaxBytes+1)
	} else if fi, serr := f.Stat(); serr == nil && fi.Size() > usbLogMaxBytes {
		// 从尾部读。丢掉的是最早的历史，这件事必须声明——一份「未发现 USB 接入」
		// 的报告，如果实际上只看了最后 256MB，那个结论的适用范围完全不同。
		if _, serr := f.Seek(fi.Size()-usbLogMaxBytes, io.SeekStart); serr == nil {
			truncated = true
		}
	}
	if fi, serr := os.Stat(fp); serr == nil {
		// mtime 作为 latest 与补年份的参考：追加写的日志里它就是最后一行的时刻。
		mtime = fi.ModTime()
		ref = mtime
	}

	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if truncated && sc.Scan() {
		_ = sc.Text() // Seek 落在行中间，第一行是残行，丢掉
	}
	var read int64
	var earliest time.Time
	for sc.Scan() {
		l := sc.Text()
		read += int64(len(l)) + 1
		// 时间窗看全部行而不只是 USB 行：使用者问的是「这份日志覆盖到哪」，不是
		// 「这份日志里最早的 USB 事件在哪」——后者在一台没插过盘的机器上是空的，
		// 正好在最需要说明覆盖范围的时候什么都说不出来。
		//
		// 必须单独用 earliest 记，不能直接 win.note：win 里已经放了 mtime，
		// earliest 早就非零了，判空会永远为假——那样声明出去的「最早记录」
		// 其实是文件最后一次写入的时刻，是一句具体的、可信的假话。
		if earliest.IsZero() {
			earliest = parseKernelLogLine(l, ref, time.Time{}).At
		}
		if !usbLineRelevant(l) {
			continue
		}
		if len(lines) >= usbLogMaxLines {
			// 丢掉最早的一半继续读，而不是就此收手：早期记录更可能已被轮转削过，
			// 近期记录更可能对应正在调查的这次事件。丢弃由调用方声明。
			lines = append(lines[:0], lines[usbLogMaxLines/2:]...)
			capped = true
		}
		lines = append(lines, l)
	}
	if gz && read > usbGzMaxBytes {
		// 解压后超过上限，尾部被 LimitReader 砍掉了。砍掉的是**较新**的记录
		// （gz 只能从头读），与非压缩文件的截断方向相反，更要声明。
		truncated = true
	}
	win.note(earliest)
	win.note(mtime)
	return lines, win, truncated, capped, sc.Err()
}

// usbFilterLines 过滤出 USB 相关行，用于 journalctl / dmesg 这类已在内存里的输出。
func usbFilterLines(src []string) []string {
	out := make([]string, 0, 64)
	for _, l := range src {
		if usbLineRelevant(l) {
			out = append(out, l)
		}
	}
	return out
}

// usbLineRelevant 廉价预筛：这行有没有可能是 USB 相关消息。
//
// 必须廉价——1.13GB 的 syslog 有上千万行，每行跑一遍完整解析是不可接受的。
// 宁可放过一些无关行（解析层会丢掉它们），也不能漏掉相关行：漏掉的表现是
// 设备静默消失，而多放过的表现只是多花一点 CPU。
func usbLineRelevant(l string) bool {
	if strings.Contains(l, "usb") || strings.Contains(l, "USB") {
		return true
	}
	// UAS 存储绑定行不含 "usb"：scsi host2: uas
	return strings.Contains(l, ": uas") || strings.Contains(l, "hid-generic")
}

// bootTimeFromUptime 由 /proc/uptime 算出本次开机时刻。
//
// 只有 dmesg 那条来源需要它：dmesg 的 [秒数] 是相对开机时刻的偏移。拿不到时返回
// 零值，解析层会让那批记录没有时刻——比把「开机后 123 秒」当成 1970 年的时刻报出去好，
// 后者会让整批记录排到时间线最前面，并且非工作时段判定拿到 1970 年的小时数。
func bootTimeFromUptime() time.Time {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return time.Time{}
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil || secs < 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(secs * float64(time.Second)))
}

// usbSysfsDevices 读 /sys 里当前连接的 USB 设备。
//
// 补的是日志覆盖不到的两个洞：一是日志被轮转/清除而设备还插着，二是走 UAS 驱动的
// 存储设备——它在日志里没有能关联回设备的存储标记（见 usbKernelScan.UASSeen），
// 但 sysfs 的 bInterfaceClass 会直说那是存储接口，UAS 与 usb-storage 在这一层没有区别。
//
// 代价是没有时间：sysfs 只描述「现在」，不记录何时插入。所以调用方必须在理由里
// 写明这些记录没有接入时刻，否则空的时间列会被读成「刚刚接入」。
//
// root 由调用方传入（生产代码固定传 usbSysfsRoot）：sysfs 是内核虚拟文件系统，
// 测试没法在真机上造出一块假 U 盘，只能用临时目录摆出同样的目录结构来验。
func usbSysfsDevices(root string) ([]usbKernelDevice, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	// 先按设备名归拢接口目录：1-4:1.0 是设备 1-4 的接口。
	ifaces := map[string][]string{}
	var devs []string
	for _, e := range ents {
		n := e.Name()
		if i := strings.IndexByte(n, ':'); i > 0 {
			ifaces[n[:i]] = append(ifaces[n[:i]], n)
			continue
		}
		devs = append(devs, n)
	}
	sort.Strings(devs)

	out := make([]usbKernelDevice, 0, len(devs))
	for _, name := range devs {
		dir := filepath.Join(root, name)
		vid := sysfsAttr(dir, "idVendor")
		pid := sysfsAttr(dir, "idProduct")
		if vid == "" || pid == "" {
			continue // 不是 USB 设备目录
		}
		d := usbKernelDevice{
			VID: strings.ToLower(vid), PID: strings.ToLower(pid),
			Vendor:  sysfsAttr(dir, "manufacturer"),
			Product: sysfsAttr(dir, "product"),
			Serial:  sysfsAttr(dir, "serial"),
		}
		for _, in := range ifaces[name] {
			switch sysfsAttr(filepath.Join(root, in), "bInterfaceClass") {
			case usbClassMassStorage:
				d.IsStorage = true
			case usbClassHID:
				d.IsHID = true
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// USB 接口类代码（USB-IF 定义，与内核 bInterfaceClass 一致）。
const (
	usbClassHID         = "03"
	usbClassMassStorage = "08"
)

// sysfsAttr 读一个 sysfs 属性文件，去掉尾部换行。
func sysfsAttr(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
