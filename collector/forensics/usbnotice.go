package forensics

import (
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// USB 采集局限声明的装配。不带平台标签，双平台共用 usbNoticeDetail，且声明正文本身
// 能在任意开发机上验证。
//
// 从 usb_linux.go 挪出来的理由不是分层洁癖：这些声明是纯函数（输入是一个已经读完的
// usbLogRead，没有任何 /var/log 或 /sys 访问），而它们又恰恰是这个维度里最需要逐字
// 核对的部分——「有 6 个来源读不到」后面到底列没列出第 6 个、「本维度为空不等于没插过」
// 这句有没有真的写进导出的那一列。留在 linux 标签下，这些断言只能靠交叉编译一个测试
// 二进制丢进 WSL 才能跑一遍，代价高到实际上没人会在改完之后跑。

const usbSysfsRoot = "/sys/bus/usb/devices"

// usbLogMaxLines 传给解析器的 USB 相关行上限。
//
// 按「USB 相关行」计而不是总行数：一台正常机器一次开机产出几十行，几年下来也就上万行。
// 这个数是防异常（有设备在反复插拔抖动，日志里刷出几百万行）。
//
// 是变量不是常量，只为了测试能把它调小——超上限的行为（丢一半、声明截断）恰恰是最需要
// 验的部分，而按真实值造一个几十万行的测试文件不现实。生产代码不改这个值。
var usbLogMaxLines = 200000

// usbLogRead 一次日志读取的结果与它的全部局限。
//
// 把局限和数据放在同一个结构体里传，是为了让「产出条目」和「声明缺了什么」用的是
// 同一份事实。分开传的话，某个提前 return 的分支会带着数据走掉而把声明落下——
// 而落下的正好是「这次什么都没读到」这种最需要说的情况。
type usbLogRead struct {
	name  string   // 数据源描述，进 Detail 供人核对
	lines []string // 已过滤出的 USB 相关行
	files []string // 实际读到的文件（journalctl 时为空）

	refTime time.Time // 给无年份 syslog 时间戳补年份用，取日志的 mtime
	window  usbLogWindow

	truncated []string // 因超上限只读了部分内容的文件
	denied    []string // 因权限读不到的来源
	lineCap   bool     // USB 相关行数触顶
	deduped   int      // 被多个来源重复记录而去掉的行数，见 usbDedupLines
}

// usbLogWindow 日志能覆盖到的时间范围。
//
// 这是 Linux 侧最重要的一条元信息：使用者需要知道「没有记录」这个结论只在这个窗口内
// 成立。不给窗口的话，一份「未发现 USB 接入」的报告会被当成「这台机器没插过盘」，
// 而真相可能是日志上周才轮转过。
type usbLogWindow struct {
	earliest time.Time
	latest   time.Time
}

func (w *usbLogWindow) note(t time.Time) {
	if t.IsZero() {
		return
	}
	if w.earliest.IsZero() || t.Before(w.earliest) {
		w.earliest = t
	}
	if t.After(w.latest) {
		w.latest = t
	}
}

// usbNoticePrefix 声明条目的正文前缀。
//
// 这几条记录会和真实的接入事件排在同一张表里，而它们没有发生时刻、风险分也是人为给的。
// 不标出来的话，一条「USB 采集受限」在按风险排序的清单里长得就像一次可疑接入。
const usbNoticePrefix = "(本条为采集声明，非事件) "

// usbNoticeDetail 把一条声明的正文装成可直接读、且能安全进 TSV 的一行。
//
// 两件事，都不是可选的：
//
//   - 加前缀，见 usbNoticePrefix。
//   - 把制表符与换行折成空格。-table eventlogs 导出的是 tab 分隔的五列
//     （time/channel/risk/category/detail），而这些正文里嵌着文件路径和系统错误串——
//     路径来自 filepath.Glob 的展开结果，错误串来自内核和 syscall，两样都不是本工具
//     能控制的内容。混进一个 tab，下游 awk 的列就整体错位，而错位后的输出仍是一张
//     格式完好的表：字段串到隔壁列去了，没有任何地方会报错。
func usbNoticeDetail(text string) string {
	s := strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(text)
	// 折叠连续空格：上一步把换行换成空格后常常连出好几个，读起来像排版错误。
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	return usbNoticePrefix + strings.TrimSpace(s)
}

// usbCollectNotices 本次采集的全部局限声明。
//
// 这些声明不是补充说明，是这个维度的结论本身。一份「未发现 USB 接入」的报告，在
// 「以 root 读了三年日志」和「非 root 一个来源都读不到」两种情况下含义完全相反，
// 而不给声明的话它们在报告里长得一模一样——那就是把「没查」当成了「没事」。
//
// 每条声明的实质内容同时写进 Detail 与 RiskReasons，是重复但必须的：控制台与 HTML
// 报告读 RiskReasons，而 -table eventlogs 导出的 TSV 只有 detail 那一列。只写进
// RiskReasons 的话，走 TSV 那条路的人拿到的是「部分内核日志来源读取失败」这样一句
// 概括——它读起来像个无关紧要的提示，而它真正的意思是这个维度的阴性结论作废。
func usbCollectNotices(src usbLogRead, scan usbKernelScan, sysfsErr error) []model.EventLogItem {
	var out []model.EventLogItem

	if len(src.denied) > 0 {
		// 超出部分必须标出来。原来是直接 show[:5]：实机降权跑出来「有 6 个来源无法读取」
		// 后面只列了 5 个，而没列出的那个恰好是排在最后的 /var/log/kern.log——当前正在
		// 写入的那份，六个里最要紧的一个。数字和清单对不上，读的人只会以为自己数错了。
		show := src.denied
		more := ""
		if len(show) > 8 {
			more = " 等 " + shared.Itoa(len(src.denied)) + " 个"
			show = show[:8]
		}
		srcList := strings.Join(show, "；") + more
		var r shared.RiskAccumulator
		r.Add(35, "有 "+shared.Itoa(len(src.denied))+" 个 USB 日志来源无法读取（"+srcList+
			"），这些来源的接入记录本次未采集")
		r.Add(0, "该结果为「未采集」而非「无接入」，不能作为「未插过外接存储」的依据")
		r.Add(0, "内核日志的属主模式通常是 syslog:adm 0640，journald 需 systemd-journal 组；"+
			"用 sudo 重跑本工具即可拿到完整结果")
		out = append(out, usbNotice("USB采集受限",
			"有 "+shared.Itoa(len(src.denied))+" 个 USB 日志来源因权限无法读取（"+srcList+
				"），这些来源的接入记录本次未采集；该结果为「未采集」而非「无接入」，"+
				"不能作为「未插过外接存储」的依据，用 sudo 重跑本工具可拿到完整结果", r))
	}

	if len(src.truncated) > 0 {
		fileList := strings.Join(src.truncated, "、")
		var r shared.RiskAccumulator
		r.Add(20, "有 "+shared.Itoa(len(src.truncated))+" 个日志文件超出单文件读取上限（"+
			fileList+"），只读了其中一段，其余记录未采集")
		r.Add(0, "未压缩文件读的是尾部（丢掉更早的记录），.gz 归档只能从头解压、"+
			"读的是开头（丢掉更晚的记录）")
		r.Add(0, "读满会让这个维度整体超时而一条都拿不到，所以选择读一段并在此声明；"+
			"需要完整历史可直接 grep 该文件的 usb 行")
		out = append(out, usbNotice("USB日志截断",
			"有 "+shared.Itoa(len(src.truncated))+" 个日志文件超出单文件读取上限（"+fileList+
				"），只读了其中一段：未压缩文件读的是尾部（丢掉更早的记录）、.gz 归档读的是"+
				"开头（丢掉更晚的记录）；该文件里其余的接入记录本次未采集，可直接 grep 它的 usb 行补齐", r))
	}
	if src.lineCap {
		var r shared.RiskAccumulator
		r.Add(20, "USB 相关日志行超过 "+shared.Itoa(usbLogMaxLines)+" 行上限，只保留了最近的部分")
		r.Add(0, "通常意味着有设备在反复插拔抖动；更早的接入记录未参与本次重建")
		out = append(out, usbNotice("USB日志截断",
			"USB 相关日志行超过 "+shared.Itoa(usbLogMaxLines)+" 行上限，只保留了最近的部分，"+
				"更早的接入记录未参与本次重建；通常意味着有设备在反复插拔抖动", r))
	}

	if scan.UASSeen {
		var r shared.RiskAccumulator
		r.Add(15, "内核日志里出现了 UAS（USB Attached SCSI）存储驱动的绑定记录，"+
			"但该驱动的日志行不含 USB 总线地址，无法关联到具体设备——"+
			"这类设备的历史接入记录本次无法重建")
		r.Add(0, "移动固态硬盘与多数 USB3 硬盘盒走的都是 UAS，它恰恰是外带大量数据最好用的介质")
		r.Add(0, "当前仍连接的 UAS 设备已由 /sys 补采（见本维度其它条目）；"+
			"已拔掉的需人工核对 journalctl -k 里 \"scsi hostN: uas\" 附近的行")
		out = append(out, usbNotice("USB采集盲区",
			"内核日志里有 UAS（USB Attached SCSI）存储驱动的绑定记录，但该驱动的日志行"+
				"不含 USB 总线地址，无法关联到具体设备——移动固态硬盘与多数 USB3 硬盘盒走的都是"+
				"UAS，这类设备若已拔走则接入历史本次无法重建；需人工核对 journalctl -k 里"+
				" \"scsi hostN: uas\" 附近的行", r))
	}

	if sysfsErr != nil {
		var r shared.RiskAccumulator
		r.Add(10, "读取 "+usbSysfsRoot+" 失败（"+sysfsErr.Error()+"），"+
			"当前仍连接的 USB 设备未纳入本次结果")
		r.Add(0, "日志已被轮转、或走 UAS 驱动的设备本来只能靠这条途径发现，该部分本次为空")
		out = append(out, usbNotice("USB采集受限",
			"读取 "+usbSysfsRoot+" 失败（"+sysfsErr.Error()+"），当前仍连接的 USB 设备"+
				"未纳入本次结果；日志已被轮转、或走 UAS 驱动的设备本来只能靠这条途径发现，"+
				"该部分本次为空", r))
	}

	out = append(out, usbLogWindowNotice(src))
	return out
}

// usbLogWindowNotice 数据源与时间窗的陈述，无论有没有命中都给。
//
// 无条件给出的理由：这个维度最容易被误读的不是某条记录，而是它的空。Windows 侧的
// USBSTOR 是持久注册表项，「查不到」接近于「没插过」；Linux 侧只有会轮转、会被
// journald 丢弃、能被 root 一条命令清掉的内核日志，「查不到」什么都不能说明。
// 这个区别不写在报告里，读的人没有任何办法知道——尤其是同一份模板下两个平台的
// 结果并排放着的时候。
//
// 六条声明里这一条的 Detail 最要紧：另外五条至少在 category 上就写着「受限」「截断」
// 「盲区」，扫一眼 TSV 还能看出有问题；这一条的 category 是「USB采集范围」，正文原本
// 是「USB 接入历史的数据来源与时间窗说明」——一句不含任何信息的标题。它承载的却是
// 整个维度里最容易被读反的那件事，而在 TSV 里它等于没写。
func usbLogWindowNotice(src usbLogRead) model.EventLogItem {
	var r shared.RiskAccumulator
	r.Add(0, "数据源："+src.name)
	if len(src.files) > 0 {
		// 列出文件名而不只是个数：这个维度的结论经常需要人工复核（尤其是 UAS 盲区
		// 那一条明确要求去 grep），不说清读的是哪几个文件，复核的人只能自己猜一遍
		// 本工具的回退顺序，而猜错就会对着另一份文件得出「工具漏了」的结论。
		show := src.files
		more := ""
		if len(show) > 8 {
			more = " 等 " + shared.Itoa(len(src.files)) + " 个"
			show = show[:8]
		}
		r.Add(0, "已读取的日志文件："+strings.Join(show, "、")+more)
	}
	if src.deduped > 0 {
		r.Add(0, "有 "+shared.Itoa(src.deduped)+" 行被多个来源重复记录（journalctl 与磁盘日志覆盖区间重叠），"+
			"已按「时刻+正文」去重，接入次数按去重后统计")
	}
	earliest := ""
	if !src.window.earliest.IsZero() {
		earliest = "本次能看到的最早内核日志记录在 " + shared.FmtLocalTime(src.window.earliest) +
			"，该时刻之前的接入历史已被日志轮转或清除，本工具无法恢复"
	} else {
		earliest = "无法确定日志覆盖的起始时刻，本次结果能代表多长的历史区间是未知的"
	}
	r.Add(0, earliest)
	r.Add(0, "Linux 侧的 USB 接入痕迹只存在于内核日志中，没有 Windows USBSTOR 那样的持久记录："+
		"日志会按 logrotate 策略轮转（默认保留约 4 周）、会被 journald 按容量丢弃、"+
		"也能被 root 直接清除。因此本维度为空**不等于**该机器未接入过外接存储，"+
		"这一点与 Windows 侧的同名结论强度不同，不可混用")

	srcName := src.name
	if srcName == "" {
		// 一个来源都没读到时 name 是空的。这里必须说成「无」而不是让句子里出现一段
		// 空白——那读起来像是字段没填，而事实是这次真的什么都没读到，是本维度最需要
		// 被看见的一种结果。
		srcName = "无（本次没有任何 USB 日志来源可读）"
	}
	return usbNotice("USB采集范围",
		"本次 USB 接入历史取自 "+srcName+"；"+earliest+
			"。Linux 侧的 USB 痕迹只存在于会轮转、会被 journald 丢弃、也能被 root 清除的"+
			"内核日志中，没有 Windows USBSTOR 那样的持久记录，因此本维度为空不等于该机器"+
			"未接入过外接存储，与 Windows 侧的同名结论强度不同、不可混用", r)
}

// usbNotice 把一条声明装成事件条目。声明没有时刻，Time 留空。
//
// detail 在这里统一过一遍 usbNoticeDetail，而不是让六个调用点各自记得加前缀、各自
// 记得防 tab：漏一个不会编译失败，也不会让任何测试变红，只会让那一条声明在 TSV 里
// 长得像一次真实的 USB 接入事件。
func usbNotice(category, detail string, r shared.RiskAccumulator) model.EventLogItem {
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:     "USB",
		Category:    category,
		Detail:      usbNoticeDetail(detail),
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}
