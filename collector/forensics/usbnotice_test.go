package forensics

import (
	"errors"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// tsvDetailCols 按 main.go 的 -table eventlogs 拼一行，返回切出来的列数。
//
// 复制那五列而不是调用真正的输出函数，是因为那边直接 fmt.Printf 到 stdout，接不出来。
// 这里要钉的也不是它的措辞，而是「Detail 里混进制表符会让下游多切出一列」这件事。
func tsvDetailCols(e model.EventLogItem) []string {
	line := e.Time + "\t" + e.Channel + "\t" + string(e.RiskLevel) + "\t" + e.Category + "\t" + e.Detail
	return strings.Split(line, "\t")
}

func TestUSBNoticeDetailFoldsTabsAndNewlines(t *testing.T) {
	cases := []struct{ in, want string }{
		{"读取失败", usbNoticePrefix + "读取失败"},
		{"读取\t失败", usbNoticePrefix + "读取 失败"},
		{"读取\n失败", usbNoticePrefix + "读取 失败"},
		{"读取\r\n失败", usbNoticePrefix + "读取 失败"},
		// 折完之后连出好几个空格，读起来像排版错误，要压掉
		{"读取\t\t\n  失败", usbNoticePrefix + "读取 失败"},
		{"  两端留白  ", usbNoticePrefix + "两端留白"},
	}
	for _, c := range cases {
		if got := usbNoticeDetail(c.in); got != c.want {
			t.Errorf("usbNoticeDetail(%q)\n得到 %q\n应为 %q", c.in, got, c.want)
		}
	}
}

// usbNoticeTestSrc 一份把六条声明全部触发的读取结果。
func usbNoticeTestSrc() usbLogRead {
	src := usbLogRead{
		name:      "journalctl -k + 2 个日志文件",
		files:     []string{"/var/log/kern.log.1", "/var/log/kern.log"},
		denied:    []string{"/var/log/messages（属主 syslog:adm，需 root 或 adm 组）"},
		truncated: []string{"/var/log/syslog"},
		lineCap:   true,
		deduped:   12,
	}
	src.window.note(time.Date(2026, 7, 1, 8, 30, 0, 0, time.Local))
	src.window.note(time.Date(2026, 8, 28, 9, 0, 0, 0, time.Local))
	return src
}

// TestUSBNoticesAllCarryPrefix 每条声明的正文都要标明自己不是事件。
//
// 六条声明会和真实的接入记录排在同一张表里，而它们没有发生时刻、分数也是人为给的。
// 漏标一条不会让任何东西报错，只会让它在按风险排序的清单里长得像一次可疑接入——
// 而「USB采集受限」35 分恰好排得很靠前。
func TestUSBNoticesAllCarryPrefix(t *testing.T) {
	out := usbCollectNotices(usbNoticeTestSrc(), usbKernelScan{UASSeen: true}, errors.New("permission denied"))
	if len(out) < 6 {
		t.Fatalf("六条声明没有全部产出，只有 %d 条：%+v", len(out), out)
	}
	for _, it := range out {
		if !strings.HasPrefix(it.Detail, usbNoticePrefix) {
			t.Errorf("声明 %q 的正文没有前缀，会被当成一次真实接入事件：%q", it.Category, it.Detail)
		}
	}
}

// TestUSBNoticesDetailIsSelfExplanatory 正文必须自解释，不能只是个标题。
//
// -table eventlogs 导出的 TSV 只有 time/channel/risk/category/detail 五列，RiskReasons
// 整个不在里面。而那几条声明的实质内容原先全在 RiskReasons：detail 那一列写的是
// 「部分内核日志来源读取失败」「USB 接入历史的数据来源与时间窗说明」这种标题式短句。
// 走 TSV 做批量筛查的人拿到的就只有这些——读起来像无关紧要的提示，实际意思却是这个
// 维度的阴性结论作废。
func TestUSBNoticesDetailIsSelfExplanatory(t *testing.T) {
	out := usbCollectNotices(usbNoticeTestSrc(), usbKernelScan{UASSeen: true}, errors.New("permission denied"))
	// 每条声明必须出现的关键内容：不是措辞检查，是「这一列有没有把话说完」。
	//
	// 一项里用 | 分隔的几个词是任选其一，因为同一个 category 下不止一条声明且措辞不同：
	// 「USB采集受限」既用于日志来源读不到（未采集），也用于 /sys 快照读不到（未纳入）；
	// 「USB日志截断」既用于单文件超限，也用于行数触顶。要求它们用同一个词，测试就只能
	// 降到最宽松的那个交集上，反而钉不住任何东西。
	want := map[string][]string{
		"USB采集受限": {"未采集|未纳入", "该结果|该部分"},
		"USB日志截断": {"只读了其中一段|只保留了最近的部分", "未采集|未参与本次重建"},
		"USB采集盲区": {"UAS", "无法"},
		"USB采集范围": {"不等于", "轮转", "取自"},
	}
	seen := map[string]bool{}
	for _, it := range out {
		body := strings.TrimPrefix(it.Detail, usbNoticePrefix)
		// 标题式短句过不了这一关。真正自解释的正文都在 40 字以上。
		if len([]rune(body)) < 40 {
			t.Errorf("声明 %q 的正文太短，仍是标题而非结论（%d 字）：%q",
				it.Category, len([]rune(body)), body)
		}
		seen[it.Category] = true
		for _, group := range want[it.Category] {
			hit := false
			for _, kw := range strings.Split(group, "|") {
				if strings.Contains(body, kw) {
					hit = true
					break
				}
			}
			if !hit {
				t.Errorf("声明 %q 的正文里没有 %q 中的任何一个，读 TSV 的人拿不到这条信息：%q",
					it.Category, group, body)
			}
		}
	}
	for cat := range want {
		if !seen[cat] {
			t.Errorf("声明 %q 本次没有产出", cat)
		}
	}
}

// TestUSBNoticeDetailSurvivesTabInFilename 文件名或错误串里的制表符不能把 TSV 切错列。
//
// 日志候选路径是 filepath.Glob("/var/log/kern.log.*") 展开的，文件名不受本工具控制；
// 错误串来自 syscall。两样都可能带制表符进来，而 -table eventlogs 是 tab 分隔的五列。
// 混进一个 tab，下游 awk 的 $4 $5 整体错位——错位后的输出仍是一张格式完好的表，
// 不会有任何地方报错，只是「detail」那一列变成了半句话。
func TestUSBNoticeDetailSurvivesTabInFilename(t *testing.T) {
	src := usbNoticeTestSrc()
	src.denied = []string{"/var/log/kern.log.\t2026\t（属主 syslog:adm）"}
	src.truncated = []string{"/var/log/sys\tlog"}
	src.name = "journalctl\t-k"

	out := usbCollectNotices(src, usbKernelScan{UASSeen: true}, errors.New("read /sys:\tinput/output error"))
	for _, it := range out {
		if strings.ContainsAny(it.Detail, "\t\r\n") {
			t.Errorf("声明 %q 的正文里残留制表符或换行，TSV 会错列：%q", it.Category, it.Detail)
		}
		if cols := tsvDetailCols(it); len(cols) != 5 {
			t.Errorf("声明 %q 拼成 TSV 后切出 %d 列（应为 5）：%q", it.Category, len(cols), it.Detail)
		}
	}
}

// TestUSBScopeNoticeSaysEmptyIsNotProof 「采集范围」那条必须说清空结果不能当阴性结论。
//
// 这是整个维度里最容易被读反的一句，也是 Linux 与 Windows 结论强度不同的唯一出处。
// Windows 的 USBSTOR 是持久注册表项，「查不到」接近于「没插过」；Linux 只有会轮转、
// 会被 journald 丢弃、能被 root 一条命令清掉的内核日志，「查不到」什么都不能说明。
// 两份报告并排放着的时候，没有这句话的那份会被当成同等强度的证据用于定案。
func TestUSBScopeNoticeSaysEmptyIsNotProof(t *testing.T) {
	it := usbLogWindowNotice(usbNoticeTestSrc())
	if it.Category != "USB采集范围" {
		t.Fatalf("类别变了：%q", it.Category)
	}
	for _, kw := range []string{"不等于", "未接入过外接存储", "Windows", "轮转"} {
		if !strings.Contains(it.Detail, kw) {
			t.Errorf("采集范围声明的正文里没有 %q：\n%s", kw, it.Detail)
		}
	}
	// 时间窗要进正文：读的人需要知道这个阴性结论只在这段区间内成立。
	if !strings.Contains(it.Detail, "最早") {
		t.Errorf("正文里没有日志覆盖的起始时刻，阴性结论的适用区间无从判断：\n%s", it.Detail)
	}
}

// TestUSBScopeNoticeNoSourceIsSpelledOut 一个来源都读不到时，正文里不能留空白。
//
// src.name 为空直接拼进句子会得到「本次 USB 接入历史取自 ；…」——读起来像字段没填，
// 而事实是这次真的什么都没读到，是本维度最需要被看见的一种结果。
func TestUSBScopeNoticeNoSourceIsSpelledOut(t *testing.T) {
	it := usbLogWindowNotice(usbLogRead{})
	if strings.Contains(it.Detail, "取自 ；") || strings.Contains(it.Detail, "取自 。") {
		t.Errorf("来源为空时正文里留了空白：\n%s", it.Detail)
	}
	if !strings.Contains(it.Detail, "没有任何 USB 日志来源可读") {
		t.Errorf("来源为空时没有明说，读的人会以为只是字段缺失：\n%s", it.Detail)
	}
	// 没有时间窗时也要明说「区间未知」，而不是把这句整个省掉。
	if !strings.Contains(it.Detail, "未知") {
		t.Errorf("无法确定起始时刻时没有声明，空结果会被当成「查过了没有」：\n%s", it.Detail)
	}
}

// TestUSBDeniedNoticeCountMatchesItsOwnList 数字和清单必须对得上。
//
// 实机降权跑出来过「有 6 个来源无法读取」后面只列 5 个，而没列出的那个恰好是当前正在
// 写入的 /var/log/kern.log——六个里最要紧的一个。数字和清单对不上时，读的人只会以为
// 自己数错了，不会想到清单是被截断的。
func TestUSBDeniedNoticeCountMatchesItsOwnList(t *testing.T) {
	var denied []string
	for i := 0; i < 11; i++ {
		denied = append(denied, "/var/log/src"+shared.Itoa(i))
	}
	src := usbNoticeTestSrc()
	src.denied = denied

	out := usbCollectNotices(src, usbKernelScan{}, nil)
	var body string
	for _, it := range out {
		if it.Category == "USB采集受限" {
			body = it.Detail
		}
	}
	if body == "" {
		t.Fatal("没有产出采集受限声明")
	}
	if !strings.Contains(body, "11 个") {
		t.Errorf("正文里没有给出来源总数 11：\n%s", body)
	}
	// 列了 8 个就必须写明还有更多，否则数字与清单对不上。
	if !strings.Contains(body, "等 11 个") {
		t.Errorf("清单被截断却没有声明，读的人会以为自己数错了：\n%s", body)
	}
}

// TestUSBLineCapNoticeGivesTheLimit 行数触顶要给出具体上限。
//
// 只说「只保留了最近的部分」，读的人无从判断丢了多少——是丢了几十行还是几十万行，
// 对「这台机器插过什么」这个结论的影响完全不同。
func TestUSBLineCapNoticeGivesTheLimit(t *testing.T) {
	out := usbCollectNotices(usbLogRead{name: "x", lineCap: true}, usbKernelScan{}, nil)
	var body string
	for _, it := range out {
		if it.Category == "USB日志截断" {
			body = it.Detail
		}
	}
	if !strings.Contains(body, shared.Itoa(usbLogMaxLines)) {
		t.Errorf("截断声明里没有给出行数上限 %d：\n%s", usbLogMaxLines, body)
	}
}
