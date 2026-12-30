//go:build windows

package collector

import (
	"errors"
	"strings"
	"testing"
)

// TestUSBAccessDeniedNoticeIsSelfExplanatory Windows 侧的采集受限声明也要在 TSV 里说完整话。
//
// 与 Linux 侧同一个理由（见 TestUSBNoticesDetailIsSelfExplanatory），但这条单独钉：
// 两侧的声明是各写各的，改坏一边另一边照样绿。而这条恰恰是 Windows 上唯一的 USB 声明，
// 它一旦退回标题式短句，走 -table eventlogs 的人在这个平台上就没有任何地方能看到
// 「这个维度的阴性结论作废了」。
func TestUSBAccessDeniedNoticeIsSelfExplanatory(t *testing.T) {
	it := usbAccessDeniedNotice(`HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`, errors.New("Access is denied."))

	if !strings.HasPrefix(it.Detail, usbNoticePrefix) {
		t.Errorf("正文没有声明前缀，会被当成一次真实接入事件：%q", it.Detail)
	}
	body := strings.TrimPrefix(it.Detail, usbNoticePrefix)
	for _, kw := range []string{"USBSTOR", "未采集", "不能作为", "PsExec"} {
		if !strings.Contains(body, kw) {
			t.Errorf("正文里没有 %q，读 TSV 的人拿不到这条信息：\n%s", kw, body)
		}
	}
	// 「未采集」而非「无记录」是这条声明的全部价值，必须出现在导出的那一列里。
	if !strings.Contains(body, "未接入过外接存储") {
		t.Errorf("正文没有说清空结果不能当阴性结论：\n%s", body)
	}
}

// TestUSBAccessDeniedNoticeSurvivesTabInError 错误串里的制表符不能把 TSV 切错列。
//
// registry.OpenKey 的错误由 syscall 给出，本工具控制不了它的内容；而 -table eventlogs
// 是 tab 分隔的五列。混进一个 tab，下游 awk 的列整体错位，输出却仍是一张格式完好的表。
func TestUSBAccessDeniedNoticeSurvivesTabInError(t *testing.T) {
	it := usbAccessDeniedNotice("HKLM\\SYSTEM\tEnum", errors.New("access\tdenied\r\nretry"))
	if strings.ContainsAny(it.Detail, "\t\r\n") {
		t.Errorf("正文里残留制表符或换行，TSV 会错列：%q", it.Detail)
	}
	if cols := tsvDetailCols(it); len(cols) != 5 {
		t.Errorf("拼成 TSV 后切出 %d 列（应为 5）：%q", len(cols), it.Detail)
	}
}
