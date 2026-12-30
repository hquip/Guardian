package collector

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

// 端到端回归：这是本次改动要解决的核心缺陷。
//
// CollectFileTimeline 原本只按 mtime 过滤回溯窗口，而 mtime 是攻击者收尾时一条 touch/
// SetFileTime 就能改掉的。改成一年前，Webshell 就在目录遍历那一步被静默丢弃，整条文件
// 时间线连它的影子都没有——排查越依赖时间线，这个漏洞越致命。
//
// 用 os.Chtimes 复现攻击手法本身：Windows 下它改 mtime 但不动 CreationTime，Linux 下它改
// mtime 却会把 ctime 刷成当前时刻。两边都会留下这次改动的痕迹，正是判据要抓的东西。
func TestTimestompedFileStillEntersTimeline(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("该平台拿不到 ctime / 创建时间，没有可信参照物")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "shell.php")
	if err := os.WriteFile(path, []byte("<?php @eval($_POST['x']);"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 攻击者收尾：把落地时间抹成一年前。
	old := time.Now().AddDate(-1, 0, 0)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cutoff := now.AddDate(0, 0, -forensics.TimelineRecentDays)

	// 前置条件：确认 mtime 真的被推到了回溯窗口之外（否则本测试测不到东西）。
	if !info.ModTime().Before(cutoff) {
		t.Fatalf("前置条件不成立：mtime %v 仍在窗口 %v 内", info.ModTime(), cutoff)
	}
	// 修复的关键一步：改不动的时间戳仍落在窗口内，遍历必须放行这个文件。
	if !forensics.RecentByTrustedTime(info, cutoff) {
		t.Fatal("可信时间戳未能把被篡改的文件捞回来——遍历仍会丢掉它")
	}

	item, ok := forensics.ScoreTimelineFile(path, info, now, cutoff, map[string]string{})
	if !ok {
		t.Fatal("被篡改的 Webshell 未进入文件时间线")
	}
	if !item.Timestomp {
		t.Errorf("未标记 Timestomp，理由: %v", item.RiskReasons)
	}
	if item.TrustUnix == 0 || item.TrustTime == "" {
		t.Error("未给出可信时间戳，攻击时间线只能继续用假 mtime 排序")
	}
	// 可信时间必须指向「刚刚」，而不是被伪造的一年前。
	if d := now.Sub(time.Unix(item.TrustUnix, 0)); d > time.Hour {
		t.Errorf("可信时间戳 %s 距今 %v，未反映真实的改动时刻", item.TrustTime, d)
	}
	if item.RiskLevel == model.RiskInfo {
		t.Error("被篡改时间戳的 Webshell 风险等级为 info，等于没报")
	}

	// 攻击时间线必须按可信时间排列这条事件，否则分析员会拿一年前的时刻去关联日志。
	res := model.ScanResult{FileTimeline: []model.FileTimelineItem{item}}
	evs := BuildTimeline(&res)
	if len(evs) != 1 {
		t.Fatalf("时间线事件数 = %d, want 1", len(evs))
	}
	if evs[0].Unix != item.TrustUnix {
		t.Errorf("时间线用了 mtime(%d) 而非可信时间(%d)，事件会落在错误位置", evs[0].Unix, item.TrustUnix)
	}
	if !strings.Contains(evs[0].Detail, "疑似被篡改") {
		t.Errorf("时间线未说明该时间是替代值，detail = %q", evs[0].Detail)
	}
}

// TestApplyTimestompSignalsFillsTrustFields 守的是「认出了时间回写」与「时间轴按可信时间排」
// 之间的接缝。
//
// 敏感配置时间线两侧都曾只 merge 分数、把 modUntrusted 丢给 `_`：报告里明明写着
// 「mtime 被显式设置过」，而 BuildTimeline 看 item.Timestomp 仍是 false，照着伪造的
// mtime 把事件排进攻击时间线——分析员据此划出的入侵窗口整体偏掉，正是攻击者改时间戳
// 想要的效果。判据对了但结论没接上，比判据漏了更难发现。
func TestApplyTimestompSignalsFillsTrustFields(t *testing.T) {
	// mtime 被回写到一年前，ctime 是真实的近期——用户态改不动 ctime，所以这是硬矛盾。
	times := forensics.FileTimeSet{Mod: timestompIntegrationTime(-365 * 24 * time.Hour), Change: timestompIntegrationTime(-2 * time.Hour)}

	var r shared.RiskAccumulator
	item := model.FileTimelineItem{Path: "/etc/ssh/sshd_config", ModUnix: times.Mod.Unix()}
	forensics.ApplyTimestompSignals(&item, &r, times, timestompIntegrationNow, false)

	if !item.Timestomp {
		t.Fatal("mtime 与 ctime 硬矛盾却没置 Timestomp，时间轴会按伪造的 mtime 排")
	}
	if item.TrustUnix != times.Change.Unix() {
		t.Errorf("TrustUnix=%d，应为 ctime 的 %d", item.TrustUnix, times.Change.Unix())
	}
	if item.TrustTime == "" || item.TrustSource == "" {
		t.Errorf("Trust 字段不完整: %+v", item)
	}
	if _, score, reasons := r.Result(); score == 0 || len(reasons) == 0 {
		t.Error("判据分数/理由没并进风险累加器")
	}

	// 端到端：这样的条目进时间轴必须落在可信时间上，而不是伪造的 mtime 上。
	item.ModTime, item.Name = shared.FmtTime(times.Mod), "sshd_config"
	evs := BuildTimeline(&model.ScanResult{FileTimeline: []model.FileTimelineItem{item}})
	if len(evs) != 1 {
		t.Fatalf("应有 1 条事件，实际 %d", len(evs))
	}
	if evs[0].Unix != times.Change.Unix() {
		t.Errorf("事件排在了 Unix=%d，应为可信时间 %d", evs[0].Unix, times.Change.Unix())
	}
}

var timestompIntegrationNow = time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)

func timestompIntegrationTime(d time.Duration) time.Time {
	return timestompIntegrationNow.Add(d).Add(437 * time.Millisecond)
}
