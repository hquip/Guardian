package collector

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// 判据的基准时刻。固定值而非 time.Now()：跨天/跨时区跑测试不应改变结论。
var tsNow = time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)

// mk 造一个带亚秒位的时间戳。亚秒位非 0 才像「文件系统真实写入」，
// 否则会意外命中形态类判据，把用例想测的东西掩盖掉。
func mk(d time.Duration) time.Time { return tsNow.Add(d).Add(437 * time.Millisecond) }

func TestTimestompSignals(t *testing.T) {
	cases := []struct {
		name          string
		ts            fileTimeSet
		pkgManaged    bool
		wantUntrusted bool   // mtime 是否应被判定为不可信（决定文件能否进时间线、按哪个时间排）
		wantStrong    bool   // 是否达到强证据门槛（决定非脚本/非可执行文件是否也无条件收录）
		wantReason    string // 理由里应出现的关键词
		wantNoReason  bool   // 应当完全不产生判据
	}{
		{
			name: "正常文件：mtime 略早于 ctime",
			ts:   fileTimeSet{Mod: mk(-2 * time.Hour), Access: mk(-time.Hour), Change: mk(-2 * time.Hour)},
		},
		{
			name: "Linux 强证据：mtime 比 ctime 早一年",
			ts: fileTimeSet{
				Mod:    mk(-365 * 24 * time.Hour),
				Access: mk(-365 * 24 * time.Hour),
				Change: mk(-1 * time.Hour), // 最近才动过 inode，用户态改不回去
			},
			wantUntrusted: true,
			wantStrong:    true,
			wantReason:    "ctime",
		},
		{
			name: "同样的倒挂发生在包管理器目录：降权，不判定为篡改",
			ts: fileTimeSet{
				Mod:    mk(-365 * 24 * time.Hour),
				Access: mk(-365 * 24 * time.Hour),
				Change: mk(-1 * time.Hour),
			},
			pkgManaged: true,
			wantReason: "包管理器", // 降权且不置 modUntrusted：整个 /usr/bin 不能因一次系统更新涌进时间线
		},
		{
			name:          "mtime 位于未来",
			ts:            fileTimeSet{Mod: mk(90 * 24 * time.Hour), Change: mk(-time.Hour)},
			wantUntrusted: true,
			wantStrong:    true,
			wantReason:    "未来",
		},
		{
			name:          "mtime 被清为 Unix 纪元",
			ts:            fileTimeSet{Mod: time.Unix(0, 0), Change: mk(-time.Hour)},
			wantUntrusted: true,
			wantStrong:    true,
			wantReason:    "纪元",
		},
		{
			name: "mtime 晚于 ctime：正常写入不可能出现的逆序",
			ts: fileTimeSet{
				Mod:    mk(-1 * time.Hour),
				Change: mk(-10 * time.Hour),
			},
			wantUntrusted: true,
			wantStrong:    true,
			wantReason:    "逆序",
		},
		{
			name: "仅形态特征：全时间戳同一整秒，不足以单独定性",
			ts: func() fileTimeSet {
				whole := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
				return fileTimeSet{Mod: whole, Access: whole, Change: whole}
			}(),
			// 形态特征不与任何改不动的时间戳矛盾，不足以否定 mtime。
			wantReason: "同一个整秒值",
		},
		{
			name: "Windows：mtime 早于创建时间",
			ts: fileTimeSet{
				Mod:   mk(-200 * 24 * time.Hour),
				Birth: mk(-2 * time.Hour),
			},
			// Windows 上没有 ctime 那种硬参照物，这是唯一判据。复制搬入也会这样，所以不算强证据
			// （分值低），但创建时间证明文件是近期才出现的，mtime 照样不可信——两个信号必须分开。
			wantUntrusted: true,
			wantStrong:    false,
			wantReason:    "创建时间",
		},
		{
			name:         "无参照物（其它平台只有 mtime）：不产生任何判据",
			ts:           fileTimeSet{Mod: mk(-3 * time.Hour)},
			wantNoReason: true,
		},
		{
			name: "FILETIME/纪元零值不参与差值比较，不能凭空造出几十年差距",
			ts: fileTimeSet{
				Mod:    mk(-2 * time.Hour),
				Access: time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC),
				Change: mk(-2 * time.Hour),
			},
			wantNoReason: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, reasons, untrusted := timestompSignals(tc.ts, tsNow, tc.pkgManaged)
			joined := strings.Join(reasons, " | ")

			if untrusted != tc.wantUntrusted {
				t.Errorf("modUntrusted = %v, want %v（score=%d, 理由: %s）", untrusted, tc.wantUntrusted, score, joined)
			}
			if got := score >= timestompStrongScore; got != tc.wantStrong {
				t.Errorf("强证据 = %v, want %v（score=%d, 理由: %s）", got, tc.wantStrong, score, joined)
			}
			if tc.wantReason != "" && !strings.Contains(joined, tc.wantReason) {
				t.Errorf("理由里缺少 %q，实际: %s", tc.wantReason, joined)
			}
			if len(reasons) != 0 && score == 0 {
				t.Errorf("给出了理由却没有分数：%s", joined)
			}
			if tc.wantNoReason && len(reasons) > 0 {
				t.Errorf("不该产生任何判据，实际: %s", joined)
			}
		})
	}
}

// 未来时间戳与纪元时间戳都在描述 mtime 本身不可信，两条判据不应重复计分，
// 否则分数虚高会把这类文件一律顶成 high，掩盖真正需要优先看的项。
func TestTimestompFutureAndInverseDoNotDoubleCount(t *testing.T) {
	// mtime 在未来必然同时满足「晚于 ctime」，这是同一个事实的两种说法。
	future := fileTimeSet{Mod: mk(90 * 24 * time.Hour), Change: mk(-time.Hour)}
	_, reasons, _ := timestompSignals(future, tsNow, false)
	var futureHits, inverseHits int
	for _, r := range reasons {
		if strings.Contains(r, "未来") {
			futureHits++
		}
		if strings.Contains(r, "逆序") {
			inverseHits++
		}
	}
	if futureHits != 1 {
		t.Errorf("「未来」判据命中 %d 次，want 1（理由: %v）", futureHits, reasons)
	}
	if inverseHits != 0 {
		t.Errorf("「逆序」判据与「未来」重复计分了（理由: %v）", reasons)
	}
}

// trustedTime 决定了被篡改文件在攻击时间线里的落点，选错等于把事件放在错误的时刻。
func TestTrustedTimePrefersUnfakeableTimestamp(t *testing.T) {
	ctime := mk(-time.Hour)
	btime := mk(-2 * time.Hour)

	// Linux：ctime 用户态改不动，优先级最高。
	got, src, ok := trustedTime(fileTimeSet{Mod: mk(-999 * time.Hour), Change: ctime, Birth: btime})
	if !ok || !got.Equal(ctime) || !strings.Contains(src, "ctime") {
		t.Errorf("有 ctime 时应优先取它，得到 %v / %q / %v", got, src, ok)
	}

	// Windows：没有 ctime，退到创建时间。
	got, src, ok = trustedTime(fileTimeSet{Mod: mk(-999 * time.Hour), Birth: btime})
	if !ok || !got.Equal(btime) || !strings.Contains(src, "创建") {
		t.Errorf("无 ctime 时应取创建时间，得到 %v / %q / %v", got, src, ok)
	}

	// 只有 mtime：没有可信参照物，必须明确报告拿不到，调用方才不会把 mtime 当成已验证的时间。
	if _, _, ok = trustedTime(fileTimeSet{Mod: mk(-time.Hour)}); ok {
		t.Error("只有 mtime 时不应声称找到了可信时间戳")
	}
	// 零值/纪元值同样不能充当可信时间戳。
	if _, _, ok = trustedTime(fileTimeSet{Mod: mk(-time.Hour), Change: time.Unix(0, 0)}); ok {
		t.Error("纪元值被当成了可信 ctime")
	}
}

// humanAge 对未来时间戳必须说人话。改 mtime 到未来是常见反取证手法，
// 若显示成「1 分钟前」，分析员在界面上完全看不出异常。
func TestHumanAgeHandlesFutureTimestamps(t *testing.T) {
	if got := humanAge(-72 * time.Hour); !strings.Contains(got, "未来") {
		t.Errorf("humanAge(-72h) = %q，未标明是未来时间", got)
	}
	if got := humanAge(72 * time.Hour); !strings.HasSuffix(got, "前") {
		t.Errorf("humanAge(72h) = %q，want 以「前」结尾", got)
	}
	// humanDuration 不带时态，供「早 N 天」这类描述复用，不能带上「前」。
	if got := humanDuration(-72 * time.Hour); strings.Contains(got, "前") || strings.Contains(got, "后") {
		t.Errorf("humanDuration(-72h) = %q，不应带相对时态", got)
	}
	if got := humanDuration(72 * time.Hour); got != "3 天" {
		t.Errorf("humanDuration(72h) = %q, want \"3 天\"", got)
	}
}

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
	cutoff := now.AddDate(0, 0, -timelineRecentDays)

	// 前置条件：确认 mtime 真的被推到了回溯窗口之外（否则本测试测不到东西）。
	if !info.ModTime().Before(cutoff) {
		t.Fatalf("前置条件不成立：mtime %v 仍在窗口 %v 内", info.ModTime(), cutoff)
	}
	// 修复的关键一步：改不动的时间戳仍落在窗口内，遍历必须放行这个文件。
	if !recentByTrustedTime(info, cutoff) {
		t.Fatal("可信时间戳未能把被篡改的文件捞回来——遍历仍会丢掉它")
	}

	item, ok := scoreTimelineFile(path, info, now, cutoff, map[string]string{})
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
	if item.RiskLevel == RiskInfo {
		t.Error("被篡改时间戳的 Webshell 风险等级为 info，等于没报")
	}

	// 攻击时间线必须按可信时间排列这条事件，否则分析员会拿一年前的时刻去关联日志。
	res := ScanResult{FileTimeline: []FileTimelineItem{item}}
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

// 反向用例：没被动过时间戳的正常近期文件不应被误判，否则告警会淹掉真信号。
func TestNormalRecentFileNotFlagged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "normal.php")
	if err := os.WriteFile(path, []byte("<?php phpinfo();"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	item, ok := scoreTimelineFile(path, info, now, now.AddDate(0, 0, -timelineRecentDays), map[string]string{})
	if !ok {
		t.Fatal("近期落地的 php 文件本应进入时间线（它是 Webshell 排查的主要目标）")
	}
	if item.Timestomp {
		t.Errorf("刚写入的正常文件被误判为时间戳篡改，理由: %v", item.RiskReasons)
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
	times := fileTimeSet{Mod: mk(-365 * 24 * time.Hour), Change: mk(-2 * time.Hour)}

	var r riskAccumulator
	item := FileTimelineItem{Path: "/etc/ssh/sshd_config", ModUnix: times.Mod.Unix()}
	applyTimestompSignals(&item, &r, times, tsNow, false)

	if !item.Timestomp {
		t.Fatal("mtime 与 ctime 硬矛盾却没置 Timestomp，时间轴会按伪造的 mtime 排")
	}
	if item.TrustUnix != times.Change.Unix() {
		t.Errorf("TrustUnix=%d，应为 ctime 的 %d", item.TrustUnix, times.Change.Unix())
	}
	if item.TrustTime == "" || item.TrustSource == "" {
		t.Errorf("Trust 字段不完整: %+v", item)
	}
	if _, score, reasons := r.result(); score == 0 || len(reasons) == 0 {
		t.Error("判据分数/理由没并进风险累加器")
	}

	// 端到端：这样的条目进时间轴必须落在可信时间上，而不是伪造的 mtime 上。
	item.ModTime, item.Name = fmtTime(times.Mod), "sshd_config"
	evs := BuildTimeline(&ScanResult{FileTimeline: []FileTimelineItem{item}})
	if len(evs) != 1 {
		t.Fatalf("应有 1 条事件，实际 %d", len(evs))
	}
	if evs[0].Unix != times.Change.Unix() {
		t.Errorf("事件排在了 Unix=%d，应为可信时间 %d", evs[0].Unix, times.Change.Unix())
	}
}

// TestApplyTimestompSignalsQuietOnNormalFile 守误报侧：正常改过的配置文件不该被标红。
//
// 原 Linux 侧判据是「ctime 在窗口内且与 mtime 不相等」就报 20 分。chmod / chown /
// restorecon / SELinux 重打标签都会刷新 ctime 而不动 mtime，而 /etc 下的文件被 chmod
// 过在服务器上是常态——那条判据恒命中，每台机器稳定产出一批 20 分。
func TestApplyTimestompSignalsQuietOnNormalFile(t *testing.T) {
	cases := map[string]fileTimeSet{
		// 正常写入：mtime 与 ctime 同时刷新。
		"正常写入": {Mod: mk(-3 * time.Hour), Change: mk(-3 * time.Hour)},
		// 改完内容后又 chmod：ctime 比 mtime 新，但差距远小于容差阈值。
		"写入后 chmod": {Mod: mk(-3 * time.Hour), Change: mk(-2 * time.Hour)},
		// 很久没动过的出厂配置，之后被 restorecon 重打过标签。
		"重打标签": {Mod: mk(-400 * 24 * time.Hour), Change: mk(-395 * 24 * time.Hour)},
	}
	for name, times := range cases {
		var r riskAccumulator
		item := FileTimelineItem{Path: "/etc/hosts"}
		applyTimestompSignals(&item, &r, times, tsNow, false)
		if item.Timestomp {
			t.Errorf("[%s] 被误标为时间戳篡改", name)
		}
		if _, score, reasons := r.result(); score > 0 {
			t.Errorf("[%s] 产生了 %d 分误报: %v", name, score, reasons)
		}
	}
}

// TestApplyTimestompSignalsPkgManagedTarUnpack 守的是「解包出来的系统不该整片标红」。
//
// pkgManaged 问的是「这个文件是否由解包安装而来」，不是「它在不在 /usr/bin」。把它
// 当成后者理解过一次，代价是实测出来的：WSL 的 /etc 来自 rootfs tarball，tar 保留
// 发行版打包时的旧 mtime 而 ctime 是解包时刻，于是敏感配置清单里 90 个文件有 73 个
// 命中「mtime 比 ctime 早 7 天以上」，全部 48 分（medium）并标 Timestomp。Docker
// 容器、云镜像、chroot 部署同理。
//
// 判据本身没说错——mtime 确实被显式设置过——但在 /etc 上它分不出 tar 解包和时间戳
// 篡改，那就不能按 medium 上报，否则每台容器化部署的机器都稳定产出几十条，这个维度
// 第一天就会被当噪音关掉。
func TestApplyTimestompSignalsPkgManagedTarUnpack(t *testing.T) {
	// tar 解包形态：mtime 是发行版打包时间（很旧），ctime 是解包时刻（近期）。
	times := fileTimeSet{Mod: mk(-400 * 24 * time.Hour), Change: mk(-24 * time.Hour)}

	var rPkg riskAccumulator
	pkg := FileTimelineItem{Path: "/etc/ssh/sshd_config"}
	applyTimestompSignals(&pkg, &rPkg, times, tsNow, true)
	if pkg.Timestomp {
		t.Error("解包造成的时间倒挂被标为时间戳篡改，时间轴会按 ctime 重排整个 /etc")
	}
	_, pkgScore, _ := rPkg.result()
	if pkgScore >= psRiskMediumMin {
		t.Errorf("解包倒挂给了 %d 分（≥%d 即 medium），每台容器化机器都会产出几十条",
			pkgScore, psRiskMediumMin)
	}

	// 同样的时间戳，pkgManaged=false 时必须仍按高分上报——否则这个参数就成了
	// 一刀切的关闭开关，真正的 mtime 回写也跟着被放过。
	var rRaw riskAccumulator
	raw := FileTimelineItem{Path: "/opt/app/config.yml"}
	applyTimestompSignals(&raw, &rRaw, times, tsNow, false)
	if !raw.Timestomp {
		t.Error("pkgManaged=false 时未标 Timestomp，该参数被当成了全局开关")
	}
	if _, rawScore, _ := rRaw.result(); rawScore < psRiskMediumMin {
		t.Errorf("pkgManaged=false 只给了 %d 分，达不到 medium", rawScore)
	}
}
