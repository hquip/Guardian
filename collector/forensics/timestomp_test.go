package forensics

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// 判据的基准时刻。固定值而非 time.Now()：跨天/跨时区跑测试不应改变结论。
var tsNow = time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)

// mk 造一个带亚秒位的时间戳。亚秒位非 0 才像「文件系统真实写入」，
// 否则会意外命中形态类判据，把用例想测的东西掩盖掉。
func mk(d time.Duration) time.Time { return tsNow.Add(d).Add(437 * time.Millisecond) }

func TestTimestompSignals(t *testing.T) {
	cases := []struct {
		name          string
		ts            FileTimeSet
		pkgManaged    bool
		wantUntrusted bool   // mtime 是否应被判定为不可信（决定文件能否进时间线、按哪个时间排）
		wantStrong    bool   // 是否达到强证据门槛（决定非脚本/非可执行文件是否也无条件收录）
		wantReason    string // 理由里应出现的关键词
		wantNoReason  bool   // 应当完全不产生判据
	}{
		{
			name: "正常文件：mtime 略早于 ctime",
			ts:   FileTimeSet{Mod: mk(-2 * time.Hour), Access: mk(-time.Hour), Change: mk(-2 * time.Hour)},
		},
		{
			name: "Linux 强证据：mtime 比 ctime 早一年",
			ts: FileTimeSet{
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
			ts: FileTimeSet{
				Mod:    mk(-365 * 24 * time.Hour),
				Access: mk(-365 * 24 * time.Hour),
				Change: mk(-1 * time.Hour),
			},
			pkgManaged: true,
			wantReason: "包管理器", // 降权且不置 modUntrusted：整个 /usr/bin 不能因一次系统更新涌进时间线
		},
		{
			name:          "mtime 位于未来",
			ts:            FileTimeSet{Mod: mk(90 * 24 * time.Hour), Change: mk(-time.Hour)},
			wantUntrusted: true,
			wantStrong:    true,
			wantReason:    "未来",
		},
		{
			name:          "mtime 被清为 Unix 纪元",
			ts:            FileTimeSet{Mod: time.Unix(0, 0), Change: mk(-time.Hour)},
			wantUntrusted: true,
			wantStrong:    true,
			wantReason:    "纪元",
		},
		{
			name: "mtime 晚于 ctime：正常写入不可能出现的逆序",
			ts: FileTimeSet{
				Mod:    mk(-1 * time.Hour),
				Change: mk(-10 * time.Hour),
			},
			wantUntrusted: true,
			wantStrong:    true,
			wantReason:    "逆序",
		},
		{
			name: "仅形态特征：全时间戳同一整秒，不足以单独定性",
			ts: func() FileTimeSet {
				whole := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
				return FileTimeSet{Mod: whole, Access: whole, Change: whole}
			}(),
			// 形态特征不与任何改不动的时间戳矛盾，不足以否定 mtime。
			wantReason: "同一个整秒值",
		},
		{
			name: "Windows：mtime 早于创建时间",
			ts: FileTimeSet{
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
			ts:           FileTimeSet{Mod: mk(-3 * time.Hour)},
			wantNoReason: true,
		},
		{
			name: "FILETIME/纪元零值不参与差值比较，不能凭空造出几十年差距",
			ts: FileTimeSet{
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
	future := FileTimeSet{Mod: mk(90 * 24 * time.Hour), Change: mk(-time.Hour)}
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
	got, src, ok := trustedTime(FileTimeSet{Mod: mk(-999 * time.Hour), Change: ctime, Birth: btime})
	if !ok || !got.Equal(ctime) || !strings.Contains(src, "ctime") {
		t.Errorf("有 ctime 时应优先取它，得到 %v / %q / %v", got, src, ok)
	}

	// Windows：没有 ctime，退到创建时间。
	got, src, ok = trustedTime(FileTimeSet{Mod: mk(-999 * time.Hour), Birth: btime})
	if !ok || !got.Equal(btime) || !strings.Contains(src, "创建") {
		t.Errorf("无 ctime 时应取创建时间，得到 %v / %q / %v", got, src, ok)
	}

	// 只有 mtime：没有可信参照物，必须明确报告拿不到，调用方才不会把 mtime 当成已验证的时间。
	if _, _, ok = trustedTime(FileTimeSet{Mod: mk(-time.Hour)}); ok {
		t.Error("只有 mtime 时不应声称找到了可信时间戳")
	}
	// 零值/纪元值同样不能充当可信时间戳。
	if _, _, ok = trustedTime(FileTimeSet{Mod: mk(-time.Hour), Change: time.Unix(0, 0)}); ok {
		t.Error("纪元值被当成了可信 ctime")
	}
}

// humanAge 对未来时间戳必须说人话。改 mtime 到未来是常见反取证手法，
// 若显示成「1 分钟前」，分析员在界面上完全看不出异常。
func TestHumanAgeHandlesFutureTimestamps(t *testing.T) {
	if got := HumanAge(-72 * time.Hour); !strings.Contains(got, "未来") {
		t.Errorf("humanAge(-72h) = %q，未标明是未来时间", got)
	}
	if got := HumanAge(72 * time.Hour); !strings.HasSuffix(got, "前") {
		t.Errorf("humanAge(72h) = %q，want 以「前」结尾", got)
	}
	// humanDuration 不带时态，供「早 N 天」这类描述复用，不能带上「前」。
	if got := HumanDuration(-72 * time.Hour); strings.Contains(got, "前") || strings.Contains(got, "后") {
		t.Errorf("humanDuration(-72h) = %q，不应带相对时态", got)
	}
	if got := HumanDuration(72 * time.Hour); got != "3 天" {
		t.Errorf("humanDuration(72h) = %q, want \"3 天\"", got)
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
	item, ok := ScoreTimelineFile(path, info, now, now.AddDate(0, 0, -TimelineRecentDays), map[string]string{})
	if !ok {
		t.Fatal("近期落地的 php 文件本应进入时间线（它是 Webshell 排查的主要目标）")
	}
	if item.Timestomp {
		t.Errorf("刚写入的正常文件被误判为时间戳篡改，理由: %v", item.RiskReasons)
	}
}

// TestApplyTimestompSignalsQuietOnNormalFile 守误报侧：正常改过的配置文件不该被标红。
//
// 原 Linux 侧判据是「ctime 在窗口内且与 mtime 不相等」就报 20 分。chmod / chown /
// restorecon / SELinux 重打标签都会刷新 ctime 而不动 mtime，而 /etc 下的文件被 chmod
// 过在服务器上是常态——那条判据恒命中，每台机器稳定产出一批 20 分。
func TestApplyTimestompSignalsQuietOnNormalFile(t *testing.T) {
	cases := map[string]FileTimeSet{
		// 正常写入：mtime 与 ctime 同时刷新。
		"正常写入": {Mod: mk(-3 * time.Hour), Change: mk(-3 * time.Hour)},
		// 改完内容后又 chmod：ctime 比 mtime 新，但差距远小于容差阈值。
		"写入后 chmod": {Mod: mk(-3 * time.Hour), Change: mk(-2 * time.Hour)},
		// 很久没动过的出厂配置，之后被 restorecon 重打过标签。
		"重打标签": {Mod: mk(-400 * 24 * time.Hour), Change: mk(-395 * 24 * time.Hour)},
	}
	for name, times := range cases {
		var r shared.RiskAccumulator
		item := model.FileTimelineItem{Path: "/etc/hosts"}
		ApplyTimestompSignals(&item, &r, times, tsNow, false)
		if item.Timestomp {
			t.Errorf("[%s] 被误标为时间戳篡改", name)
		}
		if _, score, reasons := r.Result(); score > 0 {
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
	times := FileTimeSet{Mod: mk(-400 * 24 * time.Hour), Change: mk(-24 * time.Hour)}

	var rPkg shared.RiskAccumulator
	pkg := model.FileTimelineItem{Path: "/etc/ssh/sshd_config"}
	ApplyTimestompSignals(&pkg, &rPkg, times, tsNow, true)
	if pkg.Timestomp {
		t.Error("解包造成的时间倒挂被标为时间戳篡改，时间轴会按 ctime 重排整个 /etc")
	}
	_, pkgScore, _ := rPkg.Result()
	if pkgScore >= shared.RiskMediumMin {
		t.Errorf("解包倒挂给了 %d 分（≥%d 即 medium），每台容器化机器都会产出几十条",
			pkgScore, shared.RiskMediumMin)
	}

	// 同样的时间戳，pkgManaged=false 时必须仍按高分上报——否则这个参数就成了
	// 一刀切的关闭开关，真正的 mtime 回写也跟着被放过。
	var rRaw shared.RiskAccumulator
	raw := model.FileTimelineItem{Path: "/opt/app/config.yml"}
	ApplyTimestompSignals(&raw, &rRaw, times, tsNow, false)
	if !raw.Timestomp {
		t.Error("pkgManaged=false 时未标 Timestomp，该参数被当成了全局开关")
	}
	if _, rawScore, _ := rRaw.Result(); rawScore < shared.RiskMediumMin {
		t.Errorf("pkgManaged=false 只给了 %d 分，达不到 medium", rawScore)
	}
}

func TestScoreTimelineFileEtcOwnership(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("当前平台 StatTimes 不提供 ctime/birthtime 参照物，无法测试真实文件时间倒挂")
	}
	dir := t.TempDir()
	sample := filepath.Join(dir, "backdoor")
	if err := os.WriteFile(sample, []byte("* * * * * root /bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldMod := time.Now().AddDate(-2, 0, 0).Truncate(time.Second)
	if err := os.Chtimes(sample, oldMod, oldMod); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(sample)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cutoff := now.AddDate(0, 0, -1)
	owned := map[string]bool{
		"/etc/adduser.conf": true,
	}

	// 归属软件包的 /etc 文件在解包后 mtime << ctime 不应误报 timestomp。
	if _, ok := scoreTimelineFile("/etc/adduser.conf", info, now, cutoff, map[string]string{}, owned); ok {
		t.Error("归属软件包的 /etc/adduser.conf 解包倒挂不应进入时间线")
	}

	// 不归属任何软件包的 /etc 持久化文件（如 /etc/cron.d/evil）即使被 touch -r 回写为普通旧时间，
	// 仍须靠 ctime 矛盾被检出。
	item, ok := scoreTimelineFile("/etc/cron.d/evil-backdoor", info, now, cutoff, map[string]string{}, owned)
	if !ok {
		t.Fatal("未归属软件包的 /etc/cron.d/evil-backdoor 被回写为普通旧时间后漏检")
	}
	if !item.Timestomp || item.RiskScore < shared.RiskMediumMin {
		t.Errorf("未归属软件包的回写文件应标 Timestomp 且 >=Medium，得到 timestomp=%v score=%d", item.Timestomp, item.RiskScore)
	}
}
