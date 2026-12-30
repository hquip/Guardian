//go:build windows

package forensics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
)

// writeRecycleFixture 在 dir 下造一对 $I/$R 文件。data 为 false 时只造 $I，
// 用于模拟内容已被磁盘清理回收、只剩元数据的记录。
func writeRecycleFixture(t *testing.T, dir, stem, path string, ver uint64, data bool) {
	t.Helper()
	b := buildRecycleIndex(t, ver, 4096, recycleTestFiletime(t, "2026-03-14 03:22:10"), path)
	if err := os.WriteFile(filepath.Join(dir, "$I"+stem), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if data {
		if err := os.WriteFile(filepath.Join(dir, "$R"+stem), []byte("payload"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestScanRecycleRootEndToEnd 串起「读文件 → 解析 → 判定 → 产出条目」这条链。
//
// 单独测这一段是因为实机验证覆盖不到它：本机回收站里 230 条记录全是正常删除，
// 「产出条目」这个分支一次都没执行过。解析器和判定各自都有测试，但把它们接错——
// 比如 $R 配对时忘了转小写、或者判定返回 0 分却仍然产出条目——两边的测试都发现不了。
func TestScanRecycleRootEndToEnd(t *testing.T) {
	root := t.TempDir()
	sidDir := filepath.Join(root, "S-1-5-21-1111111111-2222222222-3333333333-1001")
	if err := os.MkdirAll(sidDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 两条该上报的：事件日志（内容还在）、攻击工具（内容已被回收）。
	writeRecycleFixture(t, sidDir, "EVTX01.evtx", `C:\Windows\System32\winevt\Logs\Security.evtx`, 2, true)
	writeRecycleFixture(t, sidDir, "TOOL02.exe", `C:\Users\admin\Downloads\mimikatz.exe`, 1, false)
	// 三条不该上报的正常删除。
	writeRecycleFixture(t, sidDir, "DOC03.docx", `C:\Users\zhangsan\Desktop\会议纪要.docx`, 2, true)
	writeRecycleFixture(t, sidDir, "SETUP04.exe", `C:\Users\zhangsan\Downloads\chrome_setup.exe`, 2, false)
	writeRecycleFixture(t, sidDir, "LOG05.log", `C:\Program Files\App\uninstall.log`, 1, true)
	// 干扰项：孤立的 $R、非 $I 文件、子目录，都不该被当成记录。
	if err := os.WriteFile(filepath.Join(sidDir, "$RSTRAY.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sidDir, "desktop.ini"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sidDir, "$IBAD06.txt"), []byte("truncated"), 0o600); err != nil {
		t.Fatal(err) // 畸形 $I：必须被跳过而不是让整个目录的扫描中断
	}
	if err := os.MkdirAll(filepath.Join(sidDir, "$IDIR07"), 0o700); err != nil {
		t.Fatal(err)
	}

	items, denied := scanRecycleRoot(root)
	if len(denied) != 0 {
		t.Errorf("不该有受限目录：%v", denied)
	}
	if len(items) != 2 {
		var got []string
		for _, it := range items {
			got = append(got, it.Detail)
		}
		t.Fatalf("产出 %d 条，want 2：\n%s", len(items), strings.Join(got, "\n"))
	}

	all := strings.Join([]string{items[0].Detail, items[1].Detail}, "\n")
	for _, want := range []string{"Security.evtx", "mimikatz.exe"} {
		if !strings.Contains(all, want) {
			t.Errorf("缺少对 %s 的上报：\n%s", want, all)
		}
	}
	for _, notWant := range []string{"会议纪要", "chrome_setup", "uninstall.log"} {
		if strings.Contains(all, notWant) {
			t.Errorf("正常删除被上报了（%s）：\n%s", notWant, all)
		}
	}

	for _, it := range items {
		if it.Channel != "$Recycle.Bin" || it.Category != "文件删除痕迹" {
			t.Errorf("字段不完整：channel=%q category=%q", it.Channel, it.Category)
		}
		if it.Time == "" {
			t.Errorf("删除时间为空，条目无法进入攻击时间线：%s", it.Detail)
		}
		if it.RiskLevel != model.RiskHigh {
			t.Errorf("%s 判为 %s，删事件日志/攻击工具应为高危", it.Detail, it.RiskLevel)
		}
		// $I 自身路径必须带上：报告里给不出这个，人就没法回到现场核对原始记录。
		if !strings.Contains(it.Detail, sidDir) {
			t.Errorf("摘要未给出 $I 文件位置，无法人工复核：%s", it.Detail)
		}
	}

	// $R 配对要如实反映：一条内容还在（可还原），一条已被回收（只剩元数据）。
	joined := strings.Join(append(items[0].RiskReasons, items[1].RiskReasons...), " | ")
	if !strings.Contains(joined, "可完整还原") {
		t.Errorf("内容仍在的那条未说明可还原取证：%s", joined)
	}
	if !strings.Contains(joined, "无法还原") {
		t.Errorf("内容已丢失的那条未说明无法还原：%s", joined)
	}
}

// TestScanRecycleRootReportsUnreadableDirs 读不到的目录必须被报出来。
//
// 非管理员身份下别人账号的回收站一律读不到，而攻击者用的通常不是当前登录的账号。
// 静默跳过的话，「只查到了自己删的文件」会显示成「全机没有可疑删除」。
func TestScanRecycleRootReportsUnreadableDirs(t *testing.T) {
	// 用一个不存在的根目录：ReadDir 失败时整个根应被记为受限，而不是当成空回收站。
	items, denied := scanRecycleRoot(filepath.Join(t.TempDir(), "nonexistent"))
	if len(items) != 0 {
		t.Errorf("不存在的根目录不该产出条目：%v", items)
	}
	if len(denied) != 1 {
		t.Fatalf("受限目录数 = %d，want 1", len(denied))
	}

	notice := recycleAccessDeniedNotice(denied)
	if notice.RiskScore == 0 {
		t.Error("采集受限声明不能是 0 分，否则会被当成信息项忽略")
	}
	joined := strings.Join(notice.RiskReasons, " | ")
	// 这句是这条声明存在的全部意义：把「未采集」和「无记录」区分开。
	if !strings.Contains(joined, "未采集") || !strings.Contains(joined, "不能作为") {
		t.Errorf("声明必须点明这是「未采集」而非「无记录」：%s", joined)
	}
	if !strings.Contains(joined, "PsExec") {
		t.Errorf("声明应给出把这个维度补齐的具体跑法：%s", joined)
	}
}
