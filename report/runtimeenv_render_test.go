package report

import (
	"strings"
	"testing"

	"guardian/model"
)

// 模板里对 .Res.Runtime 的引用只在 Execute 时才被校验：字段改名、方法删掉，
// html/template 会在渲染那一刻返回 error——而没人渲染的话，编译、vet、单元测试
// 全都是绿的。运行环境声明恰恰是「一旦不显示就没人会发现」的那种东西：它平时
// 就该是一行不起眼的字，缺了也不像出了故障。所以这里必须真渲染一次。

func TestHTMLRendersRuntimeEnvIsolated(t *testing.T) {
	res := model.ScanResult{
		Host: model.HostInfo{Hostname: "pod-abc"},
		Runtime: model.RuntimeEnv{
			Kind: "容器内", Platform: "Kubernetes", Isolated: true,
			Evidence: []string{"存在 /var/run/secrets/kubernetes.io/serviceaccount"},
			Scope:    []string{"本次结果描述的是这个 Kubernetes 内部的视野，不是宿主机。"},
		},
	}
	data, err := HTML(res)
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	body := string(data)
	for _, want := range []string{"容器内（Kubernetes）", "适用范围受此限制", "不是宿主机", "判定依据"} {
		if !strings.Contains(body, want) {
			t.Errorf("报告里没有出现 %q", want)
		}
	}

	// 声明必须排在统计卡片之前。放到数字后面就晚了：读的人会先把「进程 47」
	// 当成宿主机的进程总数，再往下才读到那 47 个其实是容器里的。
	if i, j := strings.Index(body, "适用范围受此限制"), strings.Index(body, `class="cards"`); i < 0 || j < 0 || i > j {
		t.Errorf("运行环境声明没有排在统计卡片之前（声明位置 %d，卡片位置 %d）", i, j)
	}
}

func TestHTMLRendersRuntimeEnvBlindspots(t *testing.T) {
	res := model.ScanResult{
		Runtime: model.RuntimeEnv{
			Kind:       "物理机",
			Scope:      []string{"未发现容器、WSL 等隔离环境的迹象，本次采集面向的是这台机器本身"},
			Blindspots: []string{"本机注册了 1 个 WSL 发行版：Ubuntu-22.04（WSL2）"},
		},
	}
	data, err := HTML(res)
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	body := string(data)
	if !strings.Contains(body, "Ubuntu-22.04") {
		t.Error("WSL 盲区声明没有渲染出来")
	}
	// 物理机不该挂警示横幅，否则每台正常机器都顶着一条黄色告警，真正受限的那次
	// 就没人当回事了。
	if strings.Contains(body, "适用范围受此限制") {
		t.Error("物理机上出现了「视野受限」的警示")
	}
}

// TestHTMLRendersMissingRuntimeEnv 旧版本导入的结果没有 Runtime 字段。
//
// 这时不能什么都不显示：一片空白读起来像「这里没什么好说的」，而实际情况是
// 「这份结果无法自证跑在哪儿」。本维度存在的全部意义就是不让人把「没查」读成
// 「没事」，它自己首先不能犯这个错。
func TestHTMLRendersMissingRuntimeEnv(t *testing.T) {
	data, err := HTML(model.ScanResult{Host: model.HostInfo{Hostname: "old"}})
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	if !strings.Contains(string(data), "未附运行环境声明") {
		t.Error("缺少 Runtime 字段时报告里一个字都没提")
	}
}

func TestHTMLRendersOfflineFindings(t *testing.T) {
	res := model.ScanResult{Runtime: model.RuntimeEnv{Kind: model.EnvOffline}}
	empty, err := HTML(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"离线内存异常", "离线发现", "关键系统命令完整性正常"} {
		if strings.Contains(string(empty), unwanted) {
			t.Errorf("empty offline report contains %q", unwanted)
		}
	}
	res.MemoryAnomalies = []model.MemoryAnomaly{{Kind: "unbacked-mapping", Address: 16, RiskLevel: model.RiskMedium}}
	res.Findings = []model.Finding{{Category: model.DimIntegrity, Title: "<mismatched entry>", RiskLevel: model.RiskHigh}}
	filled, err := HTML(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"离线内存异常（1）", "unbacked-mapping", "0x10", "离线发现（1）", "&lt;mismatched entry&gt;"} {
		if !strings.Contains(string(filled), want) {
			t.Errorf("offline report does not contain %q", want)
		}
	}
}
