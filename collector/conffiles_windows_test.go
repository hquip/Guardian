//go:build windows

package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWinSensitiveConfigSpecs(t *testing.T) {
	specs, tasksRoot, _ := winSensitiveConfigSpecs()
	if len(specs) == 0 {
		t.Fatal("敏感配置清单为空——Windows 上每台机器至少有 hosts")
	}
	if !strings.HasSuffix(strings.ToLower(tasksRoot), `system32\tasks`) {
		t.Errorf("tasksRoot 推断错误: %q", tasksRoot)
	}

	var hasHosts bool
	labels := map[string]int{}
	for _, s := range specs {
		if s.label == "" {
			t.Errorf("路径 %q 没有标签，报告里会显示成裸路径", s.path)
		}
		if !filepath.IsAbs(s.path) {
			t.Errorf("路径不是绝对路径: %q", s.path)
		}
		if strings.HasSuffix(strings.ToLower(s.path), `drivers\etc\hosts`) {
			hasHosts = true
		}
		labels[s.label]++
		// recentOnly 会让基线条目彻底消失。只有出厂条目数量大、「它存在」本身
		// 不含信息的位置才该开——目前只有计划任务。多开一个就是静默漏报。
		if s.recentOnly && s.label != "计划任务" {
			t.Errorf("%q(%s) 开了 recentOnly，会让它的基线条目消失", s.path, s.label)
		}
	}
	if !hasHosts {
		t.Error("清单里没有 hosts——DNS 劫持是最基础的排查项")
	}
	for _, want := range []string{"解析/DNS 配置", "组策略启动脚本", "SSH 授权公钥", "IIS 站点配置", "PowerShell 启动配置", "开机自启目录"} {
		if labels[want] == 0 {
			t.Errorf("清单缺少「%s」类别", want)
		}
	}
}

// TestWinSpecsExcludeAlwaysChangingFiles 守的是实机验证逼出来的两条删除。
//
// 这两个文件每台机器都在不停被写，「近 30 天被修改」在它们身上恒真：
//   - WMI 仓库 OBJECTS.DATA：任何 WMI 查询、性能计数器、软件安装都会碰它，mtime 就是几分钟前
//   - 组策略 gpt.ini：版本号文件，每次 gpupdate 重写，域环境默认 90 分钟一次
//
// 恒真的判据零信息量，却会每台机器稳定产出 40 分 medium，把同一批里真正有意义的
// 改动（hosts、authorized_keys、scripts.ini）稀释掉。谁再把它们加回来，这里变红。
func TestWinSpecsExcludeAlwaysChangingFiles(t *testing.T) {
	specs, _, _ := winSensitiveConfigSpecs()
	for _, s := range specs {
		low := strings.ToLower(s.path)
		if strings.HasSuffix(low, `wbem\repository\objects.data`) {
			t.Errorf("WMI 仓库 OBJECTS.DATA 又被加回清单：它的 mtime 恒为近期，每台机器必然误报\n  正确做法是查 root\\subscription 下的 __EventFilter / __EventConsumer 实例")
		}
		if strings.HasSuffix(low, `grouppolicy\gpt.ini`) {
			t.Errorf("组策略 gpt.ini 又被加回清单：gpupdate 每次都重写它，域环境里必然误报")
		}
	}
}

// TestWinTaskAccessNoticeIsExplicit 守的是权限不足下的静默判负。
//
// \System32\Tasks 在非管理员身份下整个目录 ReadDir 就是 Access is denied，一个文件
// 也拿不到。原实现把 Walk 的错误吞掉、静默返回空清单——「权限不够所以没查」和
// 「这台机器一个可疑计划任务都没有」在报告里长得完全一样，而计划任务是这份清单里
// 最重要的持久化落点。
func TestWinTaskAccessNoticeIsExplicit(t *testing.T) {
	it := winTaskAccessNotice(`C:\WINDOWS\System32\Tasks`, 0, 1)
	if it.RiskScore <= 0 {
		t.Error("声明条目分数为 0，会被当成无关信息滤掉")
	}
	joined := strings.Join(it.RiskReasons, " ")
	// 必须说清三件事：没采到、不能当排除依据、怎么补。
	for _, want := range []string{"未采集", "不能作为排除依据", "管理员"} {
		if !strings.Contains(joined, want) {
			t.Errorf("声明缺少「%s」：%s", want, joined)
		}
	}
	if it.Name == "" || it.Path == "" {
		t.Errorf("声明条目缺少定位信息: %+v", it)
	}

	// 目录不存在时不该出权限声明——那是路径推断错了或精简版系统，不是权限问题。
	if paths, errs := winTaskFiles(filepath.Join(t.TempDir(), "no-such")); paths != nil || errs != 0 {
		t.Errorf("目录不存在时应返回 (nil, 0)，实际 (%v, %d)", paths, errs)
	}
}

func TestWinUserProfilesExcludesTemplates(t *testing.T) {
	for _, p := range winUserProfiles() {
		base := strings.ToLower(filepath.Base(p))
		for _, bad := range []string{"public", "default", "default user", "all users"} {
			if base == bad {
				t.Errorf("%q 是模板/联结点目录，应被排除", p)
			}
		}
	}
}

func TestWinTaskFilesRespectsCap(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "Microsoft", "Windows", "Fake")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// 递归是必需的：schtasks /TN "\Microsoft\Windows\xxx\evil" 能把任务塞进
	// 出厂任务的子目录里冒充系统任务，那正是要看到改动时间的地方。
	deep := filepath.Join(sub, "EvilTask")
	if err := os.WriteFile(deep, []byte("<Task/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "RootTask"), []byte("<Task/>"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, readErrs := winTaskFiles(dir)
	if len(got) != 2 {
		t.Fatalf("应找到 2 个任务文件（含深层目录里的），实际 %d: %v", len(got), got)
	}
	if readErrs != 0 {
		t.Errorf("可读目录不该报读取错误，实际 %d 次", readErrs)
	}
	var foundDeep bool
	for _, p := range got {
		if p == deep {
			foundDeep = true
		}
	}
	if !foundDeep {
		t.Error("没有递归到子目录——冒充系统任务的会被漏掉")
	}
}

// TestCollectConfigTimelineOnRealMachine 在真机上跑一遍。
//
// 这一维度原先在 Windows 上是 `return nil`，而 coverage 的维度表声称「文件时间线」
// 全平台支持——报告照样出，只是这一段永远是空的。这个测试守的就是那种静默失效：
// hosts 文件每台 Windows 都有，采到 0 条只可能是实现被改回空壳或路径清单全错。
func TestCollectConfigTimelineOnRealMachine(t *testing.T) {
	got := CollectConfigTimeline(30)
	if len(got) == 0 {
		t.Fatal("真机上采到 0 条——hosts 必然存在，这是空壳实现的症状")
	}

	var hasHosts bool
	for _, it := range got {
		if strings.EqualFold(it.Name, "hosts") {
			hasHosts = true
		}
		if it.Path == "" || it.RiskScore <= 0 || len(it.RiskReasons) == 0 {
			t.Errorf("条目字段不完整: %+v", it)
		}
		// 采集受限声明描述的是一个缺口，不是一次文件改动，没有对应的改动时刻——
		// 给它编一个时间就是伪造证据。其余条目必须有时间，否则进不了统一时间轴。
		if isCollectionNotice(it) {
			continue
		}
		if it.ModTime == "" || it.ModUnix <= 0 {
			t.Errorf("条目缺少时间: %+v", it)
		}
	}
	if !hasHosts {
		t.Error("结果里没有 hosts")
	}

	// 计划任务走 recentOnly 就是为了挡住这个：出厂两百多个任务定义按基线上报，
	// 会把时间线的 timelineMaxItems 配额吃光，真信号被挤到截断线外面。
	if len(got) > 300 {
		t.Errorf("条目数 %d 过多，疑似把出厂计划任务按基线灌进来了", len(got))
	}

	// 排序：高分在前，同分按时间新的在前。
	for i := 1; i < len(got); i++ {
		if got[i-1].RiskScore < got[i].RiskScore {
			t.Errorf("未按风险分降序: 第 %d 条 %d 分 < 第 %d 条 %d 分",
				i-1, got[i-1].RiskScore, i, got[i].RiskScore)
			break
		}
	}
}
