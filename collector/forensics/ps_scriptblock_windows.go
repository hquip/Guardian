//go:build windows

package forensics

import (
	"errors"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// psSBLPolicyKey 脚本块日志的组策略位置，与 hardening_windows.go 查的是同一处。
const psSBLPolicyKey = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`

// psLoggingNotice 在脚本块日志未开启（或状态未知）时产出一条说明项。
//
// 这条记录存在的理由和 usbAccessDeniedNotice 一样：ScriptBlockLogging 没开的机器上，
// 这个维度几乎必然是空的，而使用者看到空白会当成「查过了，没有可疑脚本执行」并据此定案。
// 实际上那是一片取证盲区——而且是补不回来的：现在去开策略也追不回过去执行过什么。
//
// 加固审计（CollectHardeningWin）已经检查同一个注册表项，但它产出在「自启/持久化」
// 维度里、措辞是「建议整改」。看日志审计发现一片空白的人不会跑到另一个维度去找原因，
// 所以这条说明必须出现在结论旁边，而不是留给使用者自己串联。
func psLoggingNotice(found int) (model.EventLogItem, bool) {
	enabled, known := psScriptBlockLoggingEnabled()
	if known && enabled {
		return model.EventLogItem{}, false // 日志已开启，空结果是有效的阴性结论
	}

	var r shared.RiskAccumulator
	if known {
		r.Add(30, "本机未开启 PowerShell 脚本块日志（"+psSBLPolicyKey+
			" 的 EnableScriptBlockLogging 未置 1），脚本执行痕迹存在取证盲区")
	} else {
		r.Add(30, "无法确认本机是否开启 PowerShell 脚本块日志（读取 "+psSBLPolicyKey+
			" 失败，通常是权限不足），脚本执行痕迹的完整性无法判断")
	}
	// 未开启时并非完全没有留痕，说清剩下的是哪一部分，才谈得上让人估计盲区有多大。
	r.Add(0, "未开启时仅 Windows 内置可疑判定命中的脚本会以 Warning 级别写入 4104，"+
		"常规脚本执行（含攻击者的正常语法脚本）完全无记录")
	if found > 0 {
		r.Add(0, "本次仍采集到 "+shared.Itoa(found)+" 条脚本块记录，但那只是上述 Warning 部分，不是全量")
	} else {
		r.Add(0, "本次未采集到任何脚本块记录，该结果为「无从查证」而非「无可疑脚本」")
	}
	r.Add(0, "补开策略追不回历史记录；如需回溯，可查 "+psOperationalChannel+
		" 的 4103（管道执行）与 Windows PowerShell 通道的 400/800（引擎启动）作为替代线索")

	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:     psChannelLabel,
		EventID:     psEventScriptBlock,
		Category:    "脚本块日志未开启",
		Detail:      "PowerShell 脚本块日志（4104）未启用或状态未知，本维度存在取证盲区",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}, true
}

// psScriptBlockLoggingEnabled 读组策略判断脚本块日志是否开启。
// known 为 false 表示读不到——这与「读到了、是关闭的」结论不同，措辞上必须区分开。
func psScriptBlockLoggingEnabled() (enabled, known bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, psSBLPolicyKey, registry.QUERY_VALUE)
	if err != nil {
		// 键不存在就是没配过这条策略，等于未开启——这是明确的结论，不是「未知」。
		if errors.Is(err, registry.ErrNotExist) {
			return false, true
		}
		return false, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("EnableScriptBlockLogging")
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, true
		}
		return false, false
	}
	return v == 1, true
}
