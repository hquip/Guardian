//go:build windows

package forensics

import (
	"errors"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// wlDetectScriptBlock 把 4104 事件转成判定输入，判定本身在 ps_scriptblock_parse.go 里。
//
// 这里刻意只做字段提取而不夹带任何判据：签名匹配、混淆打分、分片合并全在不带平台标签
// 的那一侧，可以拿真实恶意脚本样本在任何开发机上跑测试。放在这个文件里的每一行都只能
// 靠上真机验证，所以要尽量少。
func wlDetectScriptBlock(evts []rawWinEvent) []model.EventLogItem {
	blocks := make([]psScriptBlock, 0, len(evts))
	truncated := 0
	for _, e := range evts {
		script := wlData(e, psFieldScriptText)
		if script == "" {
			continue
		}
		trueLen := psAtoi(wlData(e, psFieldTextLen))
		if trueLen > psScriptTextLimit {
			truncated++
		}
		blocks = append(blocks, psScriptBlock{
			Time:     e.Time,
			Script:   script,
			Path:     wlData(e, psFieldPath),
			BlockID:  wlData(e, psFieldBlockID),
			MsgNum:   psAtoi(wlData(e, psFieldMsgNum)),
			MsgTotal: psAtoi(wlData(e, psFieldMsgTotal)),
			TrueLen:  trueLen,
			// 采集侧把 Level 塞进同一个 map（见 runWinEventQuery 的 _emitps）。
			// Warning 表示这条记录是 Windows 内置的可疑脚本判定写下的——那条通道
			// 在没开 ScriptBlockLogging 的机器上也有内容。
			Warning: strings.TrimSpace(wlData(e, psFieldLevel)) == strconv.Itoa(psLevelWarning),
		})
	}
	if truncated > 0 {
		shared.SourceFor(model.DimLogAudit, "Windows 事件日志").HitLimit(
			"PowerShell 脚本块正文", truncated, "部分事件仅检查了正文前 "+strconv.Itoa(psScriptTextLimit)+" 个字符")
	}
	return psScriptBlockItems(blocks)
}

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

// psAtoi 宽松地把字段转成整数，非数字或空串返回 0。
// 这几个字段（MessageNumber/MessageTotal/_len）缺失时判定侧都有对应的退路，
// 所以解析失败按 0 处理，不必区分「没有这个字段」和「值是 0」。
func psAtoi(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}
