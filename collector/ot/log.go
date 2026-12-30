package ot

import (
	"bufio"
	"io"
	"regexp"
	"strings"

	"guardian/model"
)

const maxLog = 8 << 20

type logRule struct {
	category, detail string
	match            *regexp.Regexp
	threshold        int
}

var logRules = []logRule{
	{"unauthorized-program-transfer", "日志记录未授权的 PLC 程序传输", regexp.MustCompile(`(?:unauthori[sz]ed|without authori[sz]ation|access denied).{0,120}(?:upload|download)|(?:upload|download).{0,120}(?:unauthori[sz]ed|without authori[sz]ation|access denied)`), 1},
	{"unsafe-plc-mode", "日志记录 PLC 停止、紧急停机或切换到 PROGRAM 模式", regexp.MustCompile(`\bplc\s+(?:stop(?:ped)?|emergency (?:halt|stop))\b|\bemergency (?:halt|stop)\b|\b(?:switched|switch(?:ing)?|chang(?:e[ds]?|ing)|transition(?:ed|ing)?)\b.{0,60}\bto\s+(?:program|stop)\b`), 1},
	{"anonymous-write", "日志记录匿名写入尝试", regexp.MustCompile(`\banonymous\b.{0,120}\b(?:write|writing)\b|\bwrite\b.{0,120}\banonymous\b`), 1},
	{"authentication-failures", "日志记录反复的认证失败", regexp.MustCompile(`\b(?:authentication|login|logon)\s+(?:failed|failure)|\b(?:failed|invalid)\s+(?:authentication|login|logon|credentials)\b`), 3},
	{"unauthorized-writes", "日志记录反复的未授权寄存器或线圈写入", regexp.MustCompile(`\b(?:unauthori[sz]ed|denied)\b.{0,120}\b(?:write|writing)\b.{0,80}\b(?:registers?|coils?)\b|\b(?:registers?|coils?|write)\b.{0,80}\b(?:registers?|coils?|write)\b.{0,120}\b(?:unauthori[sz]ed|denied)\b`), 3},
	{"configuration-tampering", "日志记录未经授权的配置变更或篡改", regexp.MustCompile(`\bconfig(?:uration)?\b.{0,100}\b(?:tamper(?:ed|ing)?|unauthori[sz]ed)\b|\b(?:tamper(?:ed|ing)?|unauthori[sz]ed)\b.{0,100}\bconfig(?:uration)?\b`), 1},
}

func inspectLog(info *model.IndustrialInfo, src model.SourceScope, path string) {
	f, err := openRegular(path)
	if err != nil {
		recordErr(src, path, err)
		return
	}
	defer f.Close()
	reader := &io.LimitedReader{R: f, N: maxLog + 1}
	lines := bufio.NewScanner(reader)
	lines.Buffer(make([]byte, 16<<10), 256<<10)
	counts := make([]int, len(logRules))
	line := 0
	for lines.Scan() {
		line++
		text := strings.ToLower(lines.Text())
		for i, rule := range logRules {
			if counts[i] >= rule.threshold || !rule.match.MatchString(text) {
				continue
			}
			counts[i]++
			if counts[i] == rule.threshold {
				info.LogAlerts = append(info.LogAlerts, model.OTLogAlert{
					Path: path, Line: line, Category: rule.category, Detail: rule.detail, RiskLevel: model.RiskHigh,
				})
				addFinding(info, rule.category, path, rule.detail, model.RiskHigh)
			}
		}
	}
	switch {
	case reader.N == 0:
		src.HitLimit(path, line, "OT 日志超过 8 MiB 读取上限")
	case lines.Err() != nil:
		recordErr(src, path, lines.Err())
	default:
		src.Read(path, line, "已检查 OT 日志")
	}
}
