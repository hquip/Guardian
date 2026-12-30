package model

import "strings"

// UnsupportedPart 一个在当前平台没有实现的采集片段。
//
// 进 JSON 与 TimedOutPart 同理：一份结果必须能自己说明哪里是空的、为什么空。
// 离线归档半年后再打开这份报告的人，没有别的办法知道当时那台机器上少查了什么。
type UnsupportedPart struct {
	Dimension string `json:"dimension"` // 归属维度，必须与 coverageDims 的 name 对齐
	Part      string `json:"part"`      // 采集片段名，与 scan.go 里 runPart 的 part 一致
	Reason    string `json:"reason"`    // 为什么没有，以及这块证据该从哪里找
}

// unsupportedByDim 按维度归拢缺口，供覆盖清单使用。
func unsupportedByDim(parts []UnsupportedPart) map[string][]UnsupportedPart {
	if len(parts) == 0 {
		return nil
	}
	m := make(map[string][]UnsupportedPart, len(parts))
	for _, p := range parts {
		m[p.Dimension] = append(m[p.Dimension], p)
	}
	return m
}

// MergeGapNote 把平台缺口说明并进该维度原有的说明里。
//
// 措辞刻意避开「重扫」「调大参数」这类补救话术：这里说的是本平台没有这项能力，
// 给出的必须是别的路子（换工具、换取证手段），而不是让人把同一件事再做一遍。
func MergeGapNote(base string, gaps []UnsupportedPart) string {
	if len(gaps) == 0 {
		return base
	}
	names := make([]string, 0, len(gaps))
	for _, g := range gaps {
		names = append(names, g.Part)
	}
	n := "本平台没有以下检查项，该维度的结果里不含它们对应的证据：" + strings.Join(names, "、") +
		"。这是能力边界，不是本次没查到——重扫或调大 -timeout 都不会让它们出现"
	for _, g := range gaps {
		if g.Reason != "" {
			n += "；" + g.Part + "：" + g.Reason
		}
	}
	if base == "" {
		return n
	}
	// 缺口在前、原有说明在后：读的人先要知道这个维度缺了哪一块，再看它平时管什么。
	// 措辞刻意避开 mergeTimeoutNote 的「常规覆盖说明」，两段都出现时才分得清层次。
	return n + "。本维度其余部分的覆盖范围：" + base
}
