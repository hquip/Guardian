//go:build linux

package memshell

import (
	"encoding/json"
	"fmt"
	"strings"

	"guardian/model"
)

const runtimeResultLimit = 128 * 1024

func inspectRuntime(pid int32, rt memRuntime, args, env []string) runtimeEvidence {
	switch rt {
	case memRuntimeNode:
		return inspectNode(pid, args, env)
	case memRuntimePython:
		return inspectPython(pid)
	default:
		return runtimeEvidence{state: model.SourceUnsupported, detail: "未提供此运行时的深度枚举"}
	}
}

func parseRuntimeResult(runtime string, data []byte) runtimeEvidence {
	if len(data) > runtimeResultLimit {
		return runtimeEvidence{state: model.SourceHitLimit, detail: "运行时结果超过 128 KiB"}
	}
	var result struct {
		Hits           []string `json:"hits"`
		Limited        *bool    `json:"limited"`
		RouterAccessor bool     `json:"routerAccessor"`
	}
	if err := json.Unmarshal(data, &result); err != nil || result.Hits == nil || result.Limited == nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: "未收到有效的运行时检查结果"}
	}
	e := runtimeEvidence{state: model.SourceRead}
	seen := map[string]bool{}
	for _, hit := range result.Hits {
		hit = strings.TrimSpace(hit)
		if hit == "" || seen[hit] {
			continue
		}
		if len(e.hits) == 64 {
			e.state, e.detail = model.SourceHitLimit, "运行时结果超过 64 条"
			return e
		}
		seen[hit] = true
		label := []rune(hit)
		e.hits = append(e.hits, fmt.Sprintf("%s %q", runtime, string(label[:min(300, len(label))])))
	}
	if *result.Limited {
		e.state, e.detail = model.SourceHitLimit, "运行时枚举达到上限，结果可能不完整"
	} else if result.RouterAccessor {
		e.state, e.detail = model.SourceUnsupported, "未调用应用的 router getter；此路由栈未枚举"
	}
	return e
}
