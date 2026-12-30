//go:build !linux

package memshell

import (
	"guardian/model"
)

func inspectPHPScriptFD(int32) (runtimeEvidence, bool) {
	return runtimeEvidence{state: model.SourceUnsupported, detail: "PHP 脚本描述符检查仅支持 Linux"}, false
}

func inspectRuntime(int32, memRuntime, []string, []string) runtimeEvidence {
	return runtimeEvidence{state: model.SourceUnsupported, detail: "运行时深度枚举仅支持 Linux"}
}
