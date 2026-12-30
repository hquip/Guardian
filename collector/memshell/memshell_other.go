//go:build !windows && !linux

package memshell

import (
	"guardian/model"
)

func forProcMemChunks(pid int32, fn func([]byte, bool)) memScanDiag {
	return memScanDiag{status: model.SourceMissingDep, detail: "当前平台未实现进程内存读取"}
}

func memRuntimeEnv(pid int32) []string { return nil }

// feedProcMem 进程内存读取目前仅在 Windows / Linux 上实现，其它平台为空操作。
func feedProcMem(pid int32, acc *ruleMemAcc) {}
