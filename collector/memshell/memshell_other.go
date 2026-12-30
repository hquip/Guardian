//go:build !windows && !linux

package memshell

import (
	"guardian/model"
)

func forProcMemChunks(pid int32, fn func([]byte, bool)) memScanDiag {
	return memScanDiag{status: model.SourceMissingDep, detail: "当前平台未实现进程内存读取"}
}

func memRuntimeEnv(pid int32) []string { return nil }
