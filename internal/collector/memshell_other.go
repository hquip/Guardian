//go:build !windows && !linux

package collector

// scanMemShell 内存马签名扫描目前仅在 Windows / Linux 上实现，其它平台返回空。
func scanMemShell(pid int32) ([]string, int) { return nil, 0 }

// feedProcMem 进程内存读取目前仅在 Windows / Linux 上实现，其它平台为空操作。
func feedProcMem(pid int32, acc *ruleMemAcc) {}
