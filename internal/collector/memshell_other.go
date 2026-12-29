//go:build !windows && !linux

package collector

// scanMemShell 内存马签名扫描目前仅在 Windows / Linux 上实现，其它平台返回空并声明依赖缺失。
func scanMemShell(pid int32) ([]string, int, memScanDiag) {
	return nil, 0, memScanDiag{status: SourceMissingDep, detail: "当前平台未实现进程内存读取"}
}

// feedProcMem 进程内存读取目前仅在 Windows / Linux 上实现，其它平台为空操作。
func feedProcMem(pid int32, acc *ruleMemAcc) {}
