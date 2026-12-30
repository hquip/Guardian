//go:build !linux && !windows

package memshell

// scanMemAnomaly 进程内存异常（内存马/注入）检测目前仅在 Windows / Linux 上实现，
// 其它平台返回空。
func ScanMemoryAnomalies(pid int32) ([]string, int) {
	return nil, 0
}
