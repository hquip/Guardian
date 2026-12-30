package memshell

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	"guardian/collector/shared"
	"guardian/model"
)

// memScanLimitMB 单进程内存扫描上限(MB)，可通过 SetMemScanLimitMB 调整（大堆服务器可调大）。
var memScanLimitMB int64 = 1536

// SetMemScanLimitMB 设置内存马扫描的单进程上限(MB)；<=0 用默认 1536。
func SetMemScanLimitMB(n int) {
	if n > 0 {
		atomic.StoreInt64(&memScanLimitMB, int64(n))
	}
}

func memScanLimitBytes() int64 { return atomic.LoadInt64(&memScanLimitMB) * 1024 * 1024 }

// memScanDiag 描述一次进程内存扫描的实际读取状态，用于避免把「无权限读内存」误报为「已扫描无特征」。
type memScanDiag struct {
	status model.SourceState
	detail string
	bytes  int64
}

func memReadOpenError(err error) memScanDiag {
	if state, ok := model.ClassifyFileErr(err); ok {
		return memScanDiag{status: state, detail: err.Error()}
	}
	return memScanDiag{status: model.SourceNoPermission, detail: "无法打开进程内存: " + err.Error()}
}

func memReadResult(scanned, maxScan int64, cappedRegions int, regionLimit bool, readErr error) memScanDiag {
	status := model.SourceRead
	details := []string{fmt.Sprintf("已读 %d 字节", scanned)}
	if scanned >= maxScan {
		status = model.SourceHitLimit
		details = append(details, "达到单进程内存扫描上限（可用 -mem-limit 调大）")
	}
	if cappedRegions > 0 {
		status = model.SourceHitLimit
		details = append(details, fmt.Sprintf("有 %d 个内存区超过单区 128MB 上限，尾部未扫描", cappedRegions))
	}
	if regionLimit {
		status = model.SourceHitLimit
		details = append(details, "达到内存区遍历上限")
	}
	if scanned == 0 || readErr != nil {
		if status != model.SourceHitLimit {
			status = model.SourceNoPermission
			if state, ok := model.ClassifyFileErr(readErr); scanned == 0 && ok {
				status = state
			}
		}
		if readErr != nil {
			details = append(details, "无法完整读取进程内存: "+readErr.Error())
		} else {
			details = append(details, "未读取到可扫描的内存")
		}
	}
	return memScanDiag{status: status, detail: strings.Join(details, "；"), bytes: scanned}
}

func scanMemShell(pid int32, rt memRuntime) (families, heuristics []string, phpBackdoor bool, dyn int, coverage memScanDiag) {
	family, heuristic := map[string]bool{}, map[string]bool{}
	coverage = forProcMemChunks(pid, func(buf []byte, private bool) {
		low := bytes.ToLower(buf)
		for _, lbl := range shared.MemShellFamilyHits(low) {
			family[lbl] = true
		}
		for _, lbl := range runtimeMemoryHits(rt, low) {
			heuristic[lbl] = true
		}
		if rt == memRuntimePHP && private && !phpBackdoor {
			phpBackdoor = phpMemoryBackdoorHit(low)
		}
		if private {
			dyn += bytes.Count(buf, shared.JavaClassMagic)
		}
	})
	for hit := range family {
		families = append(families, hit)
	}
	for hit := range heuristic {
		heuristics = append(heuristics, hit)
	}
	sort.Strings(families)
	sort.Strings(heuristics)
	return
}
