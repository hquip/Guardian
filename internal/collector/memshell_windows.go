//go:build windows

package collector

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 额外内存保护常量。
const (
	pageGuardFlag = 0x100
	pageNoAccess  = 0x01
)

// forProcMemChunks 遍历进程可读已提交内存，分块回调 fn(chunk, 是否私有内存)。供内存马签名扫描
// 与 YARA 内存规则共用，并返回本次内存读取的真实状态。
func forProcMemChunks(pid int32, fn func(buf []byte, private bool)) memScanDiag {
	h, err := windows.OpenProcess(procQueryInformation|procVMRead, false, uint32(pid))
	if err != nil {
		if errors.Is(err, os.ErrPermission) || err == windows.ERROR_ACCESS_DENIED {
			return memScanDiag{status: SourceNoPermission, detail: fmt.Sprintf("OpenProcess(VM_READ) 权限不足（需管理员或 SeDebugPrivilege）：%v", err)}
		}
		return memScanDiag{status: SourceNotFound, detail: fmt.Sprintf("无法打开进程句柄：%v", err)}
	}
	defer windows.CloseHandle(h)

	buf := make([]byte, 4*1024*1024) // 4MB 分块
	maxScan := memScanLimitBytes()
	const (
		maxRegion = uintptr(128) * 1024 * 1024 // 单内存区最多扫 128MB
		overlap   = uintptr(64)                // 块间重叠，避免签名跨块漏匹配
	)
	var mbi memoryBasicInformation
	var addr uintptr
	var scanned int64
	regionCapped := 0
	for i := 0; i < 200000 && scanned < maxScan; i++ {
		ret, _, _ := procVirtualQueryEx.Call(uintptr(h), addr, uintptr(unsafe.Pointer(&mbi)), unsafe.Sizeof(mbi))
		if ret == 0 || mbi.RegionSize == 0 {
			break
		}
		prot := mbi.Protect & 0xff
		readable := mbi.State == memCommit && prot != 0 && prot != pageNoAccess && (mbi.Protect&pageGuardFlag == 0)
		if readable {
			priv := mbi.Type == memPrivate
			region := mbi.RegionSize
			if region > maxRegion {
				region = maxRegion
				regionCapped++
			}
			for off := uintptr(0); off < region && scanned < maxScan; {
				toRead := uintptr(len(buf))
				if off+toRead > region {
					toRead = region - off
				}
				var n uintptr
				if windows.ReadProcessMemory(h, mbi.BaseAddress+off, &buf[0], toRead, &n) == nil && n > 0 {
					scanned += int64(n)
					fn(buf[:n], priv)
				}
				if toRead < uintptr(len(buf)) {
					break
				}
				off += toRead - overlap
			}
		}
		next := addr + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	if scanned >= maxScan {
		return memScanDiag{
			status: SourceHitLimit,
			bytes:  scanned,
			detail: fmt.Sprintf("已扫描 %dMB，达到单进程内存扫描上限（可用 -mem-limit 调大）", maxScan/(1024*1024)),
		}
	}
	if regionCapped > 0 {
		return memScanDiag{
			status: SourceHitLimit,
			bytes:  scanned,
			detail: fmt.Sprintf("有 %d 个内存区超过单区 128MB 上限，尾部未扫描", regionCapped),
		}
	}
	return memScanDiag{status: SourceRead, bytes: scanned}
}

func scanMemShell(pid int32) ([]string, int, memScanDiag) {
	hits := map[string]bool{}
	dyn := 0
	diag := forProcMemChunks(pid, func(buf []byte, private bool) {
		for _, lbl := range searchMemShellSigs(buf) {
			hits[lbl] = true
		}
		if private {
			dyn += bytes.Count(buf, cafeMagic)
		}
	})
	out := make([]string, 0, len(hits))
	for k := range hits {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, dyn, diag
}

// feedProcMem 把进程内存分块喂给 YARA 内存规则累加器（-yara-mem）。
func feedProcMem(pid int32, acc *ruleMemAcc) {
	_ = forProcMemChunks(pid, func(buf []byte, _ bool) { acc.feed(buf) })
}
