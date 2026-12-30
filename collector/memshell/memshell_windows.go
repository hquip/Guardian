//go:build windows

package memshell

import (
	"errors"
	"fmt"
	"io"
	"unsafe"

	"golang.org/x/sys/windows"

	"guardian/model"
)

// 额外内存保护常量。
const (
	pageGuardFlag = 0x100
	pageNoAccess  = 0x01
)

// forProcMemChunks 遍历进程可读已提交内存，分块回调 fn(chunk, 是否私有内存)。供内存马签名扫描
// 与 YARA 内存规则共用。
func forProcMemChunks(pid int32, fn func(buf []byte, private bool)) memScanDiag {
	h, err := windows.OpenProcess(procQueryInformation|procVMRead, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return memScanDiag{status: model.SourceNotFound, detail: "进程已退出"}
		}
		return memReadOpenError(fmt.Errorf("OpenProcess(VM_READ) 失败（可能需要管理员权限或 SeDebugPrivilege）: %w", err))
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
	var lastErr error
	cappedRegions := 0
	i := 0
	for ; i < 200000 && scanned < maxScan; i++ {
		ret, _, err := procVirtualQueryEx.Call(uintptr(h), addr, uintptr(unsafe.Pointer(&mbi)), unsafe.Sizeof(mbi))
		if ret == 0 || mbi.RegionSize == 0 {
			if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
				lastErr = err
			}
			break
		}
		prot := mbi.Protect & 0xff
		readable := mbi.State == memCommit && prot != 0 && prot != pageNoAccess && (mbi.Protect&pageGuardFlag == 0)
		if readable {
			priv := mbi.Type == memPrivate
			region := mbi.RegionSize
			if region > maxRegion {
				region = maxRegion
				cappedRegions++
			}
			for off := uintptr(0); off < region && scanned < maxScan; {
				toRead := min(uintptr(len(buf)), region-off)
				if int64(toRead) > maxScan-scanned {
					toRead = uintptr(maxScan - scanned)
				}
				var n uintptr
				err := windows.ReadProcessMemory(h, mbi.BaseAddress+off, &buf[0], toRead, &n)
				if n > 0 {
					scanned += int64(n)
					fn(buf[:n], priv)
				}
				if err != nil {
					lastErr = err
				} else if n < toRead {
					lastErr = io.ErrUnexpectedEOF
				}
				if toRead < uintptr(len(buf)) {
					break
				}
				off += toRead - overlap
			}
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return memReadResult(scanned, maxScan, cappedRegions, i == 200000, lastErr)
}

func memRuntimeEnv(pid int32) []string { return nil }

// feedProcMem 把进程内存分块喂给 YARA 内存规则累加器（-yara-mem）。
func feedProcMem(pid int32, acc *ruleMemAcc) {
	forProcMemChunks(pid, func(buf []byte, _ bool) { acc.feed(buf) })
}
