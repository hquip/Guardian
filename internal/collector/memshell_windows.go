//go:build windows

package collector

import (
	"bytes"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 额外内存保护常量。
const (
	pageGuardFlag = 0x100
	pageNoAccess  = 0x01
)

// scanMemShell 读取进程可读已提交内存，匹配内存马家族签名，并统计私有内存里的 CAFEBABE
// (动态定义的 Java 类，信息量参考)。仅对内存马高发载体进程调用。无 VM_READ 权限时静默返回。
// 返回：命中标签、私有内存动态类(CAFEBABE)计数。
// forProcMemChunks 遍历进程可读已提交内存，分块回调 fn(chunk, 是否私有内存)。供内存马签名扫描
// 与 YARA 内存规则共用。无 VM_READ 权限时静默返回。
func forProcMemChunks(pid int32, fn func(buf []byte, private bool)) {
	h, err := windows.OpenProcess(procQueryInformation|procVMRead, false, uint32(pid))
	if err != nil {
		return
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
}

func scanMemShell(pid int32) ([]string, int) {
	hits := map[string]bool{}
	dyn := 0
	forProcMemChunks(pid, func(buf []byte, private bool) {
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
	return out, dyn
}

// feedProcMem 把进程内存分块喂给 YARA 内存规则累加器（-yara-mem）。
func feedProcMem(pid int32, acc *ruleMemAcc) {
	forProcMemChunks(pid, func(buf []byte, _ bool) { acc.feed(buf) })
}
