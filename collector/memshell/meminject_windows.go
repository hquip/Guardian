//go:build windows

package memshell

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"guardian/collector/forensics"
)

// Win32 内存常量（避免依赖 x/sys 版本是否导出）。
const (
	memCommit            = 0x1000
	memPrivate           = 0x20000
	memImage             = 0x1000000
	pageExecute          = 0x10
	pageExecuteRead      = 0x20
	pageExecuteReadWrite = 0x40
	pageExecuteWriteCopy = 0x80
	procQueryInformation = 0x0400
	procVMRead           = 0x0010
)

// memoryBasicInformation 对应 Win32 MEMORY_BASIC_INFORMATION（x64 布局）。
type memoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionID       uint16
	_                 uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
	_                 uint32
}

var (
	modKernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procVirtualQueryEx    = modKernel32.NewProc("VirtualQueryEx")
	memPSAPI              = windows.NewLazySystemDLL("psapi.dll")
	procMappedFileName    = memPSAPI.NewProc("GetMappedFileNameW")
	procInspectWorkingSet = memPSAPI.NewProc("QueryWorkingSetEx")
)

// scanMemAnomaly 用 VirtualQueryEx 遍历进程私有可执行内存区，并读取其首字节判定是否为
// 手动映射 / 反射加载的 PE 镜像（MEM_PRIVATE 可执行内存里出现 MZ 头）。
//
// 只认「私有可执行内存中的 PE 镜像头」这种低误报特征——JIT(.NET/Java/浏览器) 会产生大量
// RWX 内存但不会在私有内存放置 PE 镜像，故不再对裸 RWX 报警（否则误报泛滥）。
// 需要 PROCESS_QUERY_INFORMATION | PROCESS_VM_READ（通常需管理员）；失败时静默跳过。
func ScanMemoryAnomalies(pid int32) ([]string, int) {
	h, err := windows.OpenProcess(procQueryInformation|procVMRead, false, uint32(pid))
	if err != nil {
		return nil, 0
	}
	defer windows.CloseHandle(h)

	var mbi memoryBasicInformation
	var addr uintptr
	peCount := 0
	images := map[uintptr]*ModuleStompHit{}
	var imageOrder []*ModuleStompHit
	var mappedPath [1024]uint16
	checkImages := procMappedFileName.Find() == nil
	checkPrivate := checkImages && procInspectWorkingSet.Find() == nil
	pageSize := uintptr(os.Getpagesize())
	pageBudget := 4096
	jit := false
	for i := 0; i < 200000; i++ {
		ret, _, _ := procVirtualQueryEx.Call(uintptr(h), addr, uintptr(unsafe.Pointer(&mbi)), unsafe.Sizeof(mbi))
		if ret == 0 || mbi.RegionSize == 0 {
			break
		}
		// 只认「私有 + 真·可写可执行(RWX=PAGE_EXECUTE_READWRITE) + 合法 PE 镜像」——反射注入/
		// shellcode 落地的强特征且低误报。
		//
		// 刻意排除其它可执行保护以根治海量误报：
		//   - PAGE_EXECUTE_WRITECOPY(WCX)：ASLR 重定位会把模块「含 PE 头的首页」私有化为 WCX，
		//     几乎每个进程都有 → 这是合法 COW 镜像页，绝非注入；
		//   - PAGE_EXECUTE_READ / EXECUTE(RX/X)：.NET/浏览器(Electron)运行时、部分安全软件注入的
		//     钩子 DLL 常留下合法的私有 RX 镜像页，误报率极高。
		// 真正的内存马/反射加载在落地阶段普遍会出现 RWX 私有内存，故以此为准。
		if mbi.State == memCommit && mbi.Type == memPrivate &&
			mbi.Protect&0xff == pageExecuteReadWrite &&
			isPrivatePEImage(h, mbi.BaseAddress, mbi.RegionSize) {
			peCount++
		}
		prot := mbi.Protect & 0xff
		if checkImages && mbi.State == memCommit && mbi.Type == memImage && mbi.Protect&0x100 == 0 &&
			(prot == pageExecute || prot == pageExecuteRead || prot == pageExecuteReadWrite) {
			img, seen := images[mbi.AllocationBase]
			if !seen && len(images) < 2048 {
				n, _, _ := procMappedFileName.Call(uintptr(h), mbi.BaseAddress,
					uintptr(unsafe.Pointer(&mappedPath[0])), uintptr(len(mappedPath)))
				if n > 0 && n < uintptr(len(mappedPath)) {
					path := windows.UTF16ToString(mappedPath[:n])
					switch strings.ToLower(forensics.WinBase(path)) {
					case "clr.dll", "coreclr.dll", "mscorwks.dll", "jvm.dll", "jsc.dll", "chakra.dll", "jscript9.dll",
						"chrome.dll", "msedge.dll", "libcef.dll", "xul.dll", "mozjs.dll", "node.dll":
						jit = true
					}
					if forensics.WinSuffix(path) == ".dll" {
						img = &ModuleStompHit{ModulePath: path, BaseAddr: uint64(mbi.AllocationBase)}
						imageOrder = append(imageOrder, img)
					}
				}
				images[mbi.AllocationBase] = img
			}
			if img != nil {
				if prot == pageExecuteReadWrite {
					img.Reason = "MEM_IMAGE 映射 DLL 存在 RWX 执行区"
				} else if checkPrivate && !jit && pageBudget > 0 && img.TotalExecPages < 64 {
					sample := min(pageBudget, 64-img.TotalExecPages)
					private, valid, scanned := countPrivateImagePages(h, mbi.BaseAddress, mbi.RegionSize, pageSize, sample)
					img.PrivateExecPages += private
					img.TotalExecPages += valid
					pageBudget -= scanned
				}
			}
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}

	var hits []ModuleStompHit
	for _, img := range imageOrder {
		if img.Reason != "" || !jit && img.PrivateExecPages >= 8 {
			hits = append(hits, *img)
		}
	}
	reasons, score := AnalyzeModuleStomping(hits)
	if peCount > 0 {
		reasons = append(reasons, fmt.Sprintf("私有 RWX 内存中发现 PE 镜像(%d 处)：反射注入/shellcode 落地的典型特征", peCount))
		score = max(score, 65)
	}
	return reasons, score
}

func countPrivateImagePages(h windows.Handle, base, length, pageSize uintptr, limit int) (private, valid, scanned int) {
	type wsInfo struct{ addr, flags uintptr }
	var buf [64]wsInfo
	pages := length / pageSize
	count := min(uintptr(limit), pages, uintptr(len(buf)))
	if count == 0 {
		return 0, 0, 0
	}
	step := max(uintptr(1), pages/count)
	for i := uintptr(0); i < count; i++ {
		buf[i].addr = base + i*step*pageSize
	}
	ok, _, _ := procInspectWorkingSet.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), count*unsafe.Sizeof(buf[0]))
	if ok == 0 {
		return 0, 0, int(count)
	}
	for _, page := range buf[:count] {
		if page.flags&1 != 0 { // PSAPI_WORKING_SET_EX_BLOCK.Valid
			valid++
			if page.flags&(1<<15) == 0 { // Shared is clear on private COW pages.
				private++
			}
		}
	}
	return private, valid, int(count)
}

// isPrivatePEImage 校验私有可执行内存起始处是否为「真正的 PE 镜像」。
//
// 关键降误报：不能只看 MZ 两字节——0x4D5A 同时是合法 x86 指令(dec ebp; pop edx)，
// .NET/浏览器 JIT 生成的私有可执行代码常巧合以这两字节开头，导致海量误报。
// 这里进一步要求 DOS 头的 e_lfanew 指向有效的 "PE\0\0" 签名（真正被反射加载/手动映射的
// PE 镜像才有完整结构），把"巧合 MZ"与多数良性 JIT 代码排除掉。
func isPrivatePEImage(h windows.Handle, base, regionSize uintptr) bool {
	var hdr [0x40]byte
	var n uintptr
	if windows.ReadProcessMemory(h, base, &hdr[0], uintptr(len(hdr)), &n) != nil || n < 0x40 {
		return false
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return false
	}
	// e_lfanew 位于 DOS 头偏移 0x3C（小端 uint32）。
	e := uint32(hdr[0x3c]) | uint32(hdr[0x3d])<<8 | uint32(hdr[0x3e])<<16 | uint32(hdr[0x3f])<<24
	if e < 0x40 || e > 0x1000 || uintptr(e)+4 > regionSize {
		return false // e_lfanew 不合理 → 不是规范 PE
	}
	var sig [4]byte
	var n2 uintptr
	if windows.ReadProcessMemory(h, base+uintptr(e), &sig[0], 4, &n2) != nil || n2 < 4 {
		return false
	}
	return sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0
}
