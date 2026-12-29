//go:build windows

// Package oscodec 处理外部命令输出的字符编码。
//
// 独立成包而不是各调用方自己写一份，是这个 bug 本身教的。它最早只在 internal/action
// 里存在，于是 internal/collector 那边的 cmdkey / vssadmin 调用各写各的——两处都直接
// 把 GBK 字节当 UTF-8 用，一处显示成乱码，另一处更糟：拿 UTF-8 的「目标」去匹配 GBK
// 字节流，永远匹配不上，凭据管理器检查就此静默跳过，一条不报。
//
// 编码转换带系统调用、又是正确性关键，复制一份就意味着将来修一处漏一处。
package oscodec

import (
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32         = windows.NewLazySystemDLL("kernel32.dll")
	procGetOEMCP        = modKernel32.NewProc("GetOEMCP")
	procMultiByteToWide = modKernel32.NewProc("MultiByteToWideChar")
	procWideToMultiByte = modKernel32.NewProc("WideCharToMultiByte")
)

const cpUTF8 = 65001

// Console 把外部命令的输出转成 UTF-8。
//
// 编码只能按内容判断，不能按命令名，更不能按系统代码页。实测一台中文 Windows
// （GetOEMCP / GetACP / GetConsoleOutputCP 全是 936）上，同一个进程里跑出来两种编码：
// net、sc、schtasks、taskkill、reg、cmdkey、vssadmin 输出 GBK，而 netsh 输出的已经是 UTF-8。
//
// 两个方向都会出事，而且症状完全不同：
//
//	不转 → GBK 字节当 UTF-8 用。轻则乱码，重则静默失效——源码里的「目标」是 UTF-8，
//	       拿去匹配 GBK 字节流永远为 0，检查项就这么无声无息地跳过了。
//	乱转 → 把已经是 UTF-8 的 netsh 输出再套一次 OEM 转换，「请求的操作需要提升(作为
//	       管理员运行)」变成「璇锋眰鐨勬搷浣滈渶瑕佹彁鍗?」，处置失败时唯一能告诉用户
//	       「换管理员身份重来」的那句话就此糊掉。
func Console(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	// 已经是合法 UTF-8 就别再动它。GBK 中文几乎不可能同时是合法 UTF-8：GBK 双字节的
	// 首字节落在 0x81-0xFE，要凑成合法多字节 UTF-8 序列，得让后续每个字节都恰好落进
	// 0x80-0xBF，整句中文全部命中的概率趋近于零。而不判断的代价是确定的——每一条
	// UTF-8 输出都会被弄坏。纯 ASCII 两种解码结果一样，从这里返回也没有差别。
	if utf8.Valid(b) {
		return string(b)
	}
	cp, _, _ := procGetOEMCP.Call() // 当前系统 OEM 代码页（zh-CN 为 936）
	// OEM -> UTF-16：先取所需长度
	n, _, _ := procMultiByteToWide.Call(cp, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, 0)
	if n == 0 {
		return string(b)
	}
	w := make([]uint16, n)
	procMultiByteToWide.Call(cp, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&w[0])), n)
	// UTF-16 -> UTF-8
	n2, _, _ := procWideToMultiByte.Call(cpUTF8, 0, uintptr(unsafe.Pointer(&w[0])), n, 0, 0, 0, 0)
	if n2 == 0 {
		return windows.UTF16ToString(w)
	}
	out := make([]byte, n2)
	procWideToMultiByte.Call(cpUTF8, 0, uintptr(unsafe.Pointer(&w[0])), n, uintptr(unsafe.Pointer(&out[0])), n2, 0, 0)
	return string(out)
}
