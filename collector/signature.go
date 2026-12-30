package collector

import (
	"debug/pe"
	"strings"
)

// disguiseExt 常被用来伪装可执行载荷的「无害」扩展名（实为 PE/ELF = 强恶意特征）。
// 注意：.tmp/.dat 是安装器/运行时常用的「暂存」扩展名（Inno Setup 的 _setup64.tmp、
// JNA/PyInstaller 释放的临时二进制等），本就常装可执行内容，不算「伪装」，故不列入以免海量误报。
var disguiseExt = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".ico": true,
	".txt": true, ".log": true, ".doc": true, ".pdf": true,
	".rtf": true, ".csv": true, ".html": true,
}

// disguisedExecutable 判断「无害扩展名」的文件是否实为 PE/ELF 可执行（强伪装特征）。
func disguisedExecutable(path, ext string) bool {
	if !disguiseExt[ext] {
		return false
	}
	head := readHead(path, 4)
	if len(head) < 4 {
		return false
	}
	elf := head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F'
	mz := head[0] == 'M' && head[1] == 'Z'
	return elf || mz
}

// peUnsigned 解析 PE 文件，返回 (是否为 PE, 是否缺少 Authenticode 数字签名)。
// IMAGE_DIRECTORY_ENTRY_SECURITY = 索引 4，证书表为空即未签名。
func peUnsigned(path string) (isPE, unsigned bool) {
	f, err := pe.Open(path)
	if err != nil {
		return false, false
	}
	defer f.Close()
	isPE = true
	var va, sz uint32
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		if len(h.DataDirectory) > 4 {
			va, sz = h.DataDirectory[4].VirtualAddress, h.DataDirectory[4].Size
		}
	case *pe.OptionalHeader32:
		if len(h.DataDirectory) > 4 {
			va, sz = h.DataDirectory[4].VirtualAddress, h.DataDirectory[4].Size
		}
	}
	unsigned = va == 0 || sz == 0
	return isPE, unsigned
}

// isPEExt 判断扩展名是否为 Windows PE 可执行类。
func isPEExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl":
		return true
	}
	return false
}
