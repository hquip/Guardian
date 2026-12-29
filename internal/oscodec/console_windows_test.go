//go:build windows

package oscodec

import (
	"strings"
	"testing"
)

// netshRealOutput 是 netsh 在中文 Windows 上失败时吐出的真实字节，原文为
// 「请求的操作需要提升(作为管理员运行)。」——注意它已经是 UTF-8。
//
// 用抓来的真实字节而不是 []byte("请求…")：后者只能证明「UTF-8 进 UTF-8 出」这条
// 恒等式，而这个 bug 的要害恰恰是「netsh 到底吐的什么」这个事实判断。写死真实字节，
// 哪天有人想把 utf8.Valid 分支去掉，得先解释这串 hex 是从哪来的。
var netshRealOutput = []byte{
	0xe8, 0xaf, 0xb7, 0xe6, 0xb1, 0x82, 0xe7, 0x9a, 0x84, 0xe6, 0x93, 0x8d, 0xe4, 0xbd, 0x9c,
	0xe9, 0x9c, 0x80, 0xe8, 0xa6, 0x81, 0xe6, 0x8f, 0x90, 0xe5, 0x8d, 0x87, 0x28, 0xe4, 0xbd,
	0x9c, 0xe4, 0xb8, 0xba, 0xe7, 0xae, 0xa1, 0xe7, 0x90, 0x86, 0xe5, 0x91, 0x98, 0xe8, 0xbf,
	0x90, 0xe8, 0xa1, 0x8c, 0x29, 0xe3, 0x80, 0x82, 0x0a, 0x0d, 0x0a,
}

// TestConsoleKeepsUTF8 已经是 UTF-8 的输出不能再转一道。
//
// 这条是从界面上抓回来的：处置记录里每一条 netsh 失败都显示成
// 「璇锋眰鐨勬搷浣滈渶瑕佹彁鍗?」，而它本该是「请求的操作需要提升(作为管理员运行)」——
// 处置失败时唯一能告诉用户「换管理员身份重来」的那句话，被转成了没人看得懂的东西。
func TestConsoleKeepsUTF8(t *testing.T) {
	got := Console(netshRealOutput)
	if !strings.Contains(got, "请求的操作需要提升") {
		t.Errorf("UTF-8 输出被二次转码：%q", got)
	}
	if !strings.Contains(got, "管理员") {
		t.Errorf("提权提示丢失，用户看不到该怎么办：%q", got)
	}
	// 「璇锋」是 UTF-8 当 GBK 解码的特征前缀，出现即说明又转了一道。
	if strings.Contains(got, "璇锋") {
		t.Errorf("出现 UTF-8→GBK→UTF-8 的双重转码特征：%q", got)
	}
}

// TestConsoleConvertsGBK OEM 分支不是死代码，五个常用命令都还靠它。
//
// 实测同一台中文 Windows 上 net / sc / schtasks / taskkill / reg 输出 GBK，只有 netsh
// 是 UTF-8。所以修 netsh 的乱码时不能图省事把 OEM 转换整个删掉——那会把另外五个
// 命令的错误信息全变成乱码，用一个 bug 换五个。
func TestConsoleConvertsGBK(t *testing.T) {
	if cp, _, _ := procGetOEMCP.Call(); cp != 936 {
		t.Skipf("OEM 代码页为 %d，非中文 Windows，GBK 样本无意义", cp)
	}
	// 「错误: 」的 GBK 编码，取自 schtasks / taskkill / reg 真实输出的开头。
	got := Console([]byte{0xb4, 0xed, 0xce, 0xf3, 0x3a, 0x20})
	if !strings.HasPrefix(got, "错误") {
		t.Errorf("GBK 输出没能转成 UTF-8：%q", got)
	}
}

// TestConsoleASCIIAndEmpty ASCII 与空输入原样通过。
func TestConsoleASCIIAndEmpty(t *testing.T) {
	if got := Console(nil); got != "" {
		t.Errorf("空输入返回了 %q", got)
	}
	const ascii = "Access is denied.\r\n"
	if got := Console([]byte(ascii)); got != ascii {
		t.Errorf("纯 ASCII 被改动：%q", got)
	}
}

// TestConsoleEnablesChineseMatching 解码是为了让中文匹配成立，不只是为了显示好看。
//
// 这条钉的是比乱码更隐蔽的那一半。internal/collector 里 cmdkey、vssadmin 的检查靠源码
// 中的中文关键词去 strings.Count 命令输出——源码是 UTF-8、输出是 GBK，不解码就恒为 0。
// 不报错、不崩溃，只是让整个检查项安静跳过：实测一台确实存着凭据的机器上，凭据管理器
// 检查因此一条都没报，而报告读起来跟「查过了，很干净」一模一样。
//
// 先断言前提再断言结果：如果哪天 cmdkey 改成输出 UTF-8，第一个断言会失败，提醒改测试
// 的人这条用例的前提没了，而不是让它变成一句永远为真的空话。
func TestConsoleEnablesChineseMatching(t *testing.T) {
	if cp, _, _ := procGetOEMCP.Call(); cp != 936 {
		t.Skipf("OEM 代码页为 %d，非中文 Windows，GBK 样本无意义", cp)
	}
	// 「目标: 」的 GBK 编码，取自 cmdkey /list 的真实输出。
	raw := []byte{0xc4, 0xbf, 0xb1, 0xea, 0x3a, 0x20}
	if strings.Count(string(raw), "目标") != 0 {
		t.Fatal("前提不成立：GBK 字节不该直接匹配上 UTF-8 关键词")
	}
	if strings.Count(Console(raw), "目标") == 0 {
		t.Error("解码后仍匹配不上中文关键词——依赖中文匹配的检查项会静默跳过，一条都不报")
	}
}
