package main

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// 输出字段的清洗：让屏幕上和 TSV 里显示出来的东西，等于被调查的那台机器上真实存在的东西。
//
// 起因是 printTable 的六张表全是手写 Printf 拼 tab。写进那些列的值——进程的 cmdline、
// 持久化项的 command、文件路径、事件正文——没有一样是本工具产生的：它们来自 /proc、
// 注册表、文件系统，也就是来自被调查的那台机器，而那台机器可能已经被人拿下了。攻击者
// 能决定自己进程的命令行长什么样，也能决定自己落地的文件叫什么名字。
//
// 同一个 main.go 里的 CSV 导出走 encoding/csv，那条路是安全的：标准库遇到分隔符会自己
// 加引号。TSV 这条路手写了 Printf，于是同样的数据、同一个程序、隔了几十行代码，安全性
// 差了一整个类别。这不是谁写错了，是「手拼分隔符」这件事本身没有安全的做法。
//
// 三件事，严重性递增：
//
//   - 制表符让列错位。awk 的 $4 拿到的是隔壁列的内容，而错位后的输出仍是一张格式完好
//     的表，没有任何地方会报错。
//   - 换行直接注入一整行。一个 cmdline 里带换行的进程在 TSV 里变成两行，而第二行的内容
//     完全由写这条命令行的人决定——他可以在那里伪造一条 risk=low 的正常记录。筛查的人
//     grep 一遍 high，这个进程不在结果里。
//   - ESC 和退格改的是终端上的像素。\x1b[2K 清掉整行、退格把已经打出来的字符退回去重写。
//     一个名叫 "evil.exe\b\b\b\b\b\b\b\bgood.exe" 的进程，在屏幕上就叫 good.exe。这条连
//     grep 都救不了：管道里的字节是对的，看的人眼睛是错的。
//
// 还有一类不破坏结构、只骗眼睛的：U+202E（RIGHT-TO-LEFT OVERRIDE）让 "gpj.exe" 显示成
// "exe.jpg"，零宽字符让两个看起来一模一样的进程名实际不是同一个。取证工具的全部价值就在
// 于「显示出来的等于真实存在的」，这类字符正好击穿这一点，而且它不需要任何漏洞——把文件
// 名起成那样就行。
//
// 处理方式是转成可见记号，不是删掉，也不是折成空格。字段里出现制表符本身就是一条线索：
// 正常的 cmdline 不会有。折成空格读起来最顺，但那正是问题——它让一条异常记录看起来完全
// 正常，把线索抹平在了排版里。
//
// 记号全部用 ASCII 方括号，不用 Unicode 的 Control Pictures（U+2400 那一块，本来是为这件
// 事设计的）：那些字符在 Windows 传统控制台和缺字体的环境里显示成方块，而本工具在应急
// 响应现场跑，跑在什么终端上不由我们决定。方括号里 0x 开头是原始字节，U+ 开头是 Unicode
// 码位——这个区分不是装饰，无效 UTF-8 字节压根不对应任何字符，写成 U+ 是假话。
//
// 刻意不做的一件事：不转义反斜杠。转了才能严格可逆（否则字面的 "\t" 和真制表符在输出里
// 分不出来），但代价是每一条 Windows 路径都变成 C:\\Windows\\System32——本工具在 Windows
// 上跑，路径无处不在，而且下游 grep "C:\Windows" 会全部失效。用方括号记号就绕开了这个
// 取舍：[TAB] 不会和任何真实路径碰撞，反斜杠也就不必动。

// safeField 把一个字段值清洗成能安全占据一列 TSV、也能安全打进终端的形式。
//
// 干净的字段原样返回，不分配——绝大多数字段是干净的，这条路径值得快。
func safeField(s string) string {
	if fieldIsClean(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// 无效 UTF-8 字节。Linux 的文件名和 /proc/<pid>/cmdline 是字节串而不是文本，
			// 除了 NUL（和文件名里的 /）什么字节都可能出现，没有任何规则要求它们是 UTF-8。
			// 直接输出会让终端按自己的猜测去解释这些字节，那正是要防的事。
			fmt.Fprintf(&b, "[0x%02X]", s[i])
			i++
			continue
		}
		if esc, bad := fieldEscape(r); bad {
			b.WriteString(esc)
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// safeFieldSlice 清洗一组字段，供 %v 直接打印切片的地方使用（RiskReasons 就是这样打的）。
//
// 判定理由这一列同样不全是本工具的话：它经常把命令行片段、文件路径原样嵌进去佐证结论，
// 而那正是要防的内容。全部干净时返回原切片，不分配。
func safeFieldSlice(in []string) []string {
	dirty := -1
	for i, s := range in {
		if !fieldIsClean(s) {
			dirty = i
			break
		}
	}
	if dirty < 0 {
		return in
	}
	out := make([]string, len(in))
	copy(out, in[:dirty])
	for i := dirty; i < len(in); i++ {
		out[i] = safeField(in[i])
	}
	return out
}

// fieldIsClean 判断一个字段是否原样输出就是安全的。
//
// 复用 fieldEscape 而不是另写一遍判断条件：两处各写各的，迟早会有一处漏掉一个字符，
// 而漏掉的那个正好是没人想到的那个——这类不一致不会编译失败，也不会让任何测试变红。
func fieldIsClean(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return false
		}
		if _, bad := fieldEscape(r); bad {
			return false
		}
		i += size
	}
	return true
}

// fieldEscape 一个字符该怎么显示。第二个返回值为 true 表示它不能原样输出。
func fieldEscape(r rune) (string, bool) {
	// 有助记名的几个，全是真会被拿来做事的：前四个破坏结构或改屏幕内容，NUL 和 DEL
	// 则是下游文本工具的行为分界点。剩下的 C0 落到下面的码位形式，罕见但一样不能放行。
	switch r {
	case '\t':
		return "[TAB]", true
	case '\n':
		return "[LF]", true
	case '\r':
		return "[CR]", true
	case 0x1B:
		return "[ESC]", true
	case 0x08:
		return "[BS]", true
	case 0x00:
		return "[NUL]", true
	case 0x7F:
		return "[DEL]", true
	}
	switch {
	case r < 0x20:
		return fmt.Sprintf("[0x%02X]", r), true
	case r >= 0x80 && r <= 0x9F:
		// C1 控制字符。这一段容易被漏掉，因为它们在源码里打不出来，但 U+009B 是 CSI 的
		// 单字节形式——在部分终端里它和 ESC[ 完全等效，能做 ANSI 转义能做的一切。
		return fmt.Sprintf("[U+%04X]", r), true
	case fieldIsInvisible(r):
		return fmt.Sprintf("[U+%04X]", r), true
	}
	return "", false
}

// fieldIsInvisible 不占位置、或者会改变旁边字符显示顺序的字符。
//
// 这些字符不破坏 TSV 的结构，一列还是一列，所以它们不在上面那三条的范围里。它们攻击的
// 是看报告的那双眼睛：U+202E 之后的文本反向显示，于是磁盘上的 "exe.jpg" 在屏幕上是
// "gpj.exe"；零宽字符则让 "svchost.exe" 和另一个中间插了 U+200B 的 "svchost.exe" 看起来
// 一模一样，而它们是两个不同的进程。
//
// 显式列出码位，不用 unicode.Is(unicode.Cf, r)：Cf 类别的成员会随 Go 版本的 Unicode 表
// 更新而变，那意味着同一份证据在两台机器上可能渲染出不同的结果。取证工具的输出得是可
// 复现的，宁可自己维护一张看得见的表。
func fieldIsInvisible(r rune) bool {
	switch r {
	case 0x061C, // ARABIC LETTER MARK
		0x200B, // ZERO WIDTH SPACE
		0x200C, // ZERO WIDTH NON-JOINER
		0x200D, // ZERO WIDTH JOINER
		0x200E, // LEFT-TO-RIGHT MARK
		0x200F, // RIGHT-TO-LEFT MARK
		0x2060, // WORD JOINER
		0xFEFF: // ZERO WIDTH NO-BREAK SPACE（BOM，出现在字段中间时纯粹是隐身用）
		return true
	}
	// 双向文本控制：U+202A–U+202E 是嵌入与覆盖，U+2066–U+2069 是隔离。
	// U+202E 就是 Trojan Source 那一手用的字符。
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}
