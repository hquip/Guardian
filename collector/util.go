package collector

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// globFiles 列出目录下的文件（不含子目录、不递归）。
//
// 不递归是有意的：这个函数用来列日志目录、cron.d、profile.d 这类「一层平铺」的位置，
// 而日志目录下常挂着按日期分的巨量子目录。递归下去在证据盘上可能扫几十万个文件，
// 换来的却是本来就该在第一层的那几个文件。
//
// 原先在 persistence_linux.go 里，实现是纯 os.ReadDir，与平台无关。
func globFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// readHead 读取文件前 n 字节（Webshell 特征匹配用，避免读超大文件）。
func readHead(path string, n int) []byte {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, n)
	m, _ := io.ReadFull(f, buf)
	if m < 0 {
		m = 0
	}
	return buf[:m]
}

// readTextLines 跨平台按行读取文本文件（与 Linux 专用的 readLines 区分，供 hosts 等跨平台检查用）。
func readTextLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

const maxHashSize = 100 * 1024 * 1024 // 超过 100MB 的文件跳过哈希，避免拖慢扫描

// sha256File 计算文件 SHA256，结果按路径缓存（同一次扫描里重复路径只算一次）。
func sha256File(path string, cache map[string]string) string {
	if path == "" {
		return ""
	}
	if h, ok := cache[path]; ok {
		return h
	}
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() > maxHashSize {
		cache[path] = ""
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		cache[path] = ""
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		cache[path] = ""
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))
	cache[path] = sum
	return sum
}

// fileSHA256 计算单个文件的 SHA256（桥接到 sha256File，不跨调用缓存）。
func fileSHA256(path string) string {
	return sha256File(path, map[string]string{})
}

// 以下四个是取证类采集共用的时间窗与格式化工具。
//
// 它们原先散在 forensics_linux.go 与 weblog_extra.go 里，实现却全是纯逻辑，与平台无关——
// 放在 *_linux.go 里只是历史位置。文件名后缀本身就是构建约束（不带 //go:build 也一样），
// 所以 Windows 侧想复用只能重写一份，而「同一个时间窗判据在两个平台上算得不一样」
// 是最难查的一类偏差：报告都出得来，只是其中一边的「近 30 天」不是 30 天。

// forensicRecentDays 取证类「近期改动」高亮的默认回溯天数（红队改 SSH/账号/持久化配置后留痕）。
// 当未显式指定时间窗（days<=0）时采用；用户在 Web 端选 7/30/90 天会覆盖它。
const forensicRecentDays = 30

// timelineDaysMax 回溯天数上限（约 10 年，足够覆盖任何应急排查的取证诉求）。
//
// 设上限不是为了防止扫描变慢——慢有 -timeout 兜着，而且慢是看得见的。真正的问题是
// withinDays 用 time.Duration(days)*24*time.Hour 算窗口，time.Duration 是 int64 纳秒，
// days 超过约 10.7 万天时这个乘法溢出成负数，于是 time.Since(t) <= 负数 恒为 false：
// 时间窗过滤反向失效，每一个文件都被判定为「不在窗口内」，报告变成空的。
//
// 这个失效方向是最坏的一种。用户的意图是「把范围扩大到最大」，得到的却是零条结果，
// 而空结果在界面上与「这台机器很干净」长得一模一样——扩大搜索范围反而让证据全部消失，
// 且没有任何报错提示他这件事发生了。
//
// 上限夹在这里而不是各入口自己判：Web 端两个 handler 原先各写了一份 d > 3650 的字面量，
// 命令行 -days 再写一份就是第三处，而漏掉任何一处都会让溢出重新可达。normDays 是所有
// 回溯天数的唯一收口，夹在这里就没有绕过它的路径。
const timelineDaysMax = 3650

// defaultTimelineDays 命令行 -days 设定的全局回溯天数；0 表示未设定。
//
// 走全局变量而不是 ScanOptions 字段，是为了跟 -timeout / SetDefaultPartTimeout 保持
// 同一个范式：这两个参数都是「整次运行的口径」而非某次调用的参数，而 scanWithIOC 有
// 11 个调用点、参数列表已经有 6 个，再穿一个进去要改 11 处且下次还得再改。更要紧的是
// normDays 被每个 Collect* 内部调用，收在这一层才能覆盖到不经过 ScanOptions 的那些
// 采集片段；只填 ScanOptions.TimelineDays 的话，命令行给的天数会在那些片段上悄悄失效。
//
// 用 atomic 而非裸 int：设定发生在 flag.Parse 之后、扫描之前，读取发生在 runPart 并发
// 跑起来之后的多个 goroutine 里。
var defaultTimelineDays atomic.Int64

// SetDefaultTimelineDays 设定全局回溯天数（对应命令行 -days）；d <= 0 表示沿用内置默认。
// 超出上限时夹到 timelineDaysMax，与 normDays 同一条线。
func SetDefaultTimelineDays(d int) {
	if d < 0 {
		d = 0
	}
	if d > timelineDaysMax {
		d = timelineDaysMax
	}
	defaultTimelineDays.Store(int64(d))
}

// ClampTimelineDays 把外部输入的回溯天数夹进合法区间，供接收用户输入的入口调用。
//
// 与 normDays 的区别是它保留 0：对 Web 端来说 0 的意思是「跟随默认」，替换成具体天数会
// 把这层语义丢掉。它只负责砍掉越界值。
//
// 存在的理由是界面不能说谎。normDays 在采集时会夹到上限，但 Web 端把用户输入的天数存进
// scanDays 并渲染到页面上——不在入口处夹的话，用户填 999999 会看到页面显示「999999 天」
// 而实际采集的是 3650 天，报告与它自己声明的口径不一致。同时这也让 3650 这个数字只有
// timelineDaysMax 一个出处：原先 /scan 与 /scan/timeline 两个 handler 各写了一份。
func ClampTimelineDays(days int) int {
	if days < 0 {
		return 0
	}
	if days > timelineDaysMax {
		return timelineDaysMax
	}
	return days
}

// effectiveDays 解析一个采集片段实际生效的回溯天数：显式指定的优先，其次是命令行 -days
// 的全局设定，最后落到该片段自己的默认值 fallback。
//
// 需要 fallback 这个参数，是因为「days <= 0」在各片段里的含义本来就不同，而这些差异都是
// 有理由的、不该被抹平：
//
//	CollectFileTimeline  → 7 天。它递归遍历高频落地目录，窗口拉大直接反映为扫描时长。
//	normDays 那一系       → 30 天。敏感配置/SSH/账号日志是定点读固定文件，宽窗口几乎不加成本。
//	CollectWebAccessLog  → 0，即解析全部。访问日志本身就是按时间滚动切割的。
//	runWinEventQuery     → 0，即不按时间限制，改用「最近 N 条」。
//
// 把它们强行统一到同一个数字，无论统一到哪个都是回归：往小了统一会砍掉 Web 日志和事件
// 日志的覆盖面——那是在丢证据；往大了统一会让文件时间线的默认扫描慢上数倍。
//
// 这个函数要解决的是另一件事：命令行 -days 说的是「这次排查请回溯 N 天」，那就必须对所有
// 按时间过滤的片段一致生效。此前只有 normDays 那一系认这个设定，而文件时间线——恰恰是最
// 主要的那个维度——自己判 days <= 0 走 7 天，于是 -days 90 在它身上完全无效。用户以为把
// 窗口拉到了 90 天，文件时间线仍然只看 7 天，而报告里没有任何地方说明这个差别。
func effectiveDays(days, fallback int) int {
	if days > 0 {
		if days > timelineDaysMax {
			return timelineDaysMax
		}
		return days
	}
	if v := defaultTimelineDays.Load(); v > 0 {
		return int(v)
	}
	return fallback
}

// normDays 归一化回溯天数，取证类采集（敏感配置/SSH/账号日志）的口径。
func normDays(days int) int { return effectiveDays(days, forensicRecentDays) }

// fmtTime 统一时间格式（秒级）；零值返回空串。
func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02 15:04:05")
}

// withinDays 判断时间 t 是否落在最近 days 天内。
func withinDays(t time.Time, days int) bool {
	if t.IsZero() {
		return false
	}
	return time.Since(t) <= time.Duration(days)*24*time.Hour
}

// truncate 截断过长的证据行，避免详情列爆掉。
//
// 按 rune 而不是按字节切：这个函数专门用来截日志原文，而中文日志是常态——
// 中间件特征表里就有「冰蝎」「哥斯拉」。按字节切会落在 UTF-8 多字节序列中间，
// 产出的无效字节进 JSON 报告后变成替换字符，证据行末尾恰好烂掉一截。
// 攻击痕迹通常就在行尾（被执行的命令、被访问的路径），烂的正是最该看的部分。
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
