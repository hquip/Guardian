package collector

import (
	"errors"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// Linux/freedesktop 回收站 .trashinfo 元数据的解析与判定。
//
// 取证价值与 Windows 侧的 $I 完全对应：文件被删进回收站后，原始路径与删除时刻只留在
// .trashinfo 里。攻击者收尾时清掉的 Webshell、提权脚本、被翻过的日志，只要走的是桌面
// 环境的删除（文件管理器、gio trash、trash-cli，以及大量运维脚本用的 gvfs-trash），
// 就会在这里留下「删了什么、什么时候删的、在谁的家目录下删的」。
//
// 服务器上没装桌面环境也照样要查：Trash 目录是按需创建的，只要有人用过一次带 GUI 的
// 会话、或者调过 gio/trash-cli，记录就存在。而它比 shell 历史可靠——history 可以被
// 清掉或干脆没开，.trashinfo 是删除动作自己写下的副产品。
//
// 不带平台编译标签的理由与 recyclebin_parse.go 一致：这是纯文本解析加纯判据，没有平台
// 依赖。而它偏偏最容易在现场静默失效——Path 是 URL 编码的，不解码的话所有带空格或中文的
// 路径都匹配不上判据，报告显示「已执行、无可疑删除」，看不出解析根本没生效。这种错必须
// 在开发机上用构造数据钉死，不能等到现场。

// errTrashFormat .trashinfo 内容不是有效记录。
var errTrashFormat = errors.New("不是有效的 .trashinfo 记录")

// trashInfoMaxSize .trashinfo 文件的读取上限。
//
// 正常记录是两三行、不到 1 KB。设上限的理由与 $I 一样：这个文件在被删者自己的家目录下，
// 内容完全由本机任意用户掌控，照着它的声称去分配内存等于把分配大小的决定权交给对方。
const trashInfoMaxSize = 64 * 1024

// trashInfoSection freedesktop 规范要求的段头。少了它就不是这个格式，不做宽容解析——
// 硬凑出来的路径和时间是编造的证据，而这份报告要拿去定案。
const trashInfoSection = "[Trash Info]"

// parseTrashInfo 解析一个 .trashinfo 文件的内容。
//
// 格式（freedesktop.org Trash 规范）：
//
//	[Trash Info]
//	Path=/home/dev/%E5%B7%A5%E5%85%B7/fscan
//	DeletionDate=2026-08-27T03:14:00
//
// 三个容易在现场踩到的点，都在这里处理掉：
//
//   - Path 是 URL 编码的。不解码则带空格、中文、# 的路径全部匹配不上判据。
//   - Path 可以是相对路径（相对于 Trash 所在的顶层目录），挂载点上的 .Trash-<uid>
//     几乎总是这种形式。原样上报会得到一个「evil.sh」这样没有位置的路径，
//     而位置恰恰是判据的全部依据——调用方须用 topDir 补全。
//   - DeletionDate 不带时区，按规范就是本机本地时间。用 time.Parse 解会得到 UTC，
//     于是「非工作时段」判定整体偏移几个小时，在东八区会把下午三点判成深夜。
func parseTrashInfo(b []byte, topDir string) (recycleEntry, error) {
	if len(b) == 0 {
		return recycleEntry{}, errTrashFormat
	}
	var e recycleEntry
	var seenSection, seenPath bool
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.EqualFold(line, trashInfoSection) {
			seenSection = true
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		// 键名按规范是固定大小写，但实际写入方不止一个（gio、trash-cli、各家文件管理器），
		// 大小写不敏感地比对不会引入歧义，却能免掉一整类「某个发行版上就是解析不出来」。
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "path":
			p := strings.TrimSpace(v)
			if p == "" {
				continue
			}
			// 解码失败保留原文而不是丢弃：一个没解码的路径仍然能指认出被删的是哪个文件，
			// 而丢弃它等于把这条证据整个抹掉。畸形编码本身也可能是有人手改过这个文件。
			if dec, err := url.PathUnescape(p); err == nil {
				p = dec
			}
			if !strings.HasPrefix(p, "/") && topDir != "" {
				p = path.Join(topDir, p) // 相对路径按规范以 Trash 所在顶层目录为基准
			}
			e.OrigPath, seenPath = p, true
		case "deletiondate":
			if t, ok := parseTrashDate(strings.TrimSpace(v)); ok {
				e.Deleted = t
			}
		}
	}
	// 段头缺失或没有 Path 都不算有效记录。Path 是判据的唯一输入，没有它这条记录
	// 除了「有人删了个东西」之外什么都说不了，而那不构成证据。
	if !seenSection || !seenPath {
		return recycleEntry{}, errTrashFormat
	}
	return e, nil
}

// parseTrashDate 解析 DeletionDate。
//
// 规范定的是 "%Y-%m-%dT%H:%M:%S" 且为本地时间，所以用 time.ParseInLocation 而不是
// time.Parse——后者会当成 UTC，让「非工作时段」判定在东八区整体偏 8 小时，把下午
// 三点的删除判成深夜作案。现实里也见到带 Z 或带偏移量的写法，那种自带时区，照收。
func parseTrashDate(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	// 自带时区信息的先按 RFC3339 试：这类值里的时区是明确的，不能再套本地时区。
	// 认 Z 与 + 就够——规范格式 2006-01-02T15:04:05 里这两个字符都不出现，
	// 出现即说明写入方给了时区。负偏移的 - 不能拿来判，日期里全是 -。
	if strings.HasSuffix(s, "Z") || strings.Contains(s, "+") {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, err := time.Parse(layout, s); err == nil {
				return t, true
			}
		}
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// passwdUIDNames 从 /etc/passwd 的各行解析出 uid → 账号名。
//
// 收 []string 而不是自己读文件，是为了能在双平台上用构造数据测：解析 /etc/passwd 的字段
// 位置（第 1 列名字、第 3 列 uid）本身没有平台依赖，但读文件有——Windows 上没有这个文件，
// 于是解析逻辑在那边一行都测不到。
//
// 用于把挂载点回收站目录名 .Trash-1000 里的 uid 还原成账号名。解析不出的 uid 由调用方
// 原样展示：那仍然能区分「不同的人删的」，而 uid 查不到名字本身就值得注意——
// 账号已被删除是收尾动作的一部分。
func passwdUIDNames(lines []string) map[int]string {
	m := make(map[int]string, len(lines))
	for _, line := range lines {
		f := strings.Split(line, ":")
		if len(f) < 3 || f[0] == "" {
			continue
		}
		uid, err := strconv.Atoi(strings.TrimSpace(f[2]))
		if err != nil {
			continue
		}
		// 同一个 uid 出现多次时保留第一条：/etc/passwd 里允许多个名字共用 uid（root 与
		// toor 的经典写法），而第一条是登录时实际解析到的那个。后来者覆盖会让报告里的
		// 归属跟系统自己的解析结果不一致。
		if _, dup := m[uid]; !dup {
			m[uid] = f[0]
		}
	}
	return m
}

// linuxTrashDataDesc Linux 回收站的内容副本形态：Trash/files/ 下与 .trashinfo 同名的那个文件。
var linuxTrashDataDesc = deletionDataDesc{
	Present: "Trash/files/ 下的内容文件仍在，原文件可完整还原取证",
	Missing: "Trash/files/ 下的内容文件已不存在，只剩这条元数据，原文件无法还原" +
		"（清空回收站与定期清理会删掉内容而漏下 info/ 里的记录，此现象在正常机器上同样普遍，不单独构成可疑）",
}

// trashVerdict 给一条 Linux 回收站删除记录评分。
//
// 结构与 recycleVerdict 严格对称——触发层命中才上报，加权层只调节紧迫程度——但触发层的
// 判据必须是 Linux 语境的。直接套用 Windows 那套（winevt\Logs、System32）在 Linux 上
// 一条都不会命中，于是这个维度会稳定地报「已执行、无可疑删除」，而那是最坏的一种失效：
// 它长得跟「这台机器很干净」一模一样。
//
// 基础分 0 的理由同样成立：一台开发机的回收站里躺着几百个文件，把「删过东西」本身当成
// 风险会产出几百条噪声，而使用者对噪声源的处理方式是把整个维度关掉。
func trashVerdict(e recycleEntry) (int, []string) {
	if e.OrigPath == "" {
		return 0, nil
	}
	lower := strings.ToLower(e.OrigPath)
	ext := strings.ToLower(path.Ext(lower))
	base := path.Base(lower)

	var sig int
	var reasons []string
	add := func(pts int, msg string) {
		sig += pts
		reasons = append(reasons, msg)
	}

	// 日志被删。与 Windows 侧删 .evtx 同一条判据、同一个分数：/var/log 下的文件属 root，
	// 普通用户删不动，能删说明已经拿到了 root——而拿到 root 之后删日志只有一个目的。
	//
	// 按目录前缀判而不是按后缀：Linux 的日志多数没有扩展名（auth.log 有，wtmp、btmp、
	// lastlog、messages 都没有），按后缀判会漏掉最关键的那几个——wtmp/btmp 恰恰是
	// 「谁登录过」的唯一记录，清它是入侵收尾的标准动作。
	//
	// 先匹配更长的前缀：/var/log/audit 命中时不该再报一遍笼统的 /var/log，
	// 否则一条记录吃两份分直接顶满 100，后面的加权项就再区分不出紧迫程度了。
	switch {
	case strings.HasPrefix(lower, "/var/log/audit"):
		add(75, "删除的文件来自审计日志目录 /var/log/audit"+
			"——auditd 记录是最难绕过的一层，清它是明确的反取证动作（T1070.002 清除 Linux 日志）")
	case strings.HasPrefix(lower, "/var/log/"):
		add(75, "删除的文件来自系统日志目录 /var/log（T1070.002 清除 Linux 系统日志）")
	}

	// 攻击工具被删：工具存在过 + 事后被清理，比单独发现工具更能说明主观意图。
	// matchAttackTool 是双平台共用的那张表，fscan/mimikatz/frp 这类在 Linux 上同样常见。
	if tool := matchAttackTool(base); tool != "" {
		add(70, "文件名命中已知攻击工具「"+tool+"」——该工具曾在本机落地，事后被删除")
	}

	// Web 目录下的脚本被删：Webshell 清理的典型形态，与 Windows 侧同分。
	// Linux 是绝大多数 Webshell 的实际落地平台，这条在这边比在 Windows 上更常用得到。
	if isWebPath(lower) && execScriptExts[ext] {
		add(65, "删除的是 Web 站点目录下的脚本文件（"+ext+"）——Webshell 清理的典型形态（T1070.004）")
	}

	// SSH 凭据与配置被删。这是 Linux 特有的一条，Windows 侧没有对应物：
	// authorized_keys 被删意味着「后门公钥用完就撤」，而私钥进回收站意味着凭据可能已外带。
	// 两者都是收尾动作里信息量很大的形态，而单看文件系统是看不到的——文件已经不在原位了。
	if strings.Contains(lower, "/.ssh/") {
		add(65, "删除的是 SSH 目录 ~/.ssh 下的文件——核实是否为「后门公钥用后即撤」或私钥外带后清理")
	}

	// 系统/配置目录下的文件被删，兜底判据，只在上面都没命中时才计分（守卫同 recycleVerdict：
	// /var/log 本身就在 /var 下，不加这个守卫会一条记录吃两份分）。
	//
	// 分数给到 medium：包管理器升级残留、手工改配置前的备份都会命中，需要人工判断，
	// 不该占用高危区的注意力配额。
	if sig == 0 {
		for _, p := range []string{"/etc/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/"} {
			if strings.HasPrefix(lower, p) {
				add(50, "删除的是系统目录（"+strings.TrimSuffix(p, "/")+"）下的文件，需核对是否为正常升级/卸载")
				break
			}
		}
	}

	if sig == 0 {
		return 0, nil // 触发层没命中就不上报：删除本身不是证据
	}
	return deletionWeights(e, ext, sig, reasons, linuxTrashDataDesc)
}
