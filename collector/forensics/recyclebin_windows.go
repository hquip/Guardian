//go:build windows

package forensics

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/windows"

	"guardian/collector/shared"
	"guardian/model"
)

// recycleMaxItems 移到 recyclebin_parse.go 供双平台共用：两个平台该用同一个上限，
// 否则同一份报告在 Windows 与 Linux 上「最多能看到多少条删除痕迹」不一样。

// recycleMaxIndexSize $I 文件的读取上限。
//
// $I 的正常大小是几百字节到几 KB。设上限是因为这些文件的内容完全由攻击者掌控：
// 在 $Recycle.Bin 下放一个几 GB 的 $I 文件就能让扫描进程吃满内存——而那个目录
// 恰恰是所有用户都可写的。
const recycleMaxIndexSize = 64 * 1024

// CollectRecycleBin 回收站删除记录：谁在什么时候删掉了哪个文件。
//
// 这是「攻击者收尾动作」的证据来源。文件删进回收站后原始路径就只存在于 $I 里——
// $R 文件已经改了名，从文件系统上看不出它原来是谁、原来在哪。凡是走普通删除的
// 清理动作——资源管理器、SHFileOperation、多数卸载器——都会在这里留痕。
//
// 采集范围是全量，不受 -days 时间窗限制，理由同 USB 接入历史：回收站不是滚动日志，
// 一个在时间窗之前被删、之后再没出现的攻击工具，恰恰是「清理完成」的形态，
// 按时间窗过滤会把最该看的那条裁掉。
//
// 返回 EventLogItem 而不是新建维度类型，同样与 USB 一致：删除动作单独看意义有限，
// 要和「工具落地」「日志被清」在同一条时间轴上对齐才构成完整的收尾叙事。
func CollectRecycleBin() []model.EventLogItem {
	var out []model.EventLogItem
	var denied []string
	for _, root := range recycleRoots() {
		items, deniedSID := scanRecycleRoot(root)
		out = append(out, items...)
		denied = append(denied, deniedSID...)
		if len(out) >= RecycleMaxItems {
			out = out[:RecycleMaxItems]
			break
		}
	}
	if n := len(denied); n > 0 {
		out = append(out, recycleAccessDeniedNotice(denied))
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Time, out[j].Time
		if (a == "") != (b == "") {
			return b == ""
		}
		return a > b
	})
	return out
}

// recycleRoots 列出各个已挂载盘上的 $Recycle.Bin 目录。
//
// 逐盘扫而不是只看系统盘：数据盘上的回收站是独立的，而攻击者动的往往是数据盘上的
// 东西（Web 站点目录、数据库备份、日志归档），只查 C 盘会把这些整个漏掉。
func recycleRoots() []string {
	var roots []string
	for c := 'A'; c <= 'Z'; c++ {
		// 新旧两种布局都试：$Recycle.Bin 是 Vista 以后的，RECYCLER 是 XP/2003 的。
		// 老服务器在生产环境里活得比想象中久，而它们往往正是没人管、被打穿的那批。
		for _, name := range []string{`$Recycle.Bin`, `RECYCLER`} {
			p := string(c) + `:\` + name
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				roots = append(roots, p)
			}
		}
	}
	return roots
}

// scanRecycleRoot 扫描一个 $Recycle.Bin 目录下所有用户的删除记录。
// 第二个返回值是读取受阻的 SID 子目录，交由调用方汇总成一条显式声明。
func scanRecycleRoot(root string) (items []model.EventLogItem, denied []string) {
	sids, err := os.ReadDir(root)
	if err != nil {
		return nil, []string{root}
	}
	for _, sd := range sids {
		if !sd.IsDir() {
			continue
		}
		sid := sd.Name()
		dir := filepath.Join(root, sid)
		ents, err := os.ReadDir(dir)
		if err != nil {
			// 别人的回收站在非管理员身份下读不到。这必须说出来而不是静默跳过：
			// 「只查到了自己删的文件」和「全机没有可疑删除」在报告上长得一样，
			// 而攻击者用的通常不是当前这个账号。
			if !errors.Is(err, fs.ErrNotExist) {
				denied = append(denied, dir)
			}
			continue
		}
		user := lookupSIDName(sid)
		// 先把本目录下现存的 $R 文件收成集合，用于判断每条 $I 的内容文件还在不在。
		present := make(map[string]bool, len(ents))
		for _, f := range ents {
			if n := f.Name(); strings.HasPrefix(n, "$R") {
				present[strings.ToLower(n)] = true
			}
		}
		for _, f := range ents {
			name := f.Name()
			if f.IsDir() || !strings.HasPrefix(name, "$I") {
				continue
			}
			if it, ok := recycleItemFor(filepath.Join(dir, name), name, sid, user, present); ok {
				items = append(items, it)
			}
			if len(items) >= RecycleMaxItems {
				return items, denied
			}
		}
	}
	return items, denied
}

// recycleItemFor 读一个 $I 文件并按判定结果决定是否产出条目。
func recycleItemFor(fullPath, name, sid, user string, present map[string]bool) (model.EventLogItem, bool) {
	st, err := os.Stat(fullPath)
	if err != nil || st.Size() > recycleMaxIndexSize {
		return model.EventLogItem{}, false
	}
	b, err := os.ReadFile(fullPath)
	if err != nil {
		return model.EventLogItem{}, false
	}
	e, err := parseRecycleIndex(b)
	if err != nil {
		return model.EventLogItem{}, false
	}
	e.SID, e.User, e.IndexPath = sid, user, fullPath
	e.HasData = present[strings.ToLower(recycleIndexToData(name))]

	score, reasons := recycleVerdict(e)
	if score == 0 {
		// 判定不命中就不产出。一台机器的回收站里躺着几百个文件，全报上来
		// 会把这个维度变成噪声源，而使用者对噪声源的处理方式是整个关掉。
		return model.EventLogItem{}, false
	}
	var r shared.RiskAccumulator
	r.Merge(score, reasons)
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Time:        shared.FmtLocalTime(e.Deleted),
		Channel:     "$Recycle.Bin",
		Category:    "文件删除痕迹",
		Detail:      RecycleDetail(e),
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}, true
}

// lookupSIDName 把 SID 解析成「域\账号」。解析不了返回空串。
//
// 解析失败是有信息量的，不是单纯的失败：账号已被删除时 SID 就查不到名字，
// 而「删完东西再把账号删掉」正是收尾动作的一部分。所以这里返回空串让上层
// 原样展示 SID，而不是编一个「未知用户」出来盖掉这个区别。
func lookupSIDName(sidStr string) string {
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return ""
	}
	acct, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return ""
	}
	if domain != "" {
		return domain + `\` + acct
	}
	return acct
}

// recycleAccessDeniedNotice 采集受限时的显式声明。
//
// 与 USB 侧同一条红线：使用者看到「无可疑删除记录」会当成阴性结论用于定案，
// 而权限不足下的空结果什么都不能说明。别人账号的回收站在非管理员身份下一律读不到，
// 这恰恰是最需要查的那部分——攻击者用的通常不是当前登录的这个账号。
func recycleAccessDeniedNotice(dirs []string) model.EventLogItem {
	show := dirs
	if len(show) > 5 {
		show = show[:5]
	}
	var r shared.RiskAccumulator
	r.Add(35, "有 "+shared.Itoa(len(dirs))+" 个回收站目录无法读取（"+strings.Join(show, "、")+
		" 等），这些用户的删除记录本次未采集")
	r.Add(0, "该结果为「未采集」而非「无记录」，不能作为「未发生可疑删除」的依据")
	r.Add(0, "其他用户的回收站需管理员权限，可用 PsExec -s -i 以 SYSTEM 身份重跑本工具")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:     "$Recycle.Bin",
		Category:    "删除痕迹采集受限",
		Detail:      "部分用户的回收站目录读取失败，文件删除痕迹未完整采集",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}
