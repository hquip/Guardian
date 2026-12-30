//go:build linux

package forensics

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectTrashRecords Linux 回收站删除记录：谁在什么时候删掉了哪个文件。
//
// 与 Windows 侧 CollectRecycleBin 对称，取证价值也一样：这是「攻击者收尾动作」的证据。
// 被删的 Webshell、提权脚本、翻过的日志，只要走的是 gio trash / trash-cli / 文件管理器
// 删除，原始路径与删除时刻就留在 .trashinfo 里，而文件系统上那个文件已经不在原位了。
//
// 比 shell 历史可靠：history 可以清、可以关、root 用的那个 shell 可能压根没开；
// .trashinfo 是删除动作自己写下的副产品，清它需要额外一步，而收尾的人常常忘了这一步。
//
// 采集范围是全量，不受 -days 时间窗限制，理由同 Windows 侧：回收站不是滚动日志，
// 一个在时间窗之前被删、之后再没出现的攻击工具，恰恰是「清理完成」的形态，
// 按时间窗过滤会把最该看的那条裁掉。
//
// 返回 EventLogItem 而不是新建维度，同样与 Windows 侧一致：删除动作单独看意义有限，
// 要和「工具落地」「日志被清」在同一条时间轴上对齐才构成完整的收尾叙事。
func CollectTrashRecords() []model.EventLogItem {
	var out []model.EventLogItem
	uidNames := PasswdUIDNames(shared.ReadLinuxLines("/etc/passwd"))
	locs, denied := trashLocations(shared.LinuxHomeDirs(), uidNames)
	for _, loc := range locs {
		items, d := scanTrashLocation(loc)
		out = append(out, items...)
		denied = append(denied, d...)
		if len(out) >= RecycleMaxItems {
			out = out[:RecycleMaxItems]
			break
		}
	}
	if len(denied) > 0 {
		out = append(out, trashAccessDeniedNotice(denied))
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Time, out[j].Time
		// 无时间的排在最后：那是 DeletionDate 缺失或畸形的记录，以及采集受限声明。
		// 它们没有时刻可比，混在时间序列中间会让人以为读到了一个真实的时间点。
		if (a == "") != (b == "") {
			return b == ""
		}
		return a > b
	})
	return out
}

// trashLocation 一个回收站的位置、相对路径基准与归属账号。
type trashLocation struct {
	dir string // Trash 目录本身，其下有 info/ 与 files/
	// topDir .trashinfo 里相对路径的基准目录。
	//
	// freedesktop 规范允许 Path 是相对路径，基准是该回收站所属的 $topdir。不补全的话
	// 判据拿到的是「evil.sh」这样没有位置的路径，而位置是判据的全部依据——「/var/log 下的
	// 文件被删」和「家目录下的文件被删」是完全不同的两件事，丢了前缀就都变成了后者。
	topDir string
	user   string // 归属账号；解析不出时是 "uid=N" 这样的原样形式
}

// trashLocations 列出本机所有回收站。
//
// 两类都要收，理由与 Windows 侧「逐盘扫」完全相同：
//
//	家目录回收站  ~/.local/share/Trash     —— 交互式删除的默认落点
//	挂载点回收站  <挂载点>/.Trash-<uid>     —— 删的文件不在家目录所在分区时的落点
//
// 只查家目录会把数据盘上的删除整个漏掉，而攻击者动的往往正是数据盘上的东西——
// Web 站点目录、数据库备份、日志归档挂在独立分区上是生产环境的常态。
//
// 第二个返回值是探测受阻的位置。它必须从这一层往外传：读不到的回收站进不了 locs，
// 也就走不到 scanTrashLocation，那边的受限声明再完备也收不到它。实机验证下这正是
// 非 root 身份跑的默认结果——root 的回收站整个消失，报告却显示「已执行、无可疑删除」。
//
// homes 由调用方传入而不是自己调 homeDirs()，为的是让受限声明能被测试钉住：这条声明
// 只在「目录存在但进不去」时产生，而开发机与 CI 跑测试时几乎总是 root——root 读得到
// 一切，那条分支在真实权限下永远走不到。传参之后可以用「父路径是个普通文件」
// （ENOTDIR）这类不依赖权限的构造覆盖同一条分支。
func trashLocations(homes []string, uidNames map[int]string) (locs []trashLocation, denied []string) {
	// 按「设备号 + inode」去重，不按路径字符串。
	//
	// 同一个回收站目录会通过多个路径被看到：bind mount（mount --bind、WSL 的
	// /mnt/wslg/distro）、容器的挂载视图、快照挂载，都让同一份数据在 /proc/mounts 里
	// 出现在两个挂载点下。路径字符串不同，去重失效，于是同一条删除痕迹在报告里出现两次，
	// 读的人会以为「两个地方都有」或「删了两次」；更实际的损害是 recycleMaxItems
	// 那 200 条的额度被重复项吃掉，真实记录被挤出去。
	//
	// 反过来不在挂载点层面去重：bind mount 的两个视图可以挂的是不同子树
	// （mount --bind /data /mnt/x），那时设备号相同而内容不同，按设备号跳过挂载点会漏掉。
	// 在 Trash 目录这一层比对 inode 才是精确的。
	seen := make(map[[2]uint64]bool)
	addDir := func(dir, topDir, user string) error {
		if dir == "" {
			return nil
		}
		st, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return nil
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			id := [2]uint64{uint64(sys.Dev), uint64(sys.Ino)}
			if seen[id] {
				return nil
			}
			seen[id] = true
		}
		locs = append(locs, trashLocation{dir: dir, topDir: topDir, user: user})
		return nil
	}

	for _, home := range homes {
		user := filepath.Base(home)
		var blocked bool
		for _, cand := range []string{
			// topDir 传 "/" 而不是家目录：规范里 home trash 的 $topdir 是家目录所在**分区**的
			// 挂载点，而那个挂载点这里判不出来（/home 可能是独立分区，也可能就在 / 上）。
			// 实测各实现（gio、trash-cli）在 home trash 里写的都是绝对路径，补全逻辑走不到；
			// 万一遇到相对路径，按 "/" 补出的前缀虽然可能不精确，也比留一个无位置的裸文件名强。
			filepath.Join(home, ".local", "share", "Trash"),
			// 老规范（KDE3/GNOME2 时代）的位置。生产环境里的老服务器活得比想象中久，
			// 而它们往往正是没人管、被打穿的那批——同 Windows 侧还在查 RECYCLER 的理由。
			filepath.Join(home, ".Trash"),
		} {
			err := addDir(cand, "/", user)
			// 不存在是正常的：没用过回收站的账号本来就没有这个目录，绝大多数服务器账号
			// 两个候选都没有。只有「存在但进不去」才是缺口。
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				blocked = true
			}
		}
		// 同一个家目录下两个候选都读不到时只记一条：失败原因是同一个（进不去这个家目录），
		// 记两条只是把声明冲长——一台 20 个用户的机器会产出 40 条内容重复的受限记录，
		// 而声明只展示前几条，真正特殊的那个反而被挤掉。
		if blocked {
			denied = append(denied, home+"（家目录不可访问，其回收站未采集）")
		}
	}

	for _, mp := range localMountPoints() {
		// <挂载点>/.Trash-<uid>：规范里的首选形态，每个 uid 一个目录。
		ents, err := os.ReadDir(mp)
		if err != nil {
			// 挂载点根目录读不到意味着整个分区上的删除记录都没查。这条噪声值得容忍：
			// 非 root 下 /var/lib/docker 这类目录确实读不到，但「那个分区没查」是事实，
			// 而把它咽下去就等于让报告替使用者做了「这里应该没事」的判断。
			if !errors.Is(err, fs.ErrNotExist) {
				denied = append(denied, mp+"（挂载点不可读，该分区回收站未采集）")
			}
			continue
		}
		for _, e := range ents {
			name := e.Name()
			if !e.IsDir() || !strings.HasPrefix(name, ".Trash-") {
				continue
			}
			addDir(filepath.Join(mp, name), mp, trashUIDUser(strings.TrimPrefix(name, ".Trash-"), uidNames))
		}
		// <挂载点>/.Trash/<uid>：规范里的备选形态，由管理员预先创建并置 sticky 位。
		// 少见但确实存在，而漏掉它的代价是整个分区上的删除记录都看不到。
		shared := filepath.Join(mp, ".Trash")
		if sents, err := os.ReadDir(shared); err == nil {
			for _, e := range sents {
				if !e.IsDir() {
					continue
				}
				addDir(filepath.Join(shared, e.Name()), mp, trashUIDUser(e.Name(), uidNames))
			}
		}
	}
	return locs, denied
}

// trashUIDUser 把回收站目录名里的 uid 还原成账号名，解析不出时原样保留。
//
// 不编造「未知用户」：uid 本身能区分「不同的人删的」，而查不到名字这件事有信息量——
// 删完东西再把账号删掉正是收尾动作的一部分，盖成「未知用户」就把这个区别抹掉了。
func trashUIDUser(uidStr string, uidNames map[int]string) string {
	uid, err := strconv.Atoi(uidStr)
	if err != nil {
		return "uid=" + uidStr
	}
	if n := uidNames[uid]; n != "" {
		return n
	}
	return "uid=" + uidStr
}

// trashFSWhitelist 会去找回收站的文件系统类型。
//
// 用白名单而不是黑名单：黑名单漏一个伪文件系统，扫描就会去遍历 /proc 或 /sys 下的
// 几万个节点，而那里面一个回收站都不会有。白名单漏一个真实文件系统只是少查一个分区，
// 代价小得多，而且这种情况下 CollectTrashRecords 至少还覆盖着全部家目录。
var trashFSWhitelist = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "jfs": true, "reiserfs": true, "ufs": true, "overlay": true,
	// 外接盘与共享盘：数据外带、以及「把工具放在 U 盘上用完就删」的落点。
	"vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "fuseblk": true,
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true,
}

// localMountPoints 从 /proc/mounts 取出值得去找回收站的挂载点。
func localMountPoints() []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range shared.ReadLinuxLines("/proc/mounts") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		// 挂载点里的空格等字符在 /proc/mounts 里是八进制转义（\040）。不还原的话
		// 「/mnt/data disk」这种挂载点会被当成不存在而整个跳过。
		mp, fstype := unescapeMountPath(f[1]), f[2]
		if !trashFSWhitelist[fstype] || seen[mp] {
			continue
		}
		// 挂载点可以是一个**文件**：bind mount 单个文件是常规手法（WSL 的
		// /mnt/wslg/versions.txt、容器里注入的 /etc/resolv.conf 都是这样）。
		// 一个文件上不可能有回收站，而放它过去的后果不是白扫一遍——ReadDir 会得到
		// ENOTDIR，于是它被报成「挂载点不可读」，凭空产出一条 35 分的采集受限声明。
		// 实机验证下 root 身份跑（读得到一切、本该零缺口）也会看到这条，那种噪声会
		// 直接教使用者忽略整类受限声明，而那类声明是本模块最不该被忽略的东西。
		//
		// stat 失败时保留：那时无法判断它是不是目录，而「读不到」本身就是要声明的缺口。
		if st, err := os.Stat(mp); err == nil && !st.IsDir() {
			continue
		}
		seen[mp] = true
		out = append(out, mp)
	}
	return out
}

// unescapeMountPath 还原 /proc/mounts 里的八进制转义（空格 \040、制表 \011、换行 \012、反斜杠 \134）。
func unescapeMountPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 4
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// scanTrashLocation 扫描一个回收站目录下的全部删除记录。
// 第二个返回值是读取受阻的目录，交由调用方汇总成一条显式声明。
func scanTrashLocation(loc trashLocation) (items []model.EventLogItem, denied []string) {
	infoDir := filepath.Join(loc.dir, "info")
	ents, err := os.ReadDir(infoDir)
	if err != nil {
		// 别人家目录下的回收站在非 root 身份下读不到。这必须说出来而不是静默跳过：
		// 「只查到了自己删的文件」和「全机没有可疑删除」在报告上长得一样，
		// 而攻击者用的通常不是当前这个账号。
		//
		// 目录不存在则不算受限：没用过回收站的账号本来就没有这个目录，
		// 把它报成「采集受限」会让声明里塞满噪声，真正读不到的那几个反而被淹掉。
		if !errors.Is(err, fs.ErrNotExist) {
			denied = append(denied, infoDir)
		}
		// 老式布局（KDE3）把 .trashinfo 直接放在 Trash 目录下，没有 info/ 子目录。
		// 回退再试一次，否则那类回收站会整个静默漏掉。
		if ents, err = os.ReadDir(loc.dir); err != nil {
			return nil, denied
		}
		infoDir = loc.dir
	}
	filesDir := filepath.Join(loc.dir, "files")
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".trashinfo") {
			continue
		}
		if it, ok := trashItemFor(filepath.Join(infoDir, name), filesDir, name, loc); ok {
			items = append(items, it)
		}
		if len(items) >= RecycleMaxItems {
			return items, denied
		}
	}
	return items, denied
}

// trashItemFor 读一条 .trashinfo 并按判定结果决定是否产出条目。
func trashItemFor(infoPath, filesDir, name string, loc trashLocation) (model.EventLogItem, bool) {
	st, err := os.Stat(infoPath)
	if err != nil || st.Size() > TrashInfoMaxSize {
		return model.EventLogItem{}, false
	}
	b, err := os.ReadFile(infoPath)
	if err != nil {
		return model.EventLogItem{}, false
	}
	e, err := ParseTrashInfo(b, loc.topDir)
	if err != nil {
		return model.EventLogItem{}, false
	}
	e.User, e.IndexPath = loc.user, infoPath

	// 内容副本与原文件大小都来自 files/ 下那个同名文件：.trashinfo 里没有大小字段。
	// 用 Lstat 而不是 Stat：被删的可能是一个指向别处的符号链接，跟随它会拿到链接目标的
	// 大小（甚至因为目标已不存在而判定内容副本丢失），而这里问的是「回收站里还有没有
	// 这个条目的内容」。
	dataPath := filepath.Join(filesDir, strings.TrimSuffix(name, ".trashinfo"))
	if fi, err := os.Lstat(dataPath); err == nil {
		e.HasData = true
		if fi.Mode().IsRegular() {
			e.Size = fi.Size()
		}
	}

	score, reasons := TrashVerdict(e)
	if score == 0 {
		// 判定不命中就不产出。一台开发机的回收站里躺着几百个文件，全报上来
		// 会把这个维度变成噪声源，而使用者对噪声源的处理方式是整个关掉。
		return model.EventLogItem{}, false
	}
	var r shared.RiskAccumulator
	r.Merge(score, reasons)
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Time:        shared.FmtLocalTime(e.Deleted),
		Channel:     "Trash",
		Category:    "文件删除痕迹",
		Detail:      RecycleDetail(e),
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}, true
}

// trashAccessDeniedNotice 采集受限时的显式声明。
//
// 与 Windows 侧同一条红线：使用者看到「无可疑删除记录」会当成阴性结论用于定案，
// 而权限不足下的空结果什么都不能说明。别人家目录下的回收站在非 root 身份下一律读不到，
// 这恰恰是最需要查的那部分——攻击者用的通常不是当前登录的这个账号。
func trashAccessDeniedNotice(dirs []string) model.EventLogItem {
	show := dirs
	// 只列前几条并把总数说清楚：一台几十个账号的机器在非 root 身份下每个账号都读不到，
	// 全列出来这条声明会长到没人读完，而「有多少个位置没查」这个数字本身已经足够说明
	// 结论的可信范围。完整清单用 sudo 重跑就能拿到，那也是这条声明真正要促成的动作。
	if len(show) > 5 {
		show = show[:5]
	}
	var r shared.RiskAccumulator
	r.Add(35, "有 "+shared.Itoa(len(dirs))+" 个位置的回收站无法读取（"+strings.Join(show, "、")+
		" 等），这些位置的删除记录本次未采集")
	r.Add(0, "该结果为「未采集」而非「无记录」，不能作为「未发生可疑删除」的依据")
	r.Add(0, "其他用户家目录下的回收站需 root 权限，可用 sudo 重跑本工具")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:     "Trash",
		Category:    "删除痕迹采集受限",
		Detail:      "部分用户的回收站目录读取失败，文件删除痕迹未完整采集",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}
