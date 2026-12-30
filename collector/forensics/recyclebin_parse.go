package forensics

import (
	"encoding/binary"
	"errors"
	"path"
	"strings"
	"time"
	"unicode/utf16"

	"guardian/collector/shared"
)

// Windows 回收站 $I 元数据记录的解析与判定，外加两个平台共用的删除记录结构与加权层。
//
// 取证价值：文件被删进回收站后，原始的完整路径、大小和删除时刻只保存在 $I 里——
// 文件系统上那个 $R 文件已经改了名，看不出它原来是谁。攻击者收尾时删掉的工具、
// 脚本、日志，如果走的是普通删除（资源管理器、SHFileOperation、多数卸载器），
// 这条记录就是「他删了什么、什么时候删的、以哪个账号删的」的唯一凭证。
//
// 不带平台编译标签，理由同 winlog_sigs.go：这是纯字节解析，没有平台依赖。而 $I 有
// 两个版本，布局差一个变长字段——这种「偏移量算错就永远解析不出来」的代码不在开发机上
// 钉死，到了现场只会静默返回空，而报告照样显示「已执行、无记录」。那比不查更糟。
//
// Linux 侧的对称实现在 trash_parse.go（freedesktop .trashinfo）。分两个文件是因为格式
// 之间没有任何共同点，硬塞进一个解析器只会得到一堆 if 平台；共用的部分——recycleEntry、
// recycleDetail、deletionWeights——留在本文件，由那边直接调用。

// recycleEntry 一条回收站删除记录，Windows 的 $I 与 Linux 的 .trashinfo 共用这个结构。
//
// 两个平台的元数据文件格式毫无关系（一个是定长二进制，一个是 INI 文本），但记下来的是
// 同一组事实：哪个文件、多大、什么时候、谁删的、内容还能不能取回。共用结构体让 recycleDetail
// 与 deletionWeights 也能共用，报告里两个平台的删除痕迹读起来是同一种东西。
type RecycleEntry struct {
	OrigPath string    // 被删文件的原始完整路径（删除前的位置）
	Size     int64     // 原文件大小，字节
	Deleted  time.Time // 删除时刻
	// SID 执行删除的用户 SID，取自 $Recycle.Bin\<SID>\ 目录名；仅 Windows 有。
	//
	// Linux 侧留空——那边的归属是 Trash 目录所属的家目录，直接填进 User 就够了，
	// 编一个假的 SID 只会让报告多一列没有意义的东西。
	SID       string
	User      string // 删除者账号名；Windows 由 SID 解析（解析不出时为空），Linux 取家目录名
	IndexPath string // 元数据文件自身的路径（$I 或 .trashinfo），供人工复核
	// HasData 对应的内容副本是否还在（Windows 的 $R 文件 / Linux 的 files/ 下同名文件）。
	//
	// 它回答的是「这份证据能不能原样取回」，**不是**可疑与否的信号。这个区别是
	// 实机数据纠正的：一台没有任何攻击的个人机上，230 条 $I 里有 160 条（70%）
	// 没有配对的 $R——磁盘清理与存储感知会回收内容而留下元数据。
	// 早先版本按「内容被单独抹掉说明有人特意处理过」给它加 20 分，那会让
	// 每一条触发的记录都白拿一份加权，还附一句错误的推断。
	HasData bool
}

var errRecycleFormat = errors.New("不是有效的 $I 记录")

// recycleMaxItems 单次上报的删除记录条数上限，Windows 回收站与 Linux 回收站共用。
//
// 只对「已经命中判定」的记录计数，不是对回收站里的文件总数——那个数在一台用了几年的
// 机器上能到几千，而命中触发层的通常是个位数。这个上限是防御异常情况，不是采样。
//
// 两个平台共用同一个数字，否则同一份报告在 Windows 与 Linux 上「最多能看到多少条
// 删除痕迹」不一样，而这个差别不会写在任何地方。
const RecycleMaxItems = 200

const (
	// recycleHdrLen 头部固定部分：版本(8) + 原文件大小(8) + 删除时间 FILETIME(8)。
	recycleHdrLen = 24
	// recycleV1PathBytes 版本 1（Vista~Win8）的定长路径区：260 个 UTF-16 字符。
	recycleV1PathBytes = 520
	// recycleMaxPathChars 版本 2 变长路径的字符数上限。
	//
	// 这不是格式限制而是防御：长度字段来自磁盘上一个攻击者可以随意改写的文件，
	// 照着它的值去分配内存等于把分配大小的决定权交给对方。取 32768 远超 Windows
	// 实际路径上限（约 32767 字符），正常记录不会被它挡住。
	recycleMaxPathChars = 32768
)

// parseRecycleIndex 解析一个 $I 文件的字节内容。
//
// 两个版本的区别只在路径区：
//
//	版本 1（Vista/7/8）：头部之后是定长 520 字节，即 260 个 UTF-16 字符，NUL 补齐；
//	版本 2（Win10/11）： 头部之后先有 4 字节字符数（含结尾 NUL），再是变长路径。
//
// 版本号之外不做「宽容解析」：拿一个格式不符的文件硬凑出记录，产出的是编造的
// 路径和时间，而这份报告是要拿去定案的。解析不了就明确报错。
func parseRecycleIndex(b []byte) (RecycleEntry, error) {
	if len(b) < recycleHdrLen {
		return RecycleEntry{}, errRecycleFormat
	}
	var e RecycleEntry
	ver := binary.LittleEndian.Uint64(b[0:8])
	// 原文件大小按有符号读回：uint64 直接转 int64 在异常值上会变成负数，
	// 与其让报告里出现 -4611686018427387904 字节，不如认定这条记录不可信。
	sz := binary.LittleEndian.Uint64(b[8:16])
	if sz > 1<<62 {
		return RecycleEntry{}, errRecycleFormat
	}
	e.Size = int64(sz)
	if t, ok := shared.FiletimeUint64ToTime(binary.LittleEndian.Uint64(b[16:24])); ok {
		e.Deleted = t
	}

	var raw []byte
	switch ver {
	case 1:
		if len(b) < recycleHdrLen+recycleV1PathBytes {
			return RecycleEntry{}, errRecycleFormat
		}
		raw = b[recycleHdrLen : recycleHdrLen+recycleV1PathBytes]
	case 2:
		if len(b) < recycleHdrLen+4 {
			return RecycleEntry{}, errRecycleFormat
		}
		n := int(binary.LittleEndian.Uint32(b[recycleHdrLen : recycleHdrLen+4]))
		if n <= 0 || n > recycleMaxPathChars {
			return RecycleEntry{}, errRecycleFormat
		}
		start := recycleHdrLen + 4
		end := start + n*2
		// 长度字段声称的比文件实际有的多——记录被截断或被改过。
		// 截到实际长度再解析会得出一个「看起来正常」的短路径，那是编造证据。
		if end > len(b) {
			return RecycleEntry{}, errRecycleFormat
		}
		raw = b[start:end]
	default:
		return RecycleEntry{}, errRecycleFormat
	}

	e.OrigPath = decodeUTF16LE(raw)
	if e.OrigPath == "" {
		return RecycleEntry{}, errRecycleFormat
	}
	return e, nil
}

// decodeUTF16LE 把 UTF-16LE 字节解码成字符串，在第一个 NUL 处截断。
// 尾部补齐的 NUL 必须去掉——留着它们会让路径比较、后缀判断和报告显示全部出错。
func decodeUTF16LE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i : i+2])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return strings.TrimSpace(string(utf16.Decode(u)))
}

// recycleIndexToData 由 $I 文件名推出配对的 $R 文件名。
//
// 两者除首字母外完全相同（$IA1B2C3.log 对应 $RA1B2C3.log）。不是猜测，是回收站的
// 命名规则：删除时一次生成这一对，随机段和后缀都取自同一次调用。
func recycleIndexToData(name string) string {
	if len(name) < 2 || !strings.HasPrefix(name, "$I") {
		return ""
	}
	return "$R" + name[2:]
}

// recycleOffHours 视为「非工作时间」的小时区间（含起、不含止），与 USB 判定同口径。
const (
	recycleOffHoursStart = 0
	recycleOffHoursEnd   = 6
)

// recycleForensicExts 删掉基本没有正当理由的取证产物后缀。
var recycleForensicExts = map[string]string{
	".evtx": "Windows 事件日志",
	".etl":  "事件跟踪日志",
	".pf":   "Prefetch 执行痕迹",
}

// 脚本与可执行后缀见 attack_tools.go 的 execScriptExts——浏览器下载记录判定要问
// 同一个问题，那张表移过去共用了。在本模块里它只作加权、不单独触发：删掉一个
// setup.exe 或过期的 .bat 是每台机器都在发生的事。

// recycleVerdict 给一条删除记录评分。
//
// 基础分是 0，这是本模块最重要的一个决定：一台正常办公机的回收站里躺着几百个文件，
// 把「删过东西」本身当成风险，产出的就是几百条噪声，而使用者的第一反应是关掉整个维度。
// 只有被删的东西自己说明问题时才上报。
//
// 判定沿用 4104 那次实机误报换来的两层结构：
//
//   - 触发层：命中才允许上报。收的都是「删它没有正当理由」的东西——事件日志、
//     Web 目录下的脚本、攻击工具、系统目录下的文件。
//   - 加权层：非工作时段、$R 缺失、可执行后缀。这些在正常删除里太常见，
//     单独成立时假阳性率高到不可用，只能给已经成立的判定补充分数。
func recycleVerdict(e RecycleEntry) (int, []string) {
	if e.OrigPath == "" {
		return 0, nil
	}
	lower := strings.ToLower(strings.ReplaceAll(e.OrigPath, `\`, "/"))
	ext := strings.ToLower(path.Ext(lower))
	base := path.Base(lower)

	var sig int
	var reasons []string
	add := func(pts int, msg string) {
		sig += pts
		reasons = append(reasons, msg)
	}

	// 取证产物被删。这是反取证的直接动作：.evtx 正常情况下被事件日志服务独占，
	// 删得掉说明有人先停了服务或用了工具，不存在「误删」这种解释。
	//
	// 后缀与所在目录合成一条判据而不是各加一次分：它们描述的是同一件事——
	// winevt\Logs 下的文件本来就是 .evtx。分开计分等于把一个证据数两遍，
	// 结果是这条记录直接顶满 100 分，后面所有加权项（深夜删除、内容已被抹掉）
	// 全部失去意义，而那几项恰恰是用来区分紧迫程度的。
	switch {
	case recycleForensicExts[ext] != "":
		add(75, "删除的是"+recycleForensicExts[ext]+"文件（"+ext+
			"）——清除自身痕迹的直接动作（T1070.001 反取证）")
	case strings.Contains(lower, "/winevt/logs/"):
		add(75, "删除的文件来自事件日志目录 winevt\\Logs（T1070.001 清除 Windows 事件日志）")
	}

	// 攻击工具被删：工具存在过 + 事后被清理，比单独发现工具更能说明主观意图。
	if tool := MatchAttackTool(base); tool != "" {
		add(70, "文件名命中已知攻击工具「"+tool+"」——该工具曾在本机落地，事后被删除")
	}

	// Web 目录下的脚本被删：Webshell 清理的典型形态。放在触发层是因为
	// 站点目录里的 .jsp/.php/.aspx 是运行中的资产，删除走的应是发布流程而不是回收站。
	if isWebPath(lower) && ExecScriptExts[ext] {
		add(65, "删除的是 Web 站点目录下的脚本文件（"+ext+"）——Webshell 清理的典型形态（T1070.004）")
	}

	// 系统目录下的文件被删。这是一条**兜底**判据，只在上面几条都没命中时才计分：
	// 它表达的是「删的东西在系统目录里，但说不出更具体的问题」。winevt\Logs 本身
	// 就在 System32 下，若不加这个守卫，删一个 .evtx 会同时吃到「事件日志」和
	// 「系统目录」两份分，直接顶满 100——后面的加权项就再也区分不出紧迫程度了。
	//
	// 分数给到 medium 而不是 high：卸载程序、清理旧驱动都会命中，需要人工判断，
	// 不该占用高危区的注意力配额。
	if sig == 0 && (strings.Contains(lower, "/windows/system32/") || strings.Contains(lower, "/windows/syswow64/")) {
		add(50, "删除的是系统目录（System32/SysWOW64）下的文件，需核对是否为正常卸载")
	}

	if sig == 0 {
		return 0, nil // 触发层没命中就不上报：删除本身不是证据
	}
	return DeletionWeights(e, ext, sig, reasons, winRecycleDataDesc)
}

// deletionDataDesc 描述「被删文件的内容副本」在本平台的存放形态。
//
// 两个平台的回收站都把一条删除拆成「元数据 + 内容副本」两个文件，但名字完全不同：
// Windows 是同目录下的 $R 文件，Linux 是 files/ 子目录下的同名文件。措辞由调用方传进来，
// 而不是在加权层里判 runtime.GOOS——判据本身与平台无关，掺进平台判断就再也不能用构造
// 数据在双平台上钉住了：Linux 侧的分支在 Windows 的测试里永远走不到，反之亦然。
type DeletionDataDesc struct {
	Present string // 内容副本仍在时的说明
	Missing string // 内容副本已不存在时的说明
}

// winRecycleDataDesc Windows 回收站的内容副本形态：与 $I 同目录、只差首字母的 $R 文件。
var winRecycleDataDesc = DeletionDataDesc{
	Present: "配对的 $R 内容文件仍在回收站中，原文件可完整还原取证",
	Missing: "配对的 $R 内容文件已不存在，只剩这条元数据，原文件无法还原" +
		"（磁盘清理会回收内容而保留记录，此现象在正常机器上同样普遍，不单独构成可疑）",
}

// deletionWeights 删除记录评分的加权层，Windows 回收站与 Linux 回收站共用。
//
// 这三项单独成立时假阳性率高到不可用，只能给已经命中触发层的判定补充分数——它们区分的
// 是紧迫程度，不是可疑与否。所以 sig 必须已经非 0：触发层没命中的记录不该走到这里，
// 否则「深夜删了个可执行文件」就凭 25 分自己冒出来上报，而那是每台机器每周都在发生的事。
//
// 提出来共用而不是在 Linux 侧复制一份：这三段里有一段（内容副本存否）的措辞背后是一次
// 被实机数据推翻的判定，那段注释是这个模块最不该有第二个出处的东西——复制之后只改一处，
// 留下的另一处会把已经证伪的推断重新讲一遍。
func DeletionWeights(e RecycleEntry, ext string, sig int, reasons []string, desc DeletionDataDesc) (int, []string) {
	score := sig
	if !e.Deleted.IsZero() {
		if h := e.Deleted.Local().Hour(); h >= recycleOffHoursStart && h < recycleOffHoursEnd {
			score += 15
			reasons = append(reasons, "删除时间在 "+shared.FmtLocalTime(e.Deleted)+"（非工作时段），需核对当时是否有人在场")
		}
	}
	// 内容副本在不在都不加分，只如实说明取证可行性。
	//
	// 这里曾按「内容被单独抹掉 = 有人特意处理过」加 20 分，被实机数据推翻：
	// 一台没有任何攻击的个人机上，230 条 $I 里 160 条（70%）都没有配对的 $R——
	// 磁盘清理和存储感知会回收内容而留下元数据。一个在七成正常记录上都为真的
	// 现象不携带任何区分恶意的信息，拿它加权只会给每条记录白送一份分数和一句错话。
	//
	// 但这个字段本身要保留并说清楚：它决定了调查员下一步能做什么——
	// 内容还在就能把原文件整个取回，只剩元数据就只能拿到一行记录。
	if e.HasData {
		reasons = append(reasons, desc.Present)
	} else {
		reasons = append(reasons, desc.Missing)
	}
	if ExecScriptExts[ext] {
		score += 10
		reasons = append(reasons, "被删文件是可执行文件或脚本（"+ext+"）")
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

// recycleSize 把字节数写成人能读的形式。
//
// report 与 web 各有一个同名同逻辑的 humanSize——那两份服务于
// 各自的模板渲染，本包用不到（未导出），而为一个九行的格式化函数新起一个共享包
// 并不划算。这里换个名字是为了让「三份重复」在搜索时立刻现形，而不是伪装成同一个东西。
func recycleSize(n int64) string {
	const unit = 1024
	if n < unit {
		return shared.Itoa(int(n)) + " B"
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 3; v /= unit {
		div *= unit
		exp++
	}
	whole := n / div
	frac := (n % div) * 10 / div
	return shared.Itoa(int(whole)) + "." + shared.Itoa(int(frac)) + string("KMGT"[exp]) + "B"
}

// recycleDetail 一行内说清「谁、什么时候、删了哪个文件、多大」。
func RecycleDetail(e RecycleEntry) string {
	var b strings.Builder
	b.WriteString(e.OrigPath)
	if e.Size > 0 {
		b.WriteString(" 大小=" + recycleSize(e.Size))
	}
	if s := shared.FmtLocalTime(e.Deleted); s != "" {
		b.WriteString(" 删除时间=" + s)
	}
	switch {
	case e.User != "":
		b.WriteString(" 删除者=" + e.User)
	case e.SID != "":
		// SID 解析不出账号名时原样给出：它仍然能区分「不同的人删的」，
		// 而且账号已被删除本身就是需要注意的情况。
		b.WriteString(" 删除者SID=" + e.SID)
	}
	if !e.HasData {
		b.WriteString(" [内容文件已丢失]")
	}
	if e.IndexPath != "" {
		b.WriteString(" 记录=" + e.IndexPath)
	}
	return b.String()
}
