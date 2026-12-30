package collector

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
)

// memScanLimitMB 单进程内存扫描上限(MB)，可通过 SetMemScanLimitMB 调整（大堆服务器可调大）。
var memScanLimitMB int64 = 1536

// SetMemScanLimitMB 设置内存马扫描的单进程上限(MB)；<=0 用默认 1536。
func SetMemScanLimitMB(n int) {
	if n > 0 {
		atomic.StoreInt64(&memScanLimitMB, int64(n))
	}
}

func memScanLimitBytes() int64 { return atomic.LoadInt64(&memScanLimitMB) * 1024 * 1024 }

// cafeMagic Java .class 文件魔数(0xCAFEBABE)。在私有/匿名内存里出现 = 运行时 defineClass
// 动态定义的类(内存马、也含框架动态代理/Lambda/CGLIB)。仅作信息量参考，不单独定级。
var cafeMagic = []byte{0xCA, 0xFE, 0xBA, 0xBE}

// memShellSig 内存马家族明文签名。这是「低误报基线」：能抓已知工具 / 默认或未加密的内存马；
// 完全自定义/加密的内存马需 JVM-attach 枚举 Filter/Servlet 才能高保真识别（见 README 的 Option B）。
type memShellSig struct {
	pat   []byte // 小写明文
	label string
}

// memShellSigs 仅收录在合法 Web 中间件进程内存里几乎不会出现的高置信特征，控制误报。
var memShellSigs = []memShellSig{
	{[]byte("godzillafilter"), "哥斯拉(Godzilla) Filter 内存马"},
	{[]byte("godzilla"), "哥斯拉(Godzilla)特征"},
	{[]byte("behinderfilter"), "冰蝎(Behinder) Filter 内存马"},
	{[]byte("behinder"), "冰蝎(Behinder)特征"},
	{[]byte("rebeyond"), "冰蝎作者标识(rebeyond)"},
	{[]byte("suo5"), "Suo5 内存隧道/代理"},
	{[]byte("antsword"), "蚁剑(AntSword)内存马"},
	{[]byte("com/metasploit"), "Meterpreter Java 载荷"},
	{[]byte("memshelllearning"), "内存马学习/注入框架"},
	{[]byte("injectorfilter"), "内存马 Filter 注入器"},
	{[]byte("cmd_filter"), "命令执行 Filter 内存马"},
	// 额外低误报家族/工具标识
	{[]byte("gigan_"), "Gigan 内存马框架"},
	{[]byte("memshellparty"), "MemShellParty 生成器"},
	{[]byte("godzilla.pass"), "哥斯拉密钥参数(pass)"},
	{[]byte("antsword_"), "蚁剑内存马注入"},
	{[]byte("payloadv2.java"), "内存马载荷模板"},
	{[]byte("tomcatfilterchain"), "Tomcat Filter 链注入"},
	// .NET / IIS 内存马
	{[]byte("iisraid"), ".NET IIS-Raid 内存马"},
	{[]byte("iis_raid"), ".NET IIS-Raid 内存马"},
	{[]byte("sharpmemshell"), ".NET SharpMemshell 内存马"},
	{[]byte("ihttpmodulememshell"), ".NET HttpModule 内存马"},
	{[]byte("httphandlermemshell"), ".NET HttpHandler 内存马"},
	// Python / Node 内存马
	{[]byte("pythonmemshell"), "Python 内存马"},
	{[]byte("nodejsmemshell"), "Node.js 内存马"},
	{[]byte("expressmemshell"), "Node/Express 内存马"},
}

// memScanDiag 描述一次进程内存扫描的实际读取状态，用于避免把「无权限读内存」误报为「已扫描无特征」。
type memScanDiag struct {
	status SourceState
	detail string
	bytes  int64
}

// searchMemShellSigs 在一段进程内存里大小写不敏感匹配内存马签名，返回命中标签（去重由调用方做）。
func searchMemShellSigs(buf []byte) []string {
	if len(buf) == 0 {
		return nil
	}
	return memShellFamilyHits(bytes.ToLower(buf))
}

func memShellFamilyHits(low []byte) []string {
	var out []string
	for _, s := range memShellSigs {
		if bytes.Contains(low, s.pat) {
			out = append(out, s.label)
		}
	}
	return out
}

func memReadOpenError(err error) memScanDiag {
	if state, ok := ClassifyFileErr(err); ok {
		return memScanDiag{status: state, detail: err.Error()}
	}
	return memScanDiag{status: SourceNoPermission, detail: "无法打开进程内存: " + err.Error()}
}

func memReadResult(scanned, maxScan int64, cappedRegions int, regionLimit bool, readErr error) memScanDiag {
	status := SourceRead
	details := []string{fmt.Sprintf("已读 %d 字节", scanned)}
	if scanned >= maxScan {
		status = SourceHitLimit
		details = append(details, "达到单进程内存扫描上限（可用 -mem-limit 调大）")
	}
	if cappedRegions > 0 {
		status = SourceHitLimit
		details = append(details, fmt.Sprintf("有 %d 个内存区超过单区 128MB 上限，尾部未扫描", cappedRegions))
	}
	if regionLimit {
		status = SourceHitLimit
		details = append(details, "达到内存区遍历上限")
	}
	if scanned == 0 || readErr != nil {
		if status != SourceHitLimit {
			status = SourceNoPermission
			if state, ok := ClassifyFileErr(readErr); scanned == 0 && ok {
				status = state
			}
		}
		if readErr != nil {
			details = append(details, "无法完整读取进程内存: "+readErr.Error())
		} else {
			details = append(details, "未读取到可扫描的内存")
		}
	}
	return memScanDiag{status: status, detail: strings.Join(details, "；"), bytes: scanned}
}

func scanMemShell(pid int32, rt memRuntime) (families, heuristics []string, phpBackdoor bool, dyn int, coverage memScanDiag) {
	family, heuristic := map[string]bool{}, map[string]bool{}
	coverage = forProcMemChunks(pid, func(buf []byte, private bool) {
		low := bytes.ToLower(buf)
		for _, lbl := range memShellFamilyHits(low) {
			family[lbl] = true
		}
		for _, lbl := range runtimeMemoryHits(rt, low) {
			heuristic[lbl] = true
		}
		if rt == memRuntimePHP && private && !phpBackdoor {
			phpBackdoor = phpMemoryBackdoorHit(low)
		}
		if private {
			dyn += bytes.Count(buf, cafeMagic)
		}
	})
	for hit := range family {
		families = append(families, hit)
	}
	for hit := range heuristic {
		heuristics = append(heuristics, hit)
	}
	sort.Strings(families)
	sort.Strings(heuristics)
	return
}
