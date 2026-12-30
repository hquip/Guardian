package shared

import "bytes"

// JavaClassMagic Java .class 文件魔数(0xCAFEBABE)。在私有/匿名内存里出现 = 运行时 defineClass
// 动态定义的类(内存马、也含框架动态代理/Lambda/CGLIB)。仅作信息量参考，不单独定级。
var JavaClassMagic = []byte{0xCA, 0xFE, 0xBA, 0xBE}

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

// SearchMemShellSigs 在一段进程内存里大小写不敏感匹配内存马签名，返回命中标签（去重由调用方做）。
func SearchMemShellSigs(buf []byte) []string {
	if len(buf) == 0 {
		return nil
	}
	return MemShellFamilyHits(bytes.ToLower(buf))
}

func MemShellFamilyHits(low []byte) []string {
	var out []string
	for _, s := range memShellSigs {
		if bytes.Contains(low, s.pat) {
			out = append(out, s.label)
		}
	}
	return out
}
