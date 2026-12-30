package collector

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"guardian/collector/shared"
)

// 平台断言与真实实现的一致性检查：读本包的源码，把「这项能力只有 X 平台有」这类话
// 跟实现分布对一遍。
//
// 起因是 forensics_other.go 里三条返回给用户的文案——「证据采集仅支持 Linux 目标」
// 「进程内存 dump 仅支持 Linux 目标」「进程画像仅支持 Linux 目标」，而这三项在
// Windows 上全都有实现。那个文件的构建标签是 !linux && !windows，只在 macOS/BSD 上
// 编译，于是这几句话对着一个永远看不到 Windows 的屏幕，宣布 Windows 也没有这个功能。
// 看到的人会据此放弃一条本来走得通的路：换台 Windows 机器跑就是了。
//
// 这类错话有个共同形态：它不是写错时就错的，而是后来才变错的。写下「仅 Linux」那天
// 它是对的，半年后有人补上 Windows 实现，没有任何东西会提醒他回来改这句话——编译器
// 不读注释，行为测试不读文案，而这两个文件在开发者的机器上都不参与编译，连碰都碰不到。
// 所以这里不测行为，测的是源码文本与实现分布对不对得上。
//
// 盲区，说在前面：这是文本匹配，只认「断言词在平台名之前」的句式（platClaimWords
// 往后看一段）。反过来写的——把平台名放在前面的「Linux 特有」「Linux 独有」——它看
// 不见。没有向前后两个方向都扫，是因为反向窗口会把「Windows 上的对应面是……仅 Linux
// 有的那几项」这类正确的对照说明一并框进来，而误报会逼着后来的人把对的句子改坏，
// 那比漏报更糟。当初出错的七句用的都是正向句式，本包现存的平台说明也几乎都是。

// platClaimWords 会把某一个平台单拎出来说事的字。
//
// 「仅」「只」是正着说（这项能力只有 X 有），「非」是反着说（不是 X 的平台都没有）。
// 两种句式断言的是同一件事，也同样会在多一个平台补上实现之后变成假话。当初出错的
// 那个文件两种都用了：四个函数的文档写的是「在非 Linux 平台无操作」，另外三个的
// 错误串写的是「仅支持 Linux 目标」——只认一种句式就只能抓到一半。
const platClaimWords = "仅只非"

// platClaimSpan 从断言字往后看多少个字。纯粹是个上界，防止一段没有句读的长文本把
// 半篇注释都吞进来。真正决定边界的是 platClaimStop。
const platClaimSpan = 24

// platClaimStop 断言的收尾字符。
//
// 取一段而不是取整句：「仅在 Windows / Linux 上实现」这种同时点名两个平台的写法是
// 正确的，按整句取分不出它和错话的区别。而反过来，逗号必须算收尾——
// 「仅支持 Linux 目标，Windows 上请改用 PCHunter」这句里逗号后面那半句会把 Windows
// 也带进来，于是一条明确在劝人别用本工具的错话，读起来像是正确地点名了两个平台。
//
// 刻意不含括号：「仅在 Windows（注册表）与 Linux…」里的括号是平台细节不是句读，
// 在那里断开会把一条正确的双平台说明切成排他断言。
const platClaimStop = "。；;，,！!？?、"

// platSrcFile 一个源码文件的平台归属，以及里面需要核对的文字。
type platSrcFile struct {
	name     string
	tag      string
	plat     string // linux / windows / stub / any，见 platOfTag
	funcs    []platFuncDecl
	prose    []string // 函数文档以外的注释，主要是文件头那段
	literals []string
}

type platFuncDecl struct {
	name string
	doc  string
}

var (
	rePlatLinux   = regexp.MustCompile(`(^|[^!\w])linux\b`)
	rePlatWindows = regexp.MustCompile(`(^|[^!\w])windows\b`)
)

// platOfTag 把构建标签归成「哪个平台的真实现」。
//
// 只认正向选择。!linux 这样的标签虽然也会在 Windows 上编译，但它编译进去的是空壳；
// 把它算成「Windows 有实现」，整个检查就失去意义了——那类文件正是要核对的对象本身。
func platOfTag(tag string) string {
	switch {
	case tag == "":
		return "any"
	case rePlatLinux.MatchString(tag) && !strings.Contains(tag, "!linux"):
		return "linux"
	case rePlatWindows.MatchString(tag) && !strings.Contains(tag, "!windows"):
		return "windows"
	default:
		return "stub"
	}
}

func platOther(p string) string {
	if p == "linux" {
		return "windows"
	}
	return "linux"
}

// platParsePackage 解析本包全部非测试源码。
//
// go test 的工作目录就是包目录，直接 Glob 即可。用 go/parser 而不是正则扫文本，是因为
// 要把「注释里的字」和「字符串字面量里的字」分开看：前者说给下一个改代码的人，后者
// 直接印到用户屏幕上，两者错了的后果不同，报错也得分开说。
func platParsePackage(t *testing.T) []platSrcFile {
	t.Helper()
	var paths []string
	for _, pattern := range []string{"*.go", "ad/*.go", "cloud/*.go", "container/*.go", "middleware/*.go", "database/*.go", "forensics/*.go", "shared/*.go"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("列不出本包的源码文件：%v", err)
		}
		paths = append(paths, matches...)
	}
	fset := token.NewFileSet()
	var out []platSrcFile
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("解析 %s 失败：%v", p, err)
		}
		sf := platSrcFile{name: filepath.Base(p)}
		sf.tag = platBuildTag(f)
		sf.plat = platOfTag(sf.tag)
		isDoc := map[*ast.CommentGroup]bool{}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil {
				continue
			}
			sf.funcs = append(sf.funcs, platFuncDecl{name: fd.Name.Name, doc: platJoinDoc(fd.Doc)})
			isDoc[fd.Doc] = true
		}
		// 剩下的注释——文件头那段说明、常量与类型的文档——按文件粒度核对。
		// 当初的错话有一半就在文件头上：「本批服务端取证均针对 Linux 主机」写在那里，
		// 而下一个改这个文件的人先读到的正是它。
		for _, cg := range f.Comments {
			if !isDoc[cg] {
				sf.prose = append(sf.prose, platJoinDoc(cg))
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil {
					sf.literals = append(sf.literals, s)
				}
			}
			return true
		})
		out = append(out, sf)
	}
	if len(out) == 0 {
		t.Fatal("一个源码文件都没解析到——这个测试等于没跑")
	}
	return out
}

func platBuildTag(f *ast.File) string {
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:build ") {
				return strings.TrimSpace(strings.TrimPrefix(c.Text, "//go:build "))
			}
		}
	}
	return ""
}

// platJoinDoc 把文档注释拼成一行。
//
// 用空串而不是空格或换行拼接：中文注释换行处不留空格，一条断言经常正好被折在两行
// 之间（「……目前仅在 Windows / Linux\n// 上实现」）。用换行拼再按行找，这条断言就
// 会被切成两半，两半各自只看得见一个平台名——正好制造出一个假阳性。
func platJoinDoc(cg *ast.CommentGroup) string {
	if cg == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range cg.List {
		b.WriteString(strings.TrimSpace(strings.TrimPrefix(c.Text, "//")))
	}
	return b.String()
}

// platExclusiveClaims 挑出「只有某个平台有」这类排他断言，按被点名的平台归类。
//
// 判定方式：从 platClaimWords 里的字起往后取一段（到句读或 platClaimSpan 字为止），
// 这一段里若只出现了 Linux 与 Windows 中的一个，就算一条针对它的排他断言。
func platExclusiveClaims(text string) map[string][]string {
	out := map[string][]string{}
	r := []rune(text)
	for i := 0; i < len(r); i++ {
		if !strings.ContainsRune(platClaimWords, r[i]) {
			continue
		}
		end := i + platClaimSpan
		if end > len(r) {
			end = len(r)
		}
		for j := i + 1; j < end; j++ {
			if strings.ContainsRune(platClaimStop, r[j]) {
				end = j
				break
			}
		}
		span := strings.ToLower(string(r[i:end]))
		hasL := strings.Contains(span, "linux")
		hasW := strings.Contains(span, "windows")
		switch {
		case hasL && !hasW:
			out["linux"] = append(out["linux"], string(r[i:end]))
		case hasW && !hasL:
			out["windows"] = append(out["windows"], string(r[i:end]))
		}
	}
	return out
}

// platImpls 每个函数在哪些平台上有真实现。
func platImpls(files []platSrcFile) map[string]map[string]bool {
	idx := map[string]map[string]bool{}
	for _, f := range files {
		if f.plat != "linux" && f.plat != "windows" {
			continue
		}
		for _, fn := range f.funcs {
			if idx[fn.name] == nil {
				idx[fn.name] = map[string]bool{}
			}
			idx[fn.name][f.plat] = true
		}
	}
	return idx
}

// TestOtherStubsDoNotClaimWrongPlatformExclusivity 空壳文件不能宣布一个有实现的平台没有。
//
// 只查 *_other.go：本工具的两个目标平台是 Linux 与 Windows，而它们各自的实现文件在
// 对方平台上编译不到，唯一会同时对两者发表意见、又同时在两者上都不编译的，就是这批
// 空壳。它们说错了话，双平台的编译和测试都碰不到。
func TestOtherStubsDoNotClaimWrongPlatformExclusivity(t *testing.T) {
	files := platParsePackage(t)
	impls := platImpls(files)

	stubs, claims := 0, 0
	for _, f := range files {
		if !strings.HasSuffix(f.name, "_other.go") {
			continue
		}
		stubs++

		// 文件里任何一个函数在某平台有实现，就算这个文件涉及该平台——字符串字面量
		// 不挂在具体函数上（init 里注册的声明尤其如此），只能按文件粒度判。
		fileHas := map[string]bool{}
		for _, fn := range f.funcs {
			for p := range impls[fn.name] {
				fileHas[p] = true
			}
		}

		// 文档注释按函数本身的实现分布判，比按文件精确：一个文件里可以既有双平台
		// 实现的函数，也有真的只在 Linux 上有的函数。
		for _, fn := range f.funcs {
			for plat, spans := range platExclusiveClaims(fn.doc) {
				claims++
				if impls[fn.name][platOther(plat)] {
					t.Errorf("%s 的 %s 文档写着「%s」，但它在 %s 上有实现——"+
						"照这句话读的人会去重写一份已经存在的东西，或者反过来把这条路堵上",
						f.name, fn.name, strings.Join(spans, "、"), platOther(plat))
				}
			}
		}

		for _, lit := range f.literals {
			for plat, spans := range platExclusiveClaims(lit) {
				claims++
				if fileHas[platOther(plat)] {
					t.Errorf("%s 里有一条会印给用户的文案写着「%s」，而本文件的能力在 %s 上有实现——"+
						"看到它的人会放弃一条本来走得通的路（完整文案：%q）",
						f.name, strings.Join(spans, "、"), platOther(plat), lit)
				}
			}
		}

		for _, pr := range f.prose {
			for plat, spans := range platExclusiveClaims(pr) {
				claims++
				if fileHas[platOther(plat)] {
					t.Errorf("%s 的注释里写着「%s」，而本文件的能力在 %s 上有实现。"+
						"这句话确实同时涉及两个平台的话，把另一个平台名写进同一个分句即可",
						f.name, strings.Join(spans, "、"), platOther(plat))
				}
			}
		}
	}

	// 下面两条是这个测试的自检。它整套逻辑建立在「Glob 到了文件、认出了 _other.go、
	// 提取器真的能从中文里切出断言」之上，任何一环悄悄失效，上面的循环都会一声不响
	// 地零次迭代然后变绿——绿得和真的查过一模一样。
	if stubs < 10 {
		t.Errorf("只扫到 %d 个 *_other.go（本包应有十几个）——文件没被读到，这个测试等于没跑", stubs)
	}
	if claims == 0 {
		t.Error("一条排他断言都没提取出来。本包里「仅 Linux 实现」这类正确写法是有的（见 " +
			"integrity_other.go / rootkit_other.go），一条都切不出来说明提取器坏了")
	}
}

// TestOtherStubsBackRealImplementations 空壳必须是「某处有真实现」的那个壳。
//
// 一个 *_other.go 里的函数如果在 Linux 和 Windows 上都找不到真实现，那它就不是平台
// 适配层而是一段没人实现的死代码，而它长得和正常的空壳一模一样：调用方拿到 nil，
// 覆盖清单照常显示这个维度跑过了。上面那条检查也会被它带偏——「仅 Linux」这种话在
// 一个两边都没实现的函数上永远判不出错。
func TestOtherStubsBackRealImplementations(t *testing.T) {
	files := platParsePackage(t)
	impls := platImpls(files)
	for _, f := range files {
		if !strings.HasSuffix(f.name, "_other.go") {
			continue
		}
		for _, fn := range f.funcs {
			if fn.name == "init" {
				continue // 注册平台缺口声明用的，本来就没有对应实现
			}
			if len(impls[fn.name]) == 0 {
				t.Errorf("%s 给 %s 留了空壳，但 Linux 与 Windows 上都没有它的实现——"+
					"这个函数在所有平台上都返回空，而调用方与覆盖清单看不出区别", f.name, fn.name)
			}
		}
	}
}

// TestPlatClaimDetectorCatchesTheOriginalBug 拿当初那三条错话喂给提取器。
//
// 前面两条检查现在是绿的，但它们绿是因为代码已经改对了，证明不了检测器有用。这一条
// 直接把出错的原文塞进去：它必须红——不然上面两条只是在给一份改好的代码盖章。
// 后半段的反例同样必要，一个把所有句子都判成错话的检测器会被下一个人直接删掉。
func TestPlatClaimDetectorCatchesTheOriginalBug(t *testing.T) {
	for _, s := range []string{
		// 三条错误串与它们的函数文档，逐字照抄自出错时的 forensics_other.go。
		"证据采集仅支持 Linux 目标",
		"进程内存 dump 仅支持 Linux 目标",
		"进程画像仅支持 Linux 目标",
		"CollectEvidence 证据采集仅支持 Linux。",
		// 同一个文件里另一半错话用的是反着说的句式，也必须认出来。
		"本批服务端取证均针对 Linux 主机，非 Linux 平台为空实现。",
		"CollectForensicsPersist 在非 Linux 平台无操作。",
		"CollectWebServerLogs 在非 Linux 平台无操作。",
		"内存 dump 只在 Linux 上实现，其它平台返回空",
		// 逗号后面补一句「另一个平台请用别的工具」，是这类错话最常见的长相：它点到了
		// 两个平台的名字，却仍然在劝人别用本工具里一个真实存在的实现。按整句判就会
		// 因为看到 Windows 而放过它。
		"进程画像仅支持 Linux 目标，Windows 上请改用 PCHunter",
	} {
		if got := platExclusiveClaims(s); len(got["linux"]) == 0 {
			t.Errorf("没从 %q 里认出「只有 Linux 有」——检测器抓不到当初那个 bug，%v", s, got)
		}
	}
	for _, s := range []string{
		"CollectExecArtifacts 程序执行痕迹(Prefetch/UserAssist)目前仅 Windows 实现",
	} {
		if got := platExclusiveClaims(s); len(got["windows"]) == 0 {
			t.Errorf("没从 %q 里认出「只有 Windows 有」：%v", s, got)
		}
	}
	// 同时点名两个平台是正确写法，误报会逼着后来的人把正确的句子改坏。
	for _, s := range []string{
		"内存马签名扫描目前仅在 Windows / Linux 上实现，其它平台返回空",
		"容器 / WSL / 虚拟化的识别目前只覆盖 Linux 与 Windows",
		"程序执行痕迹在 Linux 与 Windows 上各有实现",
		"账号安全排查在 Linux 与 Windows 上各有实现，其它平台返回空集",
		"证据采集在当前平台没有实现；本工具的证据采集在 Linux 与 Windows 上均可用",
	} {
		if got := platExclusiveClaims(s); len(got) != 0 {
			t.Errorf("把正确的双平台写法误判成排他断言：%q → %v", s, got)
		}
	}
}

// TestUnsupportedOnThisPlatformNamesWhereItWorks 「本平台没有」必须同时说清哪里有。
//
// 只说没有，等于把一个能解决的问题包装成解决不了的：读的人手上可能正好有 Windows
// 机器。这也是它替换掉「仅支持 Linux」的全部理由——后者不但少说了一半，剩下那一半
// 还是错的。
func TestUnsupportedOnThisPlatformNamesWhereItWorks(t *testing.T) {
	got := shared.UnsupportedOnThisPlatform("证据采集")

	if !strings.Contains(got, "证据采集") {
		t.Errorf("没说是哪项能力：%s", got)
	}
	if !strings.Contains(got, runtime.GOOS) {
		t.Errorf("没点名当前平台（应含 %q）：%s", runtime.GOOS, got)
	}
	for _, kw := range []string{"Linux", "Windows"} {
		if !strings.Contains(got, kw) {
			t.Errorf("没说 %s 上是可用的，读的人会以为这条路整个不通：%s", kw, got)
		}
	}
	// 它自己不能犯它要修的那个错。
	if c := platExclusiveClaims(got); len(c) != 0 {
		t.Errorf("这句话本身就是一条排他断言 %v：%s", c, got)
	}
}
