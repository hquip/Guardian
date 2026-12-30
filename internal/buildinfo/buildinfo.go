// Package buildinfo 提供编译期注入的版本信息。
//
// 取证工具的每份产出都要能回答「这是哪个版本、什么时候构建的工具采集的」，否则报告在事后
// 复核或对外交付时无法自证；同一台主机两次扫描结论不同，也无从判断是环境变了还是工具变了。
// 因此版本号既进 stdout，也进扫描结果 JSON、HTML 报告、证据包清单与处置审计日志。
//
// 变量通过链接期注入，源码里保留可读默认值，直接 go run / go build 也不会打印空白：
//
//	go build -ldflags "-X guardian/internal/buildinfo.Version=v1.2.0 \
//	  -X guardian/internal/buildinfo.Commit=$(git rev-parse --short HEAD) \
//	  -X guardian/internal/buildinfo.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" ./cmd/guardian
//
// 没传 ldflags 时会退到 Go 工具链自动嵌入的 VCS 信息（见 commit / buildTime）。这层兜底不是
// 锦上添花：-X 的目标路径写错时链接器不会报错，注入只是静默失效，等发现时报告里已经是
// 一串 unknown 了。多一条独立来源，至少不会一问三不知。
package buildinfo

import (
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
)

// 这三个变量只允许由 -ldflags -X 覆盖，不要在运行时改写：审计日志与报告都引用它们，
// 中途变化会让同一次运行的产出自相矛盾。
var (
	Version   = "dev"     // 语义化版本号，如 v1.2.0
	Commit    = "unknown" // 构建所用的 git 短哈希
	BuildTime = "unknown" // 构建时间（UTC，RFC3339）
)

const unknown = "unknown"

// vcsOnce 缓存 debug.ReadBuildInfo 的解析结果。它要遍历 Settings，而 Short() 会被每条
// 审计日志调用一次，没必要重复解析。
var vcsOnce = sync.OnceValues(readVCS)

// readVCS 取出 Go 工具链在构建时自动嵌入的版本控制信息。
func readVCS() (rev, when string) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "", ""
	}
	return parseVCS(bi.Settings)
}

// parseVCS 从构建设置里解析出提交号与提交时间。
//
// 与 readVCS 分开是为了可测：能否拿到 VCS 信息取决于构建环境（非 git 仓库、-buildvcs=false
// 都拿不到），把解析逻辑留在依赖环境的函数里，等于这段代码永远没被测过——而它恰恰是
// 「忘传 ldflags」时唯一的兜底。
//
// revision 截断成 7 位短哈希与 git rev-parse --short 对齐；工作区有未提交改动时追加
// -dirty。这个后缀对取证工具是必要信息而非细节：dirty 构建意味着二进制里跑的代码在任何
// 提交中都找不到，它产出的报告无法被第三方复现，作为证据的分量完全不同。
func parseVCS(settings []debug.BuildSetting) (rev, when string) {
	var dirty bool
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
			if len(rev) > 7 {
				rev = rev[:7]
			}
		case "vcs.time":
			when = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev != "" && dirty {
		rev += "-dirty"
	}
	return rev, when
}

// version 返回版本号。go install module@version 装出来的二进制带有模块版本，
// 优先于源码里的 dev 占位值。
//
// 三条来源都空时回落到 "dev" 而不是返回空串：构建脚本写 -X ...Version=$(git describe --tags)
// 时，无 tag 的仓库会让 $(...) 展开成空，链接器照样注入。这里若原样返回，审计日志的
// version 字段就成了空值——一条没有来源标识的审计记录，看起来像是被人抹过。
func version() string {
	if Version != unknown && Version != "dev" && Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	if Version == "" {
		return "dev"
	}
	return Version
}

// commit 返回提交号，ldflags 注入值优先，退到工具链嵌入的 VCS revision。
func commit() string {
	if Commit != unknown && Commit != "" {
		return Commit
	}
	if rev, _ := vcsOnce(); rev != "" {
		return rev
	}
	return Commit
}

// buildTime 返回构建时间，ldflags 注入值优先，退到 VCS 提交时间。
//
// 退化时给的是提交时间而不是构建时间，两者含义不同，所以标注出来——取证场景里让人以为
// 知道确切时间，比明说不知道更坏。
func buildTime() string {
	if BuildTime != unknown && BuildTime != "" {
		return BuildTime
	}
	if _, when := vcsOnce(); when != "" {
		return when + "（提交时间，构建时间未注入）"
	}
	if BuildTime == "" {
		return unknown // 同 version()：明说不知道，好过留一片空白
	}
	return BuildTime
}

// Short 返回单行版本标识，用于报告页脚、JSON 字段、审计日志这类只需要一个短串的地方。
func Short() string {
	v := version()
	if c := commit(); c != unknown && c != "" {
		v += "+" + c
	}
	return v
}

// Full 返回多行的完整构建信息，用于 -version 输出。
// 带上 Go 版本与目标平台：交叉编译出来的二进制常被拷到陌生主机上跑，出问题时这两项是第一现场。
func Full() string {
	var b strings.Builder
	b.WriteString("Guardian 应急响应排查工具 " + version() + "\n")
	b.WriteString("提交:     " + commit() + "\n")
	b.WriteString("构建时间: " + buildTime() + "\n")
	b.WriteString("运行环境: " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + "\n")
	return b.String()
}
