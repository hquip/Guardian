package action

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"guardian/internal/buildinfo"
)

// AuditEntry 一条处置动作的审计记录。
//
// 字段的取舍标准是「事后复核时必须能回答的问题」：什么时候、对什么、做了什么、成功没有、
// 谁发起的、用哪个版本的工具做的。缺任何一项，这条记录在事故复盘或对外交付时都站不住。
type AuditEntry struct {
	Time    string `json:"time"`   // RFC3339 带时区偏移，跨时区归档时不丢信息
	Unix    int64  `json:"unix"`   // 便于按时间排序 / 与其他日志对齐
	Action  string `json:"action"` // 动作名，如「封禁 IP」
	Target  string `json:"target"` // 作用对象：PID、路径、IP、账号名等
	Origin  string `json:"origin"` // 发起来源：Web 客户端地址、一键处置编排等
	Actor   string `json:"actor"`  // 执行身份（进程的 OS 用户），不是被处置的对象
	Host    string `json:"host"`
	PID     int    `json:"pid"`     // 本工具自身进程号，用于和系统日志里的行为对上
	Version string `json:"version"` // 工具版本，回答「这是哪个版本干的」
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// auditMu 串行化审计写入。
//
// Web 端每个请求一个 goroutine，多个处置可以同时发生。O_APPEND 在 Linux 上对小块写入
// 基本原子，Windows 上没有这个保证——审计日志被写成交错的半行比没有日志更糟，因为它看起来
// 像是完整记录。用一把进程内的锁换取每行完整，代价可以忽略（处置动作是人工触发的低频操作）。
var auditMu sync.Mutex

// AuditLogPath 返回审计日志路径，供界面提示用户去哪里查。
func AuditLogPath() string { return filepath.Join(stateDir(), "action-audit.log") }

// Do 执行一个处置动作并写入审计日志，返回动作本身的错误。
//
// 所有处置动作都要经这里包一层，理由是取证工具改动系统状态必须留痕：本工具能结束进程、
// 删账号、删服务、隔离网络，这些动作在事后看和攻击者的破坏行为长得一样。没有审计日志，
// 「这个服务是谁删的」就永远说不清，工具本身反倒成了取证的干扰项。
//
// 记录成功与失败两种结果：失败记录同样重要——它证明有人尝试过某个高危动作，也能解释
// 「为什么护栏挡下来了」。
//
// 落盘失败不阻断动作。处置的时效性高于留痕，磁盘满或家目录只读时仍应允许结束恶意进程；
// 写不进去的情况通过 error 回传给调用方，由界面告知使用者「这次处置没有留痕」。
func Do(name, target, origin string, fn func() error) error {
	err := fn()
	if auditErr := writeAudit(name, target, origin, err); auditErr != nil {
		// 动作本身的错误优先，它才是使用者要立刻看到的。
		if err == nil {
			return fmt.Errorf("动作已执行，但审计日志写入失败（本次处置未留痕）: %w", auditErr)
		}
	}
	return err
}

// Audit 直接记录一条审计，供动作已在别处执行完的场合使用。
func Audit(name, target, origin string, err error) error {
	return writeAudit(name, target, origin, err)
}

func writeAudit(name, target, origin string, actionErr error) error {
	e := AuditEntry{
		Action:  strings.TrimSpace(name),
		Target:  strings.TrimSpace(target),
		Origin:  strings.TrimSpace(origin),
		Actor:   currentActor(),
		PID:     os.Getpid(),
		Version: buildinfo.Short(),
		OK:      actionErr == nil,
	}
	now := time.Now()
	e.Time = now.Format(time.RFC3339)
	e.Unix = now.Unix()
	if e.Origin == "" {
		e.Origin = "unknown"
	}
	if h, err := os.Hostname(); err == nil {
		e.Host = h
	}
	if actionErr != nil {
		e.Error = actionErr.Error()
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}

	auditMu.Lock()
	defer auditMu.Unlock()
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	// 0o600：审计日志里有主机名、账号名、被隔离文件的原始路径，这些在多用户主机上不该对
	// 其他用户可读。O_APPEND 而非重写：只追加的日志才具备时间顺序的证据价值。
	f, err := os.OpenFile(AuditLogPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	// 显式 Sync：处置动作之后主机很可能被立刻断电、重启或重装，缓冲在页缓存里的记录会丢，
	// 而丢掉的恰好是最后一条——最需要留痕的那次操作。
	return f.Sync()
}

// currentActor 返回执行处置的身份。
//
// 优先用 user.Current()，它在 Windows 上给出 DOMAIN\user 形式，能区分是域管理员还是本机账号
// 做的操作。取不到时退到环境变量，最后退到 unknown——审计记录不该因为拿不到用户名就不写。
func currentActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	for _, k := range []string{"USERNAME", "USER", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "unknown"
}

// ReadAudit 读回最近的审计记录（按时间倒序，最新在前），供界面展示。
//
// limit <= 0 表示不限条数。解析不了的行整行跳过而不是报错退出：日志可能因断电留下半行，
// 一行坏掉不该让整份审计记录都读不出来。
func ReadAudit(limit int) ([]AuditEntry, error) {
	data, err := os.ReadFile(AuditLogPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	out := make([]AuditEntry, 0, len(lines))
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		out = append(out, e)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}
