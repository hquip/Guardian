package action

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	gopsnet "github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"

	"guardian/collector/ot"
	"guardian/model"
)

var otGuard struct {
	sync.RWMutex
	enabled bool
	reason  string
}

var ErrOTGuard = errors.New("工业主机只读保护（read-only OT guardrail）")

func SetOTGuard(enabled bool, reason string) {
	otGuard.Lock()
	defer otGuard.Unlock()
	otGuard.enabled, otGuard.reason = enabled, reason
}

func OTGuardFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("GUARDIAN_OT_HOST"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func IsOTGuardEnabled() (bool, string) {
	if enabled, reason := configuredOTGuard(); enabled {
		return true, reason
	}
	if OTGuardFromEnv() {
		return true, "GUARDIAN_OT_HOST"
	}
	if detectLiveOTGuard() {
		return true, "本机实时检测到 OT/ICS 安装、进程或工业协议端口"
	}
	return configuredOTGuard()
}

func configuredOTGuard() (bool, string) {
	otGuard.RLock()
	defer otGuard.RUnlock()
	return otGuard.enabled, otGuard.reason
}

func detectLiveOTGuard() bool {
	if ot.DetectKnownRoots() {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sockets, _ := gopsnet.ConnectionsWithContext(ctx, "all")
	for _, c := range sockets {
		proto := ""
		if c.Type == 2 {
			proto = "udp"
		}
		conn := model.Connection{Proto: proto, LocalPort: c.Laddr.Port, RemotePort: c.Raddr.Port, Status: c.Status}
		if ot.DetectRuntime(nil, []model.Connection{conn}) {
			return true
		}
	}
	procs, _ := process.ProcessesWithContext(ctx)
	for _, p := range procs {
		name, _ := p.NameWithContext(ctx)
		exe, _ := p.ExeWithContext(ctx)
		if ot.DetectRuntime([]model.ProcessInfo{{Name: name, Exe: exe}}, nil) {
			return true
		}
		switch strings.TrimSuffix(strings.ToLower(name), ".exe") {
		case "java", "wrapper", "node", "python", "python3", "bash", "sh":
			cmdline, _ := p.CmdlineWithContext(ctx)
			cwd, _ := p.CwdWithContext(ctx)
			if ot.DetectRuntime([]model.ProcessInfo{{Name: name, Cmdline: cmdline, Cwd: cwd}}, nil) {
				return true
			}
		}
	}
	return false
}

func otGuardError(operation string) error {
	if enabled, reason := IsOTGuardEnabled(); enabled {
		return fmt.Errorf("拒绝%s：%w: %s", operation, ErrOTGuard, reason)
	}
	return nil
}
