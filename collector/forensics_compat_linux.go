//go:build linux

package collector

import (
	"context"
	"os"
	"os/exec"
	"time"

	"guardian/collector/shared"
)

func newPersist(category, name, command, location string, r riskAccumulator) PersistenceItem {
	return shared.ScoredPersistence(category, name, command, location, shared.RiskAccumulator{Score: r.score, Reasons: r.reasons})
}

// readFileLimit 读取文件前 limit 字节（防止超大文件撑爆内存）。
func readFileLimit(path string, limit int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if limit <= 0 {
		limit = 64 * 1024
	}
	buf := make([]byte, limit)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// fileSHA256 已移到 util.go 供双平台共用（纯桥接，与平台无关）。

// runCmd 执行命令并返回 stdout（失败返回空串），带 20s 超时；用于 getcap 等系统工具。
func runCmd(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}
