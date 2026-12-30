package dataai

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

const ollamaJournalSource = "journalctl: ollama"

type journalBuffer struct {
	data  bytes.Buffer
	limit int
	hit   bool
}

func (b *journalBuffer) Write(p []byte) (int, error) {
	n := min(len(p), b.limit-b.data.Len())
	b.hit = b.hit || n < len(p)
	_, _ = b.data.Write(p[:n])
	return len(p), nil
}

func (c *check) ollamaJournal() ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "-u", "ollama", "--no-pager", "-n", "500", "-o", "short-iso")
	cmd.Env = append(cmd.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0")
	cmd.WaitDelay = 250 * time.Millisecond
	stdout, stderr := &journalBuffer{limit: logLimit}, &journalBuffer{limit: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	return c.ollamaJournalResult(stdout.data.Bytes(), stderr.data.String(), stdout.hit, err)
}

func (c *check) ollamaJournalResult(out []byte, diagnostic string, hit bool, err error) ([]byte, bool) {
	const source = ollamaJournalSource
	switch {
	case errors.Is(err, exec.ErrNotFound):
		c.src.MissingDep(source, "未安装 journalctl")
		return nil, false
	case errors.Is(err, os.ErrPermission) || strings.Contains(diagnostic, "insufficient permissions") ||
		strings.Contains(diagnostic, "Permission denied") || strings.Contains(diagnostic, "not seeing messages from other users"):
		c.src.NoPermission(source, "Ollama journal 读取权限不足")
		return out, err == nil
	case strings.Contains(diagnostic, "No journal files"):
		c.src.NotFound(source, "未发现 systemd journal")
		return nil, false
	case err != nil:
		c.src.Unavailable(source, "Ollama journal 读取失败或超时")
		return nil, false
	case hit:
		c.src.HitLimit(source, len(out), "达到 journal 读取字节上限")
		if i := bytes.LastIndexByte(out, '\n'); i >= 0 {
			return out[:i+1], true
		}
		return nil, false
	case len(bytes.TrimSpace(out)) == 0 || bytes.Equal(bytes.TrimSpace(out), []byte("-- No entries --")):
		c.src.NotFound(source, "Ollama journal 无记录")
		return nil, false
	default:
		c.src.Read(source, len(out), "最近 500 条记录")
		return out, true
	}
}
