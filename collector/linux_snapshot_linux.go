package collector

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

type snapshotBuffer struct {
	bytes.Buffer
	limit    int
	hitLimit bool
}

func recordLinuxSnapshot(src SourceScope, path string, count int, limited, denied bool) {
	switch {
	case limited && denied:
		src.HitLimit(path, count, "触发读取上限，且部分条目无法访问")
	case limited:
		src.HitLimit(path, count, "触发读取上限")
	case denied:
		src.Record(path, SourceNoPermission, count, "部分条目无法访问")
	default:
		src.Read(path, count, "")
	}
}

func (b *snapshotBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := b.limit - b.Len(); n > remaining {
		b.hitLimit = true
		p = p[:remaining]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}

func runLinuxSnapshotCommand(timeout time.Duration, name string, args ...string) (string, SourceState, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	stdout := &snapshotBuffer{limit: 8 << 20}
	stderr := &snapshotBuffer{limit: 1024}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err := cmd.Run()
	if ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
		return "", SourceHitLimit, "命令执行超时"
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return "", SourceMissingDep, "缺少命令 " + name
	}
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		// SourceScope has no generic command failure state.
		return "", SourceNoPermission, "命令未能读取来源: " + detail
	}
	if stdout.hitLimit {
		txt := stdout.String()
		if last := strings.LastIndexByte(txt, '\n'); last >= 0 {
			return txt[:last+1], SourceHitLimit, "命令输出超过 8 MiB"
		}
		return "", SourceHitLimit, "命令输出超过 8 MiB"
	}
	return stdout.String(), SourceRead, ""
}

func readLinuxSnapshot(path string, limit int64) (string, SourceState, string) {
	body, limited, err := readLinuxSnapshotFile(path, limit)
	if err != nil {
		state, ok := ClassifyFileErr(err)
		if !ok {
			state = SourceNoPermission
		}
		return "", state, err.Error()
	}
	if limited {
		return body, SourceHitLimit, "文件超过读取上限"
	}
	return body, SourceRead, ""
}

func readLinuxSnapshotFile(path string, limit int64) (string, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, errors.New("不是常规文件")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", false, err
	}
	if int64(len(data)) > limit {
		end := bytes.LastIndexByte(data[:limit], '\n') + 1
		return string(data[:end]), true, nil
	}
	return string(data), false, nil
}
