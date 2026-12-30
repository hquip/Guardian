package shared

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

	"guardian/model"
)

type SnapshotBuffer struct {
	bytes.Buffer
	Limit    int
	HitLimit bool
}

func RecordLinuxSnapshot(src model.SourceScope, path string, count int, limited, denied bool) {
	switch {
	case limited && denied:
		src.HitLimit(path, count, "触发读取上限，且部分条目无法访问")
	case limited:
		src.HitLimit(path, count, "触发读取上限")
	case denied:
		src.Record(path, model.SourceNoPermission, count, "部分条目无法访问")
	default:
		src.Read(path, count, "")
	}
}

func (b *SnapshotBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := b.Limit - b.Len(); n > remaining {
		b.HitLimit = true
		p = p[:remaining]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}

func RunLinuxSnapshotCommand(timeout time.Duration, name string, args ...string) (string, model.SourceState, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	stdout := &SnapshotBuffer{Limit: 8 << 20}
	stderr := &SnapshotBuffer{Limit: 1024}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err := cmd.Run()
	if ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
		return "", model.SourceHitLimit, "命令执行超时"
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return "", model.SourceMissingDep, "缺少命令 " + name
	}
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		// SourceScope has no generic command failure state.
		return "", model.SourceNoPermission, "命令未能读取来源: " + detail
	}
	if stdout.HitLimit {
		txt := stdout.String()
		if last := strings.LastIndexByte(txt, '\n'); last >= 0 {
			return txt[:last+1], model.SourceHitLimit, "命令输出超过 8 MiB"
		}
		return "", model.SourceHitLimit, "命令输出超过 8 MiB"
	}
	return stdout.String(), model.SourceRead, ""
}

func ReadLinuxSnapshot(path string, Limit int64) (string, model.SourceState, string) {
	body, limited, err := ReadLinuxSnapshotFile(path, Limit)
	if err != nil {
		state, ok := model.ClassifyFileErr(err)
		if !ok {
			state = model.SourceNoPermission
		}
		return "", state, err.Error()
	}
	if limited {
		return body, model.SourceHitLimit, "文件超过读取上限"
	}
	return body, model.SourceRead, ""
}

func ReadLinuxSnapshotFile(path string, Limit int64) (string, bool, error) {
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
	data, err := io.ReadAll(io.LimitReader(f, Limit+1))
	if err != nil {
		return "", false, err
	}
	if int64(len(data)) > Limit {
		end := bytes.LastIndexByte(data[:Limit], '\n') + 1
		return string(data[:end]), true, nil
	}
	return string(data), false, nil
}
