//go:build linux

package container

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"guardian/model"
)

const (
	runtimeObjectLimit = 512
	runtimeFileLimit   = 2 << 20
	runtimeOutputLimit = 16 << 20
)

type RuntimeSources struct {
	src  model.SourceScope
	root string
}

func (s RuntimeSources) Path(p string) string { return filepath.Join(s.root, p) }

func (s RuntimeSources) withPart(part string) RuntimeSources {
	s.src = s.src.WithPart(part)
	return s
}

func (s RuntimeSources) FileError(name string, err error) {
	if !s.src.RecordFileErr(name, err, "") {
		s.src.NoPermission(name, "无法读取取证源: "+err.Error())
	}
}

func (s RuntimeSources) open(name string) (*os.File, error) {
	return s.openRuntimeFile(name, false)
}

func (s RuntimeSources) openRuntimeFile(name string, follow bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK
	if !follow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Open(s.Path(name), flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = errors.New("不是普通文件")
		}
		return nil, err
	}
	return f, nil
}

func (s RuntimeSources) File(name string, limit int, parse func([]byte) (int, error)) bool {
	return s.readRuntimeFile(name, limit, false, parse)
}

func (s RuntimeSources) readRuntimeFile(name string, limit int, follow bool, parse func([]byte) (int, error)) bool {
	f, err := s.openRuntimeFile(name, follow)
	if err != nil {
		s.FileError(name, err)
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		s.FileError(name, err)
		return false
	}
	if len(data) > limit {
		s.src.HitLimit(name, limit, "字节上限")
		return false
	}
	count, err := parse(data)
	if err != nil {
		s.src.Read(name, count, "读取成功，解析失败: "+err.Error())
		return false
	}
	s.src.Read(name, count, "")
	return true
}

func (s RuntimeSources) jsonFile(name string, dst any) bool {
	return s.File(name, runtimeFileLimit, func(data []byte) (int, error) {
		return 1, decodeRuntimeJSON(data, dst)
	})
}

func (s RuntimeSources) entries(name string, limit int, visit func(os.DirEntry)) {
	s.entriesFor(name, name, limit, visit)
}

func (s RuntimeSources) entriesFor(name, source string, limit int, visit func(os.DirEntry)) {
	dir, err := os.Open(s.Path(name))
	if err != nil {
		s.FileError(source, err)
		return
	}
	defer dir.Close()
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && err != io.EOF {
		s.FileError(source, err)
		return
	}
	if len(entries) > limit {
		s.src.HitLimit(source, limit, "目录条目上限")
		entries = entries[:limit]
	} else {
		s.src.Read(source, len(entries), "目录条目")
	}
	for _, entry := range entries {
		visit(entry)
	}
}

type runtimeOutput struct {
	buf     bytes.Buffer
	limit   int
	limited bool
}

func (o *runtimeOutput) Write(data []byte) (int, error) {
	over := len(data) > o.limit-o.buf.Len()
	if over {
		data = data[:o.limit-o.buf.Len()]
		o.limited = true
	}
	n, _ := o.buf.Write(data)
	if over {
		return n, errors.New("命令输出超过上限")
	}
	return n, nil
}

func (s RuntimeSources) command(ctx context.Context, source, binary string, args []string, parse func([]byte, bool) (int, bool, error)) {
	s.commandEnv(ctx, source, binary, args, nil, parse)
}

func (s RuntimeSources) commandEnv(ctx context.Context, source, binary string, args, env []string, parse func([]byte, bool) (int, bool, error)) {
	exe, err := exec.LookPath(binary)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			s.src.MissingDep(source, "未找到 "+binary)
		} else {
			s.src.NoPermission(source, "无法执行 "+binary)
		}
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	stdout, stderr := runtimeOutput{limit: runtimeOutputLimit}, runtimeOutput{limit: 16 << 10}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if ctx.Err() != nil || stdout.limited || errors.Is(err, exec.ErrWaitDelay) {
		count, _, _ := parse(stdout.buf.Bytes(), true)
		s.src.HitLimit(source, count, "命令超时或输出超过上限")
		return
	}
	if err != nil {
		msg := strings.ToLower(stderr.buf.String())
		switch {
		case errors.Is(err, os.ErrPermission), strings.Contains(msg, "permission denied"), strings.Contains(msg, "access denied"), strings.Contains(msg, "unauthorized"), strings.Contains(msg, "forbidden"), strings.Contains(msg, "provide credentials"):
			s.src.NoPermission(source, "命令或服务拒绝访问")
		case binary != "kubectl" && (strings.Contains(msg, "connection refused") || strings.Contains(msg, "cannot connect") || strings.Contains(msg, "no such file or directory") || strings.Contains(msg, "not found")):
			s.src.NotFound(source, "运行时端点或对象不可用")
		default:
			s.src.MissingDep(source, fmt.Sprintf("%s 无法返回数据 (%v)", binary, err))
		}
		return
	}
	count, limited, parseErr := parse(stdout.buf.Bytes(), false)
	switch {
	case limited:
		s.src.HitLimit(source, count, "记录数上限")
	case parseErr != nil:
		s.src.Read(source, count, "读取成功，解析失败: "+parseErr.Error())
	default:
		s.src.Read(source, count, "")
	}
}

func runtimeColumns(data []byte, skipHeader bool) []string {
	var ids []string
	for i, line := range strings.Split(string(data), "\n") {
		if skipHeader && i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			ids = append(ids, fields[0])
		}
	}
	return ids
}

func runtimeID(id string) bool {
	return id != "" && !strings.HasPrefix(id, "-") && !strings.ContainsAny(id, "/\\\x00") && id != "." && id != ".."
}

func NewRuntimeSources(scope model.SourceScope, root string) RuntimeSources {
	return RuntimeSources{src: scope, root: root}
}

func (s RuntimeSources) Scope() model.SourceScope { return s.src }
func (s RuntimeSources) Root() string             { return s.root }
