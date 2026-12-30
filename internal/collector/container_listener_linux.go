//go:build linux

package collector

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type dockerListenerOwner struct {
	pid     string
	dockerd bool
}

func (s runtimeSources) dockerListenerOwners(targets map[string]bool) map[string]dockerListenerOwner {
	const source = "Docker TCP /proc/*/fd"
	const limit = 65536
	remaining, denied := limit, false
	owners := make(map[string]dockerListenerOwner)
	s.entriesFor("/proc", "Docker TCP 监听归属: /proc", 32768, func(entry os.DirEntry) {
		pid := entry.Name()
		if n, err := strconv.Atoi(pid); err != nil || n <= 0 || !entry.IsDir() || remaining == 0 {
			return
		}
		root := filepath.Join("/proc", pid)
		fdPath := filepath.Join(root, "fd")
		fd, err := os.Open(s.path(fdPath))
		if err != nil {
			denied = denied || errors.Is(err, os.ErrPermission)
			return
		}
		defer fd.Close()
		var owner *dockerListenerOwner
		for remaining > 0 {
			names, err := fd.Readdirnames(min(128, remaining))
			for _, name := range names {
				remaining--
				link, err := os.Readlink(s.path(filepath.Join(fdPath, name)))
				if err != nil {
					denied = denied || errors.Is(err, os.ErrPermission)
					continue
				}
				id, ok := strings.CutPrefix(link, "socket:[")
				if !ok || !strings.HasSuffix(id, "]") || !targets[strings.TrimSuffix(id, "]")] {
					continue
				}
				id = strings.TrimSuffix(id, "]")
				if owner == nil {
					var comm, executable string
					s.file(filepath.Join(root, "comm"), 256, func(data []byte) (int, error) {
						comm = strings.TrimSpace(string(data))
						return 1, nil
					})
					s.file(filepath.Join(root, "cmdline"), 128<<10, func(data []byte) (int, error) {
						name, _, _ := strings.Cut(string(data), "\x00")
						executable = filepath.Base(name)
						return 1, nil
					})
					owner = &dockerListenerOwner{}
					if comm != "" && executable != "." {
						*owner = dockerListenerOwner{pid, comm == "dockerd" && executable == "dockerd"}
					}
				}
				if owner.pid != "" && (!owners[id].dockerd || owner.dockerd && owner.pid < owners[id].pid) {
					owners[id] = *owner
				}
			}
			if err != nil {
				denied = denied || errors.Is(err, os.ErrPermission)
				break
			}
		}
	})
	if remaining == 0 {
		s.src.HitLimit(source, limit, "文件描述符上限")
	} else if denied && len(owners) < len(targets) {
		s.src.NoPermission(source, "部分文件描述符不可读取")
	} else {
		s.src.Read(source, len(owners), "已匹配监听 socket")
	}
	return owners
}

func probeDockerPing(ctx context.Context, address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() {
		if ip.To4() == nil {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/_ping", nil)
	if err != nil {
		return false
	}
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	client := http.Client{
		Transport: transport,
		Timeout:   1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 17))
	return err == nil && resp.StatusCode == http.StatusOK &&
		strings.TrimSpace(string(body)) == "OK" && resp.Header.Get("API-Version") != ""
}
