//go:build linux

package container

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"guardian/collector/shared"
)

type dockerListenerOwner struct {
	pid     string
	dockerd bool
}

func (s RuntimeSources) dockerListenerOwners(targets map[string]bool) map[string]dockerListenerOwner {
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
		fd, err := os.Open(s.Path(fdPath))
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
				link, err := os.Readlink(s.Path(filepath.Join(fdPath, name)))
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
					s.File(filepath.Join(root, "comm"), 256, func(data []byte) (int, error) {
						comm = strings.TrimSpace(string(data))
						return 1, nil
					})
					s.File(filepath.Join(root, "cmdline"), 128<<10, func(data []byte) (int, error) {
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

type dockerPingResult string

const (
	dockerPingNone dockerPingResult = "none"
	dockerPingHTTP dockerPingResult = "http_unauth"
	dockerPingTLS  dockerPingResult = "tls_unauth"
	dockerPingMTLS dockerPingResult = "tls_mtls"
)

func dockerPingRisk(address string, result dockerPingResult) (r shared.RiskAccumulator) {
	var reason string
	switch result {
	case dockerPingHTTP:
		reason = "Docker API 无需认证即可响应 HTTP /_ping"
	case dockerPingTLS:
		reason = "Docker API 通过 HTTPS 响应 /_ping，但无需 TLS 客户端证书（未强制 --tlsverify）"
	default:
		return r
	}
	if loopbackDockerEndpoint(address) {
		r.Add(30, reason+"（仅回环）")
	} else {
		r.Add(80, reason+"（非回环）")
	}
	return r
}

func probeDockerPing(ctx context.Context, address string) dockerPingResult {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return dockerPingNone
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return dockerPingNone
	}
	if ip.IsUnspecified() {
		if ip.To4() == nil {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	} else if !ip.IsLoopback() {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return dockerPingNone
		}
		local := false
		for _, addr := range addrs {
			if assigned, ok := addr.(*net.IPNet); ok && assigned.IP.Equal(ip) {
				local = true
				break
			}
		}
		if !local {
			return dockerPingNone
		}
	}
	address = net.JoinHostPort(host, port)
	if result := dockerPing(ctx, address, "https", dockerPingTLS); result != dockerPingNone {
		return result
	}
	return dockerPing(ctx, address, "http", dockerPingHTTP)
}

func dockerPing(ctx context.Context, address, scheme string, success dockerPingResult) dockerPingResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+address+"/_ping", nil)
	if err != nil {
		return dockerPingNone
	}
	// The server identity is not part of this local authentication check.
	transport := &http.Transport{
		DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	var certRequested atomic.Bool
	transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		certRequested.Store(true)
		return &tls.Certificate{}, nil
	}
	defer transport.CloseIdleConnections()
	client := http.Client{
		Transport: transport,
		Timeout:   1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		if scheme == "https" && certRequested.Load() &&
			(strings.Contains(err.Error(), "remote error: tls: certificate required") ||
				strings.Contains(err.Error(), "remote error: tls: bad certificate") ||
				strings.Contains(err.Error(), "remote error: tls: handshake failure")) {
			return dockerPingMTLS
		}
		return dockerPingNone
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 17))
	if err == nil && resp.StatusCode == http.StatusOK &&
		strings.TrimSpace(string(body)) == "OK" && resp.Header.Get("API-Version") != "" {
		return success
	}
	return dockerPingNone
}
