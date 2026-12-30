//go:build linux

package memshell

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

//go:embed memshell_node.js
var nodeProbe string

func inspectNode(pid int32, args, env []string) runtimeEvidence {
	ports, state, detail := nodeInspectorAddresses(pid, nodeInspectorPort(args, env))
	if state != model.SourceRead {
		return runtimeEvidence{state: state, detail: detail}
	}
	status, _, _ := shared.ReadLinuxSnapshot(fmt.Sprintf("/proc/%d/status", pid), 64*1024)
	pids := nodeNamespacePIDs(pid, status)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err == nil {
					if deadline, ok := ctx.Deadline(); ok {
						_ = conn.SetDeadline(deadline)
					}
				}
				return conn, err
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var lastErr error
	for _, addr := range ports {
		probeCtx, cancelProbe := context.WithTimeout(ctx, 1200*time.Millisecond)
		endpoint, err := nodeInspectorEndpoint(probeCtx, client, addr)
		cancelProbe()
		if err != nil {
			lastErr = err
			continue
		}
		data, err := evaluateNode(ctx, client, endpoint, pids)
		if err == nil {
			return parseRuntimeResult("Node.js", data)
		}
		lastErr = err
	}
	if errors.Is(lastErr, errInspectorLimit) {
		return runtimeEvidence{state: model.SourceHitLimit, detail: lastErr.Error()}
	}
	if ctx.Err() != nil || errors.Is(lastErr, context.DeadlineExceeded) {
		return runtimeEvidence{state: model.SourceHitLimit, detail: "读取 V8 Inspector 超时"}
	}
	if lastErr != nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: lastErr.Error()}
	}
	return runtimeEvidence{state: model.SourceUnsupported, detail: "未发现进程拥有的本机 V8 Inspector 监听；不会自动启用调试端口"}
}

func nodeNamespacePIDs(hostPID int32, status string) []int32 {
	pids := []int32{hostPID}
	for line := range strings.SplitSeq(status, "\n") {
		value, ok := strings.CutPrefix(line, "NSpid:")
		if !ok {
			continue
		}
		seen := map[int32]bool{hostPID: true}
		for _, field := range strings.Fields(value) {
			n, err := strconv.ParseInt(field, 10, 32)
			if err != nil || n <= 0 {
				return pids[:1]
			}
			pid := int32(n)
			if !seen[pid] {
				pids = append(pids, pid)
				seen[pid] = true
			}
		}
		break
	}
	return pids
}

const nodeDefaultInspectorPort = 9229

func nodeInspectorPort(args, env []string) uint32 {
	port := uint32(nodeDefaultInspectorPort)
	for _, entry := range env {
		if name, value, ok := strings.Cut(entry, "="); ok && name == "NODE_OPTIONS" {
			port = nodeConfiguredPort(strings.Fields(value), port)
		}
	}
	if len(args) > 0 {
		port = nodeConfiguredPort(args[1:], port)
	}
	return port
}

func nodeConfiguredPort(flags []string, port uint32) uint32 {
	for i := 0; i < len(flags); i++ {
		arg := flags[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			break
		}
		key, val, inline := strings.Cut(arg, "=")
		switch key {
		case "-r", "--require", "--import", "--loader", "--experimental-loader",
			"-C", "--conditions", "--env-file", "--env-file-if-exists", "--experimental-config-file":
			if !inline && i+1 < len(flags) && flags[i+1] != "--" {
				i++
			}
		case "--inspect", "--inspect-brk", "--inspect-wait", "--inspect-port":
			if !inline && i+1 < len(flags) && !strings.HasPrefix(flags[i+1], "-") {
				val = flags[i+1]
			}
			val = strings.Trim(val, "\"'")
			bracketedHost := strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")
			hasPortSeparator := false
			if at := strings.LastIndexByte(val, ':'); at >= 0 && !bracketedHost {
				val = val[at+1:]
				hasPortSeparator = true
			}
			n, err := strconv.ParseUint(val, 10, 16)
			switch {
			case err == nil:
				port = uint32(n)
			case val != "" && !hasPortSeparator && !errors.Is(err, strconv.ErrRange) && (inline || key == "--inspect-port"):
				port = nodeDefaultInspectorPort
			default:
				continue
			}
			if !inline {
				i++
			}
		}
	}
	return port
}

func nodeInspectorAddresses(pid int32, port uint32) ([]string, model.SourceState, string) {
	base := fmt.Sprintf("/proc/%d", pid)
	targetNS, err := os.Readlink(base + "/ns/net")
	if err != nil {
		return nil, model.SourceNoPermission, err.Error()
	}
	scannerNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return nil, model.SourceNoPermission, err.Error()
	}
	if targetNS != scannerNS {
		return nil, model.SourceUnsupported, "V8 Inspector 位于不同网络命名空间"
	}
	fd, err := os.Open(base + "/fd")
	if err != nil {
		return nil, model.SourceNoPermission, err.Error()
	}
	defer fd.Close()
	names, err := fd.Readdirnames(8193)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, model.SourceNoPermission, err.Error()
	}
	if len(names) > 8192 {
		return nil, model.SourceHitLimit, "进程文件描述符超过 8192 个"
	}
	inodes := make(map[uint64]bool)
	for _, name := range names {
		link, err := os.Readlink(filepath.Join(fd.Name(), name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, model.SourceNoPermission, err.Error()
		}
		if id, ok := strings.CutPrefix(link, "socket:["); ok {
			if inode, err := strconv.ParseUint(strings.TrimSuffix(id, "]"), 10, 64); err == nil {
				inodes[inode] = true
			}
		}
	}
	var addrs []string
	for _, proto := range []string{"tcp", "tcp6"} {
		table, state, detail := shared.ReadLinuxSnapshot(base+"/net/"+proto, 4*1024*1024)
		if state != model.SourceRead {
			if proto == "tcp6" && state == model.SourceNotFound {
				continue
			}
			return nil, state, detail
		}
		for _, listener := range shared.ParseProcNetSock(table, proto) {
			addr, err := netip.ParseAddr(listener.Addr)
			if err != nil || !addr.Unmap().IsLoopback() || !inodes[listener.Inode] || (port != 0 && listener.Port != port) {
				continue
			}
			addrs = append(addrs, net.JoinHostPort(addr.String(), strconv.Itoa(int(listener.Port))))
			if len(addrs) > 8 {
				return nil, model.SourceHitLimit, "目标进程的候选 V8 Inspector 监听超过 8 个"
			}
		}
	}
	return addrs, model.SourceRead, ""
}

var nodeInspectorID = regexp.MustCompile(`^/[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$`)

func nodeInspectorEndpoint(ctx context.Context, client *http.Client, addr string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/json/list", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("V8 Inspector 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, runtimeResultLimit+1))
	if err != nil {
		return "", err
	}
	var targets []struct {
		Type string `json:"type"`
		URL  string `json:"webSocketDebuggerUrl"`
	}
	if len(body) > runtimeResultLimit || json.Unmarshal(body, &targets) != nil {
		return "", errors.New("V8 Inspector /json/list 返回无效或过大的结果")
	}
	for _, t := range targets {
		u, err := url.Parse(t.URL)
		if t.Type == "node" && err == nil && u.Scheme == "ws" && u.Host == addr && u.User == nil &&
			u.RawQuery == "" && u.Fragment == "" && nodeInspectorID.MatchString(u.EscapedPath()) {
			return "http://" + addr + u.EscapedPath(), nil
		}
	}
	return "", errors.New("V8 Inspector 未返回可归属的本机 Node.js 调试目标")
}
