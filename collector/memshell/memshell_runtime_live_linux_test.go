//go:build linux

package memshell

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestLiveRuntimeMemoryEvidence(t *testing.T) {
	if os.Getenv("GUARDIAN_RUNTIME_LIVE") != "1" {
		t.Skip("set GUARDIAN_RUNTIME_LIVE=1 to start loopback services and enable active runtime inspection")
	}
	old := runtimeAttachOn.Swap(true)
	t.Cleanup(func() { SetRuntimeAttach(old) })
	for _, tc := range []struct {
		name, bin, file, body, label string
		flags                        []string
	}{
		{"PHP", "php", "http.php", livePHP, "私有内存", nil},
		{"Node", "node", "http.cjs", liveNode, "HTTP 请求监听器", []string{"--inspect=127.0.0.1:0"}},
		{"Python", "python3", "service.py", livePython, "HTTP do_GET", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, err := exec.LookPath(tc.bin)
			if err != nil {
				t.Fatal(err)
			}
			home, err := os.UserHomeDir()
			if err != nil {
				t.Fatal(err)
			}
			dir, err := os.MkdirTemp(home, "guardian-memshell-live-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			file := filepath.Join(dir, tc.file)
			if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"clean", "inert-memory-marker"} {
				t.Run(mode, func(t *testing.T) {
					proc := startRuntimeFixture(t, bin, append(append([]string{}, tc.flags...), file, mode)...)
					tracker := model.NewSourceTracker()
					var items []model.MemShellItem
					shared.WithSourceTracker(tracker, func() { items = CollectMemShell([]model.ProcessInfo{proc}) })
					if len(items) != 1 {
						t.Fatalf("unexpected runtime collection: %+v", items)
					}
					for _, s := range tracker.List() {
						t.Logf("source=%s state=%s count=%d %s", s.Part, s.Status, s.Count, s.Detail)
						switch s.Part {
						case "运行时代码与钩子":
							if tc.name != "PHP" && s.Status != model.SourceRead {
								t.Errorf("active probe did not complete: %+v", s)
							}
						case "PHP 脚本描述符":
							if s.Status != model.SourceRead {
								t.Errorf("PHP script descriptors unavailable: %+v", s)
							}
						}
					}
					it := items[0]
					t.Logf("risk=%v hits=%v note=%s", it.RiskLevel, it.Hits, it.Note)
					if mode == "clean" && it.RiskLevel == model.RiskHigh {
						t.Error("clean fixture raised high risk")
					}
					if mode != "clean" && (it.RiskLevel != model.RiskHigh || !strings.Contains(strings.Join(it.Hits, " "), tc.label)) {
						t.Error("inert memory marker was not reported at high risk")
					}
				})
			}
		})
	}
}

func startRuntimeFixture(t *testing.T, bin string, args ...string) model.ProcessInfo {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		if sc.Scan() {
			addr <- sc.Text()
		}
		close(addr)
	}()
	select {
	case line := <-addr:
		host, _, err := net.SplitHostPort(line)
		if err != nil || host != "127.0.0.1" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("test service startup: %q %s", line, stderr.String())
		}
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get("http://" + line)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 || string(body) != "fixture" {
			t.Fatalf("test service response: %q, status=%d, error=%v", body, resp.StatusCode, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("test service startup timed out")
	}
	pid := int32(cmd.Process.Pid)
	name, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		t.Fatal(err)
	}
	return model.ProcessInfo{PID: pid, Name: strings.TrimSpace(string(name)), Exe: bin}
}

const livePHP = `<?php
$marker = $argv[1] === 'clean' ? 'fixture' : base64_decode('dGV4dCBvbmx5OiBmaWxlX2dldF9jb250ZW50cygncGhwOi8vaW5wdXQnKSAuLi4gZXZhbCg=');
$server = stream_socket_server('tcp://127.0.0.1:0');
echo stream_socket_get_name($server, false), PHP_EOL;
while ($conn = @stream_socket_accept($server, -1)) {
    while (($line = fgets($conn)) !== false && trim($line) !== '') {}
    fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture");
    fclose($conn);
}
`

const liveNode = `const http = require('node:http');
const createHandler = process.argv[2] === 'clean' ? () => ((req, res) => res.end('fixture'))
  : () => new Function('req', 'res', "res.end('fixture')");
const server = http.createServer(createHandler());
server.listen(0, '127.0.0.1', () => console.log('127.0.0.1:' + server.address().port));
`

const livePython = `import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'fixture')
if sys.argv[1] != 'clean':
    code = Handler.do_GET.__code__.replace(co_filename='<exec>')
    Handler.do_GET = type(Handler.do_GET)(code, globals())
with HTTPServer(('127.0.0.1', 0), Handler) as server:
    print('127.0.0.1:' + str(server.server_port), flush=True)
    server.serve_forever()
`
