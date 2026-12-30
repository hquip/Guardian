//go:build linux

package memshell

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func TestRuntimeProbeResult(t *testing.T) {
	for _, tc := range []struct {
		json  string
		state model.SourceState
		hits  int
	}{
		{`{"hits":[],"limited":false}`, model.SourceRead, 0},
		{`{"hits":["in-memory module","in-memory module"],"limited":false}`, model.SourceRead, 1},
		{`{"hits":["runtime hook"],"limited":true}`, model.SourceHitLimit, 1},
		{`{"hits":[],"limited":false,"routerAccessor":true}`, model.SourceUnsupported, 0},
		{`{"hits":[]}`, model.SourceNoPermission, 0},
		{`{"hits":null,"limited":false}`, model.SourceNoPermission, 0},
		{`invalid`, model.SourceNoPermission, 0},
		{"", model.SourceNoPermission, 0},
		{strings.Repeat(" ", runtimeResultLimit+1), model.SourceHitLimit, 0},
	} {
		for _, runtime := range []string{"Node.js", "Python"} {
			e := parseRuntimeResult(runtime, []byte(tc.json))
			if e.state != tc.state || len(e.hits) != tc.hits || (tc.hits > 0 && !strings.HasPrefix(e.hits[0], runtime+" ")) {
				t.Errorf("runtime=%s result=%+v want %v and %d hits", runtime, e, tc.state, tc.hits)
			}
		}
	}
}

func TestNodeInspectorPort(t *testing.T) {
	for _, tc := range []struct {
		args, env []string
		port      uint32
	}{
		{[]string{"node", "server.js", "--inspect=666"}, nil, 9229},
		{[]string{"node", "--inspect=127.0.0.1:4321"}, nil, 4321},
		{[]string{"node", "--inspect=[::1]:0"}, nil, 0},
		{[]string{"node", "--inspect-port=4321"}, []string{"NODE_OPTIONS=--inspect=1234"}, 4321},
		{nil, []string{"NODE_OPTIONS=--inspect=1234"}, 1234},
		{[]string{"node", "--inspect-port", "9230", "server.js"}, nil, 9230},
		{[]string{"node", "--inspect-port", "9230", "--inspect=127.0.0.1"}, nil, 9229},
		{[]string{"node", "--inspect-port", "9230", "--inspect-brk=localhost"}, nil, 9229},
		{[]string{"node", "--inspect-port", "9230", "--inspect-wait=[::1]"}, nil, 9229},
		{[]string{"node", "--inspect-port", "9230", "--inspect-port=localhost"}, nil, 9229},
		{[]string{"node", "--inspect-port", "9230", "--inspect-port", "localhost", "server.js"}, nil, 9229},
		{[]string{"node", "--inspect-port", "9230", "--inspect", "server.js", "--inspect-port", "9234"}, nil, 9230},
		{[]string{"node", "--inspect-port", "9230", "--inspect"}, nil, 9230},
		{[]string{"node", "--inspect", "127.0.0.1:9230", "server.js"}, nil, 9230},
		{[]string{"node", "--require", "preload.js", "--inspect", "[::1]:9231", "server.js"}, nil, 9231},
		{[]string{"node", "-r", "preload.js", "--inspect-port", "9232"}, nil, 9232},
		{[]string{"node", "--import", "preload.mjs", "--inspect=127.0.0.1:9235"}, nil, 9235},
		{[]string{"node", "--import=preload.mjs", "--inspect-brk=9236"}, nil, 9236},
		{[]string{"node", "server.js"}, []string{"NODE_OPTIONS=--import preload.mjs --inspect-port 9237"}, 9237},
		{[]string{"node", "--experimental-loader", "loader.mjs", "--conditions", "test", "--env-file", ".env", "--inspect=9238"}, nil, 9238},
		{[]string{"node", "--import", "preload.mjs", "server.js", "--inspect=9239"}, nil, 9229},
		{[]string{"node", "--import"}, nil, 9229},
		{[]string{"node", "--import", "--", "--inspect=9240"}, nil, 9229},
		{[]string{"node", "--inspect", "--inspect-port", "9233"}, nil, 9233},
		{[]string{"node", "--inspect", "server.js", "--inspect-port", "9234"}, nil, 9229},
		{[]string{"node", "--", "--inspect-port", "9234"}, nil, 9229},
	} {
		if got := nodeInspectorPort(tc.args, tc.env); got != tc.port {
			t.Errorf("args=%v env=%v got %d, want %d", tc.args, tc.env, got, tc.port)
		}
	}
}

func TestNodeNamespacePIDs(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   []int32
	}{
		{"Name:\tnode\nNSpid:\t42\t7\t1\n", []int32{42, 7, 1}},
		{"NSpid:\t7\t7\n", []int32{42, 7}},
		{"NSpid:\t42\t7\tnot-a-pid", []int32{42}},
		{"NSpid:\t42\t0", []int32{42}},
		{"Name:\tnode\n", []int32{42}},
		{"NSpid:\n", []int32{42}},
	} {
		if got := nodeNamespacePIDs(42, tc.status); !slices.Equal(got, tc.want) {
			t.Errorf("status=%q: got %v, want %v", tc.status, got, tc.want)
		}
	}
}

func TestNodeInspectorProtocol(t *testing.T) {
	const target = "/01234567-8abc-def0-1234-56789abcdef0"
	for _, mode := range []string{"normal", "namespace", "empty", "external", "bad-handshake", "exception", "pid-mismatch"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/json/list":
					if mode == "empty" {
						fmt.Fprint(w, "[]")
						return
					}
					host := r.Host
					if mode == "external" {
						host = "other.invalid:9229"
					}
					fmt.Fprintf(w, `[{"type":"node","webSocketDebuggerUrl":"ws://%s%s"}]`, host, target)
				case target:
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(time.Second))
					key := r.Header.Get("Sec-WebSocket-Key")
					challenge := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
					accept := base64.StdEncoding.EncodeToString(challenge[:])
					if mode == "bad-handshake" {
						accept = "invalid"
					}
					fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
					if err := rw.Flush(); err != nil || mode == "bad-handshake" {
						return
					}
					head := make([]byte, 8)
					if _, err := io.ReadFull(rw, head); err != nil {
						t.Error(err)
						return
					}
					if head[0] != 0x81 || head[1] != 0xfe {
						t.Errorf("invalid client text frame header %x", head[:2])
						return
					}
					payload := make([]byte, int(head[2])<<8|int(head[3]))
					if _, err := io.ReadFull(rw, payload); err != nil {
						t.Error(err)
						return
					}
					for i := range payload {
						payload[i] ^= head[4+i%4]
					}
					if !bytes.Contains(payload, []byte("Runtime.evaluate")) || !bytes.Contains(payload, []byte("process.pid === 42")) {
						t.Errorf("unexpected CDP command")
					}
					if mode == "namespace" && !bytes.Contains(payload, []byte("process.pid === 42 || process.pid === 7")) {
						t.Error("CDP guard omitted the inner PID")
					}
					first := `{"id":1,"result":{`
					last := `"result":{"value":{"hits":[],"limited":false}}}}`
					if mode == "exception" {
						last = `"exceptionDetails":{}}}`
					} else if mode == "pid-mismatch" {
						last = `"result":{"value":null}}}`
					}
					_, _ = rw.Write(append([]byte{0x01, byte(len(first))}, first...))
					_, _ = rw.Write(append([]byte{0x80, byte(len(last))}, last...))
					_ = rw.Flush()
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			endpoint, err := nodeInspectorEndpoint(ctx, srv.Client(), strings.TrimPrefix(srv.URL, "http://"))
			if mode == "empty" || mode == "external" {
				if err == nil {
					t.Fatal("invalid target was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			pids := []int32{42}
			if mode == "namespace" {
				pids = nodeNamespacePIDs(42, "NSpid:\t42\t7\n")
			}
			body, err := evaluateNode(ctx, srv.Client(), endpoint, pids)
			if mode != "normal" && mode != "namespace" {
				if err == nil {
					t.Fatal("bad handshake or CDP exception was accepted")
				}
				return
			}
			if e := parseRuntimeResult("Node.js", body); err != nil || e.state != model.SourceRead || len(e.hits) != 0 {
				t.Fatalf("invalid CDP result: %+v, error=%v", e, err)
			}
		})
	}
}

func TestPHPScriptFDRead(t *testing.T) {
	dir := t.TempDir()
	if got, deleted := readPHPScriptFD(dir); got.state != model.SourceRead || deleted || len(got.hits) > 0 {
		t.Fatalf("empty directory = %+v, deleted=%v", got, deleted)
	}
	for name, target := range map[string]string{"1": "/var/www/resident.php (deleted)", "2": "/tmp/resident.php", "3": "/home/service/clean.php", "4": "/tmp/resident.php"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if got, deleted := readPHPScriptFD(dir); got.state != model.SourceRead || !deleted || len(got.hits) != 2 {
		t.Fatalf("mixed descriptors = %+v, deleted=%v", got, deleted)
	}
	if got, deleted := readPHPScriptFD(filepath.Join(dir, "missing")); got.state == model.SourceRead || deleted {
		t.Fatalf("missing directory = %+v, deleted=%v", got, deleted)
	}
}

func TestPythonDebuggerDependency(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	e := inspectPython(int32(os.Getpid()))
	if e.state != model.SourceMissingDep || len(e.hits) > 0 {
		t.Fatalf("missing gdb = %+v", e)
	}
}
