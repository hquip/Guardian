//go:build linux

package memshell

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func TestNodeProbeDistinguishesRegExpExec(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	file := filepath.Join(t.TempDir(), "probe.cjs")
	script := `
const http = require('node:http');
const re = /fixture/;
const childProcess = {exec() {}, execSync() {}, execFile() {}, spawn() {}};
const {exec} = childProcess;
const server = http.createServer();
server.on('request', function literalRegExp() { return /fixture/.exec('fixture'); });
server.on('request', function variableRegExp() { return re . exec('fixture'); });
server.on('request', function optionalRegExp() { return re?.exec('fixture'); });
server.on('request', function processExec() { childProcess.exec('fixture'); });
server.on('request', function processExecSync() { childProcess.execSync('fixture'); });
server.on('request', function processExecFile() { childProcess.execFile('fixture'); });
server.on('request', function processSpawn() { childProcess.spawn('fixture'); });
server.on('request', function importedExec() { exec('fixture'); });
server.listen(0, '127.0.0.1', () => {
  console.log(JSON.stringify(` + strings.TrimSpace(nodeProbe) + `));
  server.close();
});
`
	if err := os.WriteFile(file, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, file)
	cmd.Env = append(os.Environ(), "NODE_OPTIONS=")
	data, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			t.Fatalf("Node probe fixture: %v\n%s", err, exit.Stderr)
		}
		t.Fatal(err)
	}
	probe := parseRuntimeResult("Node.js", data)
	if probe.state != model.SourceRead {
		t.Fatalf("probe state=%s: %s", probe.state, probe.detail)
	}
	hits := strings.Join(probe.hits, "\n")
	for _, name := range []string{"literalRegExp", "variableRegExp", "optionalRegExp"} {
		if strings.Contains(hits, "HTTP 请求监听器: "+name) {
			t.Errorf("reported RegExp listener %s: %v", name, probe.hits)
		}
	}
	for _, name := range []string{"processExec", "processExecSync", "processExecFile", "processSpawn", "importedExec"} {
		if !strings.Contains(hits, "HTTP 请求监听器: "+name+"\"") {
			t.Errorf("missed dynamic execution %s: %v", name, probe.hits)
		}
	}
}
