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

func TestPythonFlaskDefaultdictHooks(t *testing.T) {
	probe := runPythonProbeFixture(t, `
from collections import defaultdict
app = type('Flask', (), {'__module__': 'flask.app'})()
app.before_request_funcs = defaultdict(list, {None: [fixture_callback('before_marker', '<exec>')]})
app.after_request_funcs = defaultdict(list, {
    'fixture': [fixture_callback('after_marker', '<exec>'), fixture_callback('clean_hook', os.__file__)]
})
`)
	joined := strings.Join(probe.hits, "\n")
	for _, hit := range []string{"before_request_funcs before_marker", "after_request_funcs after_marker"} {
		if !strings.Contains(joined, hit) {
			t.Errorf("missing %q: %v", hit, probe.hits)
		}
	}
	if strings.Contains(joined, "clean_hook") {
		t.Errorf("ordinary file-backed hook was reported: %v", probe.hits)
	}
}

func runPythonProbeFixture(t *testing.T, fixture string) runtimeEvidence {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	out := filepath.Join(t.TempDir(), "result.json")
	if err := os.WriteFile(out, nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-S", "-")
	cmd.Stdin = strings.NewReader(`
import os
def fixture_callback(name, filename):
    namespace = {}
    exec(compile('def ' + name + '(): return None', filename, 'exec'), namespace)
    return namespace[name]
` + fixture + "\n_guardian_path = " + pythonJSONLiteral(out) + "\n" + pythonProbe)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Python probe fixture: %v\n%s", err, output)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	probe := parseRuntimeResult("Python", data)
	if probe.state != model.SourceRead {
		t.Fatalf("probe state=%s: %s", probe.state, probe.detail)
	}
	return probe
}

func TestPythonStarletteMiddlewareDispatch(t *testing.T) {
	probe := runPythonProbeFixture(t, `
app = type('Starlette', (), {'__module__': 'starlette.applications'})()
middleware = type('Middleware', (), {'__module__': 'starlette.middleware'})
legacy, current, clean, empty = middleware(), middleware(), middleware(), middleware()
legacy.options = {'dispatch': fixture_callback('legacy_dispatch', '<exec>')}
current.kwargs = {'dispatch': fixture_callback('current_dispatch', '<exec>')}
clean.kwargs = {'dispatch': fixture_callback('clean_dispatch', os.__file__)}
empty.options = None
app.user_middleware = [legacy, current, clean, empty]
`)
	joined := strings.Join(probe.hits, "\n")
	for _, hit := range []string{"user_middleware legacy_dispatch", "user_middleware current_dispatch"} {
		if !strings.Contains(joined, hit) {
			t.Errorf("missing %q: %v", hit, probe.hits)
		}
	}
	if strings.Contains(joined, "clean_dispatch") {
		t.Errorf("ordinary file-backed dispatch was reported: %v", probe.hits)
	}
}
