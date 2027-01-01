package dataai

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"guardian/model"
)

func TestOllamaJournalBufferCapsCopiedOutput(t *testing.T) {
	input, err := os.Open(fixture(t, t.TempDir(), "journal.log", "first\nsecond\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	dst := &journalBuffer{limit: 6}
	if n, err := io.Copy(dst, input); err != nil || n != 13 || !dst.hit || dst.data.String() != "first\n" {
		t.Fatalf("copy wrote %d bytes, contents %q, limit reached %v, error %v", n, dst.data.String(), dst.hit, err)
	}
}

func TestOllamaHostExposure(t *testing.T) {
	for _, tc := range []struct{ host, finding string }{
		{"10.0.0.5:11434", "未认证接口在非回环地址监听"},
		{"192.168.1.10", "未认证接口在非回环地址监听"},
		{"http://[2001:db8::1]:11434", "未认证接口在非回环地址监听"},
		{":11434", "未认证接口在通配地址监听"},
		{"", ""},
		{"127.0.0.1:11434", ""},
		{"localhost", ""},
		{"[::1]:11434", ""},
		{"https://", ""},
	} {
		t.Run(tc.host, func(t *testing.T) {
			c := testCheck("Ollama")
			if got := c.ollamaSettings("ollama.service", map[string]string{"OLLAMA_HOST": tc.host}); got != (tc.finding != "") {
				t.Fatalf("network exposure = %v", got)
			}
			if tc.finding != "" {
				requireFindings(t, c, model.RiskHigh, tc.finding)
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
		})
	}
}

func TestOllamaJournal(t *testing.T) {
	for _, tc := range []struct {
		name, output, diagnostic string
		hit                      bool
		err                      error
		status                   model.SourceState
		finding                  bool
	}{
		{"journal only", "[GIN] | 200 | 0.01s | 192.0.2.1 | POST \"/api/create\"\n", "", false, nil, model.SourceRead, true},
		{"empty", "", "", false, nil, model.SourceNotFound, false},
		{"no entries", "-- No entries --\n", "", false, nil, model.SourceNotFound, false},
		{"restricted", "", "You are currently not seeing messages from other users", false, nil, model.SourceNoPermission, false},
		{"missing command", "", "", false, exec.ErrNotFound, model.SourceMissingDep, false},
		{"truncated", "[GIN] | 200 | 0.01s | 192.0.2.1 | POST \"/api/create\"\npartial", "", true, nil, model.SourceHitLimit, true},
		{"command failure", "", "", false, os.ErrDeadlineExceeded, model.SourceUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCheck("Ollama")
			c.journal = func() ([]byte, bool) {
				return c.ollamaJournalResult([]byte(tc.output), tc.diagnostic, tc.hit, tc.err)
			}
			ollama(c, service{})
			got := c.src.RecordedSources()
			if len(got) != 1 || got[0].Source != ollamaJournalSource || got[0].Status != tc.status {
				t.Fatalf("journal coverage = %+v", got)
			}
			if tc.finding {
				requireFindings(t, c, model.RiskMedium, "远程模型变更请求")
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
		})
	}
}

func TestOllamaJournalCommandKeepsPermissionWarnings(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("journalctl runs on Linux")
	}
	dir := t.TempDir()
	path := fixture(t, dir, "journalctl", `#!/bin/sh
if [ "$*" != "-u ollama --no-pager -n 500 -o short-iso" ]; then
	exit 2
fi
printf '%s\n' 'Hint: You are currently not seeing messages from other users and the system.' >&2
printf '%s\n' '2025-01-01T10:00:00+00:00 host ollama[1]: [GIN] | 200 | 0.01s | 192.0.2.1 | POST "/api/create"'
`)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	c := testCheck("Ollama")
	c.journal = c.ollamaJournal
	ollama(c, service{})
	requireFindings(t, c, model.RiskMedium, "远程模型变更请求")
	got := c.src.RecordedSources()
	if len(got) != 1 || got[0].Status != model.SourceNoPermission {
		t.Fatalf("journal coverage = %+v", got)
	}
}

func TestJupyterNotebookRoots(t *testing.T) {
	const notebook = `{"cells":[{"cell_type":"code","source":"xmrig"}]}`
	for _, mode := range []string{"cwd", "cwd unavailable", "Python root_dir", "JSON notebook_dir", "CLI relative root"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := fixture(t, dir, "project/example.ipynb", notebook)
			c := testCheck("Jupyter")
			s := service{}
			switch mode {
			case "Python root_dir":
				s.configs = []string{fixture(t, dir, "jupyter_server_config.py", "c.ServerApp.root_dir = 'project'\n")}
			case "JSON notebook_dir":
				s.configs = []string{fixture(t, dir, "jupyter_notebook_config.json", `{"NotebookApp":{"notebook_dir":"project"}}`)}
			case "cwd unavailable":
				c.processConfig(jupyterID, &s, []string{"jupyter-lab"}, nil, "PID 1", func() (string, error) { return "", os.ErrPermission })
			case "CLI relative root":
				c.processConfig(jupyterID, &s, []string{"jupyter-lab", "--ServerApp.root_dir=project"}, nil, "PID 1", func() (string, error) { return dir, nil })
			default:
				c.processConfig(jupyterID, &s, []string{"jupyter-lab"}, nil, "PID 1", func() (string, error) { return filepath.Dir(path), nil })
			}
			jupyter(c, s)
			if mode == "cwd unavailable" {
				found := false
				for _, status := range c.src.RecordedSources() {
					found = found || status.Source == "PID 1 工作目录" && status.Status == model.SourceNoPermission
				}
				if len(c.items) != 0 || !found {
					t.Fatalf("findings: %+v; sources: %+v", c.items, c.src.RecordedSources())
				}
				return
			}
			requireFindings(t, c, model.RiskHigh, "最近更新的 Notebook 包含可疑代码")
			if len(c.items) != 1 || c.items[0].Location != path {
				t.Fatalf("expected scan of %q, got %+v", path, c.items)
			}
		})
	}
}

func TestJupyterCLITokenWithConfiguredPassword(t *testing.T) {
	for _, tc := range []struct {
		name, filename, config string
		explicit, exposed      bool
	}{
		{"server Python", "custom.py", "c.ServerApp.password = 'argon2:example'\n", true, false},
		{"notebook Python", "jupyter_notebook_config.py", "c.NotebookApp.password = 'sha1:example'\n", false, false},
		{"identity provider Python", "jupyter_server_config.py", "c.PasswordIdentityProvider.hashed_password = 'argon2:example'\n", false, false},
		{"server JSON", "jupyter_server_config.json", `{"ServerApp":{"password":"argon2:example"}}`, false, false},
		{"empty password", "jupyter_notebook_config.py", "c.NotebookApp.password = ''\n", false, true},
		{"malformed JSON", "jupyter_server_config.json", "{broken", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := fixture(t, dir, tc.filename, tc.config)
			args := []string{"jupyter-lab", "--IdentityProvider.token="}
			if tc.explicit {
				args = append(args, "--config="+path)
			}
			c := testCheck("Jupyter")
			c.processConfig(jupyterID, &service{}, args, map[string]string{"JUPYTER_CONFIG_DIR": dir}, "PID 1", nil)
			if tc.exposed {
				requireFindings(t, c, model.RiskHigh, "认证令牌为空")
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
		})
	}
}

func TestJupyterExplicitConfigDoesNotInheritPassword(t *testing.T) {
	dir := t.TempDir()
	fallback := fixture(t, dir, "jupyter_server_config.json", `{"PasswordIdentityProvider":{"hashed_password":"argon2:example"}}`)
	for _, tc := range []struct {
		name, config string
		exposed      bool
	}{
		{"no password", "c.ServerApp.root_dir = 'notebooks'\n", true},
		{"with password", "c.ServerApp.password = 'argon2:explicit'\n", false},
		{"missing file", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "explicit.py")
			if tc.config != "" {
				path = fixture(t, dir, tc.name+".py", tc.config)
			}
			c := testCheck("Jupyter")
			c.processConfig(jupyterID, &service{}, []string{"jupyter-lab", "--config", path, "--IdentityProvider.token="}, map[string]string{"JUPYTER_CONFIG_DIR": dir}, "PID 1", nil)
			if tc.exposed {
				requireFindings(t, c, model.RiskHigh, "认证令牌为空")
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
			for _, status := range c.src.RecordedSources() {
				if status.Source == fallback {
					t.Fatalf("read inactive config: %+v", status)
				}
			}
		})
	}
}

func TestJupyterPositionalNotebookRoot(t *testing.T) {
	dir := t.TempDir()
	path := fixture(t, dir, "project/sample.ipynb", `{"cells":[{"cell_type":"code","source":"xmrig"}]}`)
	args := [][]string{
		{"jupyter", "notebook", filepath.Dir(path)},
		{"jupyter-lab", "--no-browser", "project"},
		{"python3", "-m", "jupyterlab", "--port", "8888", "project"},
		{"jupyter-notebook", "--", "project"},
	}
	for _, argv := range args {
		t.Run(argv[0], func(t *testing.T) {
			c := testCheck("Jupyter")
			s := service{}
			c.processConfig(jupyterID, &s, argv, nil, "PID 1", func() (string, error) { return dir, nil })
			jupyter(c, s)
			requireFindings(t, c, model.RiskHigh, "最近更新的 Notebook 包含可疑代码")
			if len(c.items) != 1 || c.items[0].Location != path {
				t.Fatalf("expected scan of %q, got %+v", path, c.items)
			}
		})
	}
	for _, argv := range [][]string{{"jupyter", "notebook"}, {"jupyter-lab", "--config", "config.py"}, {"jupyter-lab", "--"}} {
		if got := jupyterPositionalRoot(argv); got != "" {
			t.Errorf("argument list %q produced root %q", argv, got)
		}
	}
}

func TestKafkaConnectRESTDefault(t *testing.T) {
	for _, tc := range []struct {
		name, config, process string
		want                  bool
	}{
		{"default", "# listeners and rest.host.name are omitted\n", "ConnectDistributed", true},
		{"standalone default", "", "ConnectStandalone", true},
		{"bundled example", "# listeners and rest.host.name are omitted\n", "", false},
		{"broker only", "", "broker", false},
		{"loopback host", "rest.host.name=127.0.0.1\n", "ConnectDistributed", false},
		{"loopback listener", "listeners=http://localhost:8083\n", "ConnectDistributed", false},
		{"authentication extension", "rest.extension.classes=example.AuthExtension\n", "ConnectDistributed", false},
		{"explicit host", "rest.host.name=192.0.2.1\n", "", true},
		{"explicit listener", "listeners=http://[2001:db8::1]:8083\n", "", true},
		{"explicit wildcard", "listeners=http://:8083\n", "", true},
		{"listener takes precedence", "listeners=http://[::1]:8083\nrest.host.name=0.0.0.0\n", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := fixture(t, dir, "connect-distributed.properties", tc.config)
			c := testCheck("Kafka")
			s := service{configs: []string{path}}
			if tc.process != "" {
				class := "org.apache.kafka.connect.cli." + tc.process
				if tc.process == "broker" {
					class = "kafka.Kafka"
				}
				c.processConfig(kafkaID, &s, []string{"java", class, filepath.Base(path)}, nil, "PID 1", func() (string, error) { return dir, nil })
			}
			kafka(c, s)
			if tc.want {
				requireFindings(t, c, model.RiskHigh, "Connect REST 未配置认证扩展")
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
		})
	}
}

func TestActiveMQAnonymousAccessAllowed(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{{"TrUe", true}, {"false", false}, {"", false}} {
		t.Run(tc.value, func(t *testing.T) {
			c := testCheck("ActiveMQ")
			c.activeXML("activemq.xml", []byte(`<beans><broker><plugins><simpleAuthenticationPlugin anonymousAccessAllowed="`+tc.value+`"/></plugins></broker></beans>`))
			if tc.want {
				requireFindings(t, c, model.RiskHigh, "Broker 未要求认证")
			} else if len(c.items) != 0 {
				t.Fatalf("unexpected findings: %+v", c.items)
			}
		})
	}
}
