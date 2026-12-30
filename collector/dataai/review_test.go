package dataai

import (
	"os"
	"path/filepath"
	"testing"

	"guardian/model"
)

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
				got := c.src.RecordedSources()
				if len(c.items) != 0 || len(got) != 1 || got[0].Status != model.SourceNoPermission {
					t.Fatalf("findings: %+v; sources: %+v", c.items, got)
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

func TestKafkaConnectRESTDefault(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         bool
	}{
		{"default", "# listeners and rest.host.name are omitted\n", true},
		{"loopback host", "rest.host.name=127.0.0.1\n", false},
		{"loopback listener", "listeners=http://localhost:8083\n", false},
		{"authentication extension", "rest.extension.classes=example.AuthExtension\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := fixture(t, t.TempDir(), "connect-distributed.properties", tc.config)
			c := testCheck("Kafka")
			kafka(c, service{configs: []string{path}})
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
