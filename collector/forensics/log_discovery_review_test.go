package forensics

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestDiscoveredLogReviewRegressions(t *testing.T) {
	shared.ResetAbort()
	now := time.Now().UTC()
	old := now.Add(-48 * time.Hour)
	stamp := now.Format(time.RFC3339Nano)
	ssh := "Accepted publickey for alice from 192.0.2.5 port 2222 ssh2"
	for _, tc := range []struct {
		name, body string
		categories []string
		format     discoveredFormat
	}{
		{"JSON URI separate from message", fmt.Sprintf("{\"ts\":%q,\"msg\":\"request completed\",\"uri\":\"/etc\\u002fpasswd\"}\n", stamp), []string{"可疑日志特征"}, formatJSON},
		{"prefixless SSH in container stderr", fmt.Sprintf("{\"log\":%q,\"stream\":\"stderr\",\"time\":%q}\n", ssh, stamp), []string{"SSH 登录成功"}, formatDocker},
		{"large first JSON record", "{\"message\":\"" + strings.Repeat("x", 64<<10) + "\",\"path\":\"/etc/passwd\"}\n", []string{"可疑日志特征"}, formatJSON},
		{"JSON auth message respects cutoff", fmt.Sprintf("{\"timestamp\":%q,\"msg\":%q}\n", old.Format(time.RFC3339Nano), "host sshd[8]: "+ssh), nil, formatJSON},
		{"numeric seconds", fmt.Sprintf("{\"time\":%d,\"msg\":\"/etc/passwd\"}\n", old.Unix()), nil, formatJSON},
		{"numeric milliseconds", fmt.Sprintf("{\"time\":%d,\"msg\":\"/etc/passwd\"}\n", old.UnixMilli()), nil, formatJSON},
		{"numeric nanoseconds", fmt.Sprintf("{\"time\":%d,\"msg\":\"/etc/passwd\"}\n", old.UnixNano()), nil, formatJSON},
		{"numeric string", fmt.Sprintf("{\"time\":\"%d\",\"msg\":\"/etc/passwd\"}\n", now.UnixMilli()), []string{"可疑日志特征"}, formatJSON},
		{"mixed syslog", stamp + " host sshd[8]: " + ssh + "\n" + strings.Repeat(stamp+" app: invalid credentials\n", 5), []string{"SSH 登录成功", "应用登录失败"}, formatAuth},
		{"invalid JSON is not a log", "{\"msg\":", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "custom.log")
			if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			tr := model.NewSourceTracker()
			items, audit := scanDiscoveredLog(DiscoveredLog{Path: path, Origin: "fixture"}, now.Add(-24*time.Hour), tr.Scope(model.DimLogAudit, PartLogDiscovery))
			if audit || len(items) != len(tc.categories) {
				t.Fatalf("unexpected findings: %+v", items)
			}
			for i, category := range tc.categories {
				if items[i].Category != category {
					t.Errorf("category = %q; want %q", items[i].Category, category)
				}
				if category == "SSH 登录成功" && !shared.EventLoginIdentity(items[i].Detail).IP.IsValid() {
					t.Errorf("uncorrelatable SSH login: %+v", items[i])
				}
			}
			status := tr.List()
			if len(status) != 1 {
				t.Fatalf("unexpected statuses: %+v", status)
			}
			if tc.format == "" {
				if status[0].Status != model.SourceUnsupported {
					t.Errorf("expected unsupported: %+v", status[0])
				}
			} else if status[0].Status != model.SourceRead || !strings.Contains(status[0].Detail, string(tc.format)) {
				t.Errorf("expected %q read: %+v", tc.format, status[0])
			}
		})
	}
}
