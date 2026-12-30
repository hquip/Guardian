package vmware

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func put(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuditCleanBundle(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "var/log/shell.log", "2025-02-19T18:15:34.198Z shell[1711193]: [root]: ls -la\n")
	put(t, dir, "var/log/auth.log", "2025-02-19T18:15:34Z sshd[123]: Accepted publickey for root from 192.0.2.1 port 12353 ssh2\n")
	put(t, dir, "var/log/vmware/vpxd/vpxd.log", "2025-02-19T18:15:34Z info vpxd[123]: Task: Power On virtual machine\n")
	put(t, dir, "etc/rc.local.d/local.sh", "#!/bin/sh\n# default\n\nexit 0\n")
	put(t, dir, "var/spool/cron/crontabs/root", "1 1 * * * /sbin/tmpwatch.py\n1 * * * * /sbin/auto-backup.sh\n0 * * * * /usr/lib/vmware/vmksummary/log-heartbeat.py\n*/5 * * * * /bin/hostd-probe.sh ++group=host/vim/vmvisor/hostd-probe/stats/sh\n00 1 * * * localcli storage core device purge\n")
	put(t, dir, "etc/vmware/esx.conf", "/adv/UserVars/SuppressShellWarning = \"0\"\n/firewall/enabled = \"true\"\n")
	put(t, dir, "etc/vmware/rhttpproxy/endpoints.conf", "/ui local 5090 redirect allow\n")
	put(t, dir, "datastore/guest.vmx", "isolation.tools.copy.disable = \"TRUE\"\n")
	put(t, dir, "datastore/guest.vmdk", "parentFileNameHint = \"guest-base.vmdk\"\n")
	got := CollectAudit(dir, 0)
	if len(got) != 1 || got[0].RiskLevel == model.RiskHigh || !strings.Contains(got[0].Category, "SSH root") {
		t.Fatalf("expected only a non-High root SSH finding, got %+v", got)
	}
}

func TestAuditRules(t *testing.T) {
	for _, tc := range []struct {
		file, line, category string
	}{
		{"shell.log", "vim-cmd vmsvc/power.off 123", "强制关机"},
		{"shell.log", "esxcli vm process kill --world-id 123", "强制关机"},
		{"shell.log", "esxcli software vib install --no-sig-check", "绕过签名"},
		{"shell.log", "esxcli software vib install -d bundle.zip --force", "绕过签名"},
		{"esxupdate.log", `esxupdate: root: INFO: Options = {'force': True, 'viburl': ['/var/tmp/bundle.vib']}`, "强制标志"},
		{"esxupdate.log", `esxupdate: root: INFO: Options = {'viburl': ['/var/tmp/bundle.vib'], 'force': True}`, "强制标志"},
		{"esxupdate.log", `esxupdate: root: INFO: Options = {'viburl': ['/var/tmp/bundle.vib'], 'nosigcheck': True}`, "强制标志"},
		{"shell.log", "esxcli software acceptance set --level=CommunitySupported", "CommunitySupported"},
		{"shell.log", "esxcli network firewall set --enabled false", "防火墙被禁用"},
		{"shell.log", "esxcli system account add -i localuser", "添加账户"},
		{"shell.log", "rm -rf /var/log/*", "删除 ESXi 日志"},
		{"shell.log", "openssl enc", "OpenSSL"},
		{"shell.log", "ESXiArgs", "ESXiArgs"},
		{"shell.log", "chmod +x /vmfs/volumes/a/script.sh", "添加执行权限"},
		{"hostd.log", "An account was added to the ESX Admins group", "CVE-2024-37085"},
		{"vobd.log", "SSH service started", "SSH 或 Shell"},
		{"vmkernel.log", "VIB test installed", "VIB 安装"},
		{"hostd.log", "Lockdown mode disabled", "锁定模式"},
		{"hostd.log", "PUT /folder/guest.vmx", "数据存储"},
		{"hostd.log", "vim.event.AccountCreatedEvent", "账户创建"},
		{"rhttpproxy.log", "POST /ui/vropspluginui/rest/services/uploadova HTTP/1.1", "CVE-2021-21972"},
		{"envoy.log", "GET /ui/h5-vsan/rest/proxy/service/example", "CVE-2021-21985"},
		{"envoy.jsonl", `{"path":"/analytics/telemetry/ph/api/hyper/send","method":"POST"}`, "CVE-2021-22005"},
		{"vMonCoredumper.log", "2022-01-01T01:31:55.419+00:00| <REDACTED>| I125: Notify vMon about vmdird dumping core. Pid : 1558", "CVE-2023-34048"},
		{"vmdir.log", "DCERPC heap overflow", "CVE-2024-38812"},
		{"vmdir.log", "export data.mdb", "目录数据库"},
		{"vmdir.log", "LDIF export", "LDIF"},
		{"vmware-identity-sts.log", "Added identity provider", "SAML"},
		{"websso.log", "Golden SAML", "SAML"},
		{"websso.log", "Added new principal to Administrators", "组变更"},
		{"websso.log", "Created user admin@vsphere.local", "域管理员创建"},
		{"vpxd.log", "RemoveAllSnapshots_Task", "删除虚拟机快照"},
		{"vpxd.log", "RemoveSnapshot_Task", "删除虚拟机快照"},
		{"vpxd.log", "SetEntityPermissions roleId=-1", "授予管理员权限"},
		{"eam.log", "RegisterExtension", "注册扩展"},
		{"local.sh", "echo unexpected", "非默认启动命令"},
		{"etc/ssh/keys-root/authorized_keys", "ssh-ed25519 AAAA", "root SSH 授权"},
		{"root/.ssh/authorized_keys", "ssh-ed25519 AAAA", "root SSH 授权"},
		{"authorized_keys", `command="test a,b",permitopen="localhost:1" ssh-ed25519 AAAA`, "公钥包含可疑选项"},
		{"endpoints.conf", "/malicious https://example.invalid/", "反向代理目标异常"},
		{"crontabs/root", "*/5 * * * * /tmp/test", "crontab 非默认"},
		{"vib-list.txt", "test-vib 1.0 CommunitySupported", "VIB 风险配置"},
		{"vib-list.txt", "unsigned VIB", "VIB 风险配置"},
		{"boot.cfg", "modules=VirtualPita --- VirtualPie --- VirtualGate", "VIB 风险配置"},
		{"esx.conf", `/adv/UserVars/SuppressShellWarning = "1"`, "Shell 警告被抑制"},
		{"esx.conf", `/firewall/enabled = "false"`, "防火墙配置为禁用"},
		{"guest.vmx", `isolation.tools.copy.disable = "FALSE"`, "关闭 VMware Tools 隔离设置"},
		{"guest.vmx", `tools.guestlib.enableHostInfo = "TRUE"`, "公开宿主机信息"},
		{"guest.vmx", `serial0.fileName = "/tmp/vm.pipe"`, "串口管道"},
		{"guest.vmdk", `parentFileNameHint = "/tmp/parent.vmdk"`, "父磁盘路径"},
		{"guest.vmdk", `parentFileNameHint = "../.hidden/parent.vmdk"`, "父磁盘路径"},
		{"guest.vmdk.args", "", "勒索文件名"},
		{"guest.vmdk.enc", "", "勒索文件名"},
		{"guest.vmdk.locked", "", "勒索文件名"},
		{"guest.vmdk.akira", "", "勒索文件名"},
		{"guest.vmdk.lockbit", "", "勒索文件名"},
		{"guest.vmdk.blackbasta", "", "勒索文件名"},
		{"How To Restore Your Files.html", "", "勒索信"},
	} {
		t.Run(tc.category+"/"+tc.file+"/"+tc.line, func(t *testing.T) {
			path := put(t, t.TempDir(), tc.file, tc.line)
			for _, item := range CollectAudit(path, 0) {
				if strings.Contains(item.Category, tc.category) && strings.HasPrefix(item.Detail, path) && !strings.Contains(item.Detail, "AAAA") {
					return
				}
			}
			t.Fatalf("missing finding %q", tc.category)
		})
	}
}

func TestAuditAuthorizedKeysUnderRootBundle(t *testing.T) {
	path := put(t, t.TempDir(), "root/bundle/home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAA")
	if got := CollectAudit(path, 0); len(got) != 0 {
		t.Fatalf("unexpected root key findings for Alice: %+v", got)
	}
}

func TestAuditCompressedRootAuthorizedKeys(t *testing.T) {
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	if _, err := gz.Write([]byte("ssh-ed25519 AAAA\n")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"keys-root/authorized_keys.gz", "root/.ssh/authorized_keys.GZ", "root/bundle/home/alice/.ssh/authorized_keys.gz"} {
		t.Run(name, func(t *testing.T) {
			path := put(t, t.TempDir(), name, data.String())
			got := CollectAudit(path, 0)
			if strings.Contains(name, "alice") {
				if len(got) != 0 {
					t.Fatalf("unexpected root key finding for Alice: %+v", got)
				}
			} else if len(got) != 1 || got[0].Category != "root SSH 授权公钥" || got[0].Detail != path+":1" {
				t.Fatalf("expected a root key finding at the compressed source: %+v", got)
			}
		})
	}
}

func TestAuditCountsAndTimeWindow(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	old := "2001-01-01T01:00:00Z"
	put(t, dir, "auth.log", strings.Repeat(now+" sshd[20]: Failed password for invalid user operator from 2001:db8::1\n", 4)+
		old+" sshd[20]: Failed password for operator from 2001:db8::1\n")
	path := put(t, dir, "audit.json", fmt.Sprintf(`{"events":[{"eventTime":%q,"eventName":"RegisterExtension"},{"eventTime":%q,"eventName":"RegisterExtension"}]}`, old, now))
	if got := CollectAudit(dir, 1); len(got) != 1 || got[0].Time == old {
		t.Fatalf("unexpected findings within window: %+v", got)
	}
	if got := CollectAudit(path, 0); len(got) != 2 {
		t.Fatalf("unexpected JSON findings: %+v", got)
	}
	gzPath := filepath.Join(dir, "auth.log.1.gz")
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	_, writeErr := fmt.Fprintf(gz, "%s sshd[20]: Failed password for operator from 2001:db8::1\n", now)
	if err := gz.Close(); err != nil || writeErr != nil {
		t.Fatalf("gzip write: %v, %v", writeErr, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var tasks strings.Builder
	fmt.Fprint(&tasks, strings.Repeat("PowerOffVM_Task task-1\n", 5))
	for i := 2; i <= 5; i++ {
		fmt.Fprintf(&tasks, "PowerOffVM_Task task-%d\n", i)
	}
	put(t, dir, "vpxd-99.log", tasks.String())
	if got := CollectAudit(dir, 1); len(got) != 3 || !strings.Contains(got[1].Category, "至少五次") || !strings.HasSuffix(got[2].Detail, ":9") {
		t.Fatalf("unexpected aggregated findings: %+v", got)
	}
}

func TestAuditBatchShutdownWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		gap  time.Duration
		want int
	}{
		{"weeks apart", 14 * 24 * time.Hour, 0},
		{"within one hour across rotations", 15 * time.Minute, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			start := time.Date(2025, 1, 1, 0, 45, 0, 0, time.UTC)
			for i := range 5 {
				when := start.Add(time.Duration(4-i) * tc.gap)
				put(t, dir, fmt.Sprintf("vpxd-%d.log", i), fmt.Sprintf("%s PowerOffVM_Task task-%d\n", when.Format(time.RFC3339), i))
			}
			if got := CollectAudit(dir, 0); len(got) != tc.want {
				t.Fatalf("expected %d batch shutdown findings, got %+v", tc.want, got)
			}
		})
	}
	t.Run("undated across separate files", func(t *testing.T) {
		dir := t.TempDir()
		for i := range 5 {
			put(t, dir, fmt.Sprintf("vpxd-%d.log", i), fmt.Sprintf("PowerOffVM_Task task-%d\n", i))
		}
		if got := CollectAudit(dir, 0); len(got) != 0 {
			t.Fatalf("unexpected batch shutdown findings: %+v", got)
		}
	})
}

func TestAuditYearlessSyslogInJanuary(t *testing.T) {
	a := newAudit(model.SourceScope{})
	a.now = time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	e := evidence{path: "shell.log"}
	a.inspect(e, "shell.log", "Dec 31 23:50:00 shell[123]: ESXiArgs")
	a.inspect(e, "shell.log", "2026-12-31T23:50:00Z shell[123]: ESXiArgs")
	if len(a.items) != 2 {
		t.Fatalf("expected two findings: %+v", a.items)
	}
	for i, want := range []string{"2025-12-31T23:50:00Z", "2026-12-31T23:50:00Z"} {
		if got := a.items[i].when.Format(time.RFC3339); got != want {
			t.Errorf("timestamp = %s, want %s", got, want)
		}
	}
}

func TestAuditSources(t *testing.T) {
	dir := t.TempDir()
	tracker := model.NewSourceTracker()
	defer shared.BindSourceTracker(tracker)()
	if got := CollectAudit("", 0); got != nil || len(tracker.List()) != 0 {
		t.Fatal("empty path should not run audit")
	}
	emptyDir := t.TempDir()
	missing := filepath.Join(dir, "missing.log")
	badGzip := put(t, dir, "bad.log.gz", "not gzipped")
	badJSON := put(t, dir, "bad.json", "{")
	clean := put(t, dir, "clean.log", "")
	denied := put(t, dir, "denied.log", "")
	bounded := put(t, dir, "bounded.log", strings.Repeat("ESXiArgs\n", maxFindings+1))
	recordFileError(shared.SourceFor(model.DimLogAudit, PartAudit), denied, os.ErrPermission, "permission denied")
	for _, path := range []string{emptyDir, missing, badGzip, badJSON, clean, bounded} {
		CollectAudit(path, 0)
	}
	expectSources(t, tracker, PartAudit, map[string]model.SourceState{
		emptyDir: model.SourceNotFound, missing: model.SourceNotFound, badGzip: model.SourceUnavailable, badJSON: model.SourceUnavailable,
		denied: model.SourceNoPermission, clean: model.SourceRead, bounded: model.SourceHitLimit,
	})
}

func expectSources(t *testing.T, tracker *model.SourceTracker, part string, want map[string]model.SourceState) {
	t.Helper()
	got := make(map[string]model.SourceState)
	for _, s := range tracker.List() {
		if s.Part == part {
			got[s.Source] = s.Status
		}
	}
	for source, status := range want {
		if got[source] != status {
			t.Errorf("source %q status %q, want %q", source, got[source], status)
		}
	}
}

func TestCollectLocalHost(t *testing.T) {
	root := t.TempDir()
	tracker := model.NewSourceTracker()
	defer shared.BindSourceTracker(tracker)()
	if got := collectLocalHost(root); got != nil || len(tracker.List()) != 0 {
		t.Fatalf("unexpected VMware output on non-VMware host: %+v, %+v", got, tracker.List())
	}
	script := put(t, root, "etc/rc.local.d/local.sh", "#!/bin/sh\nexit 0\n")
	if got := collectLocalHost(root); len(got) != 0 {
		t.Fatalf("unexpected clean findings: %+v", got)
	}
	put(t, root, "etc/rc.local.d/local.sh", "echo unexpected\n")
	if got := collectLocalHost(root); len(got) != 1 || got[0].Category != PartHost || got[0].Location != script+":1" {
		t.Fatalf("unexpected host findings: %+v", got)
	}
	expectSources(t, tracker, PartHost, map[string]model.SourceState{
		script: model.SourceRead, filepath.Join(root, "etc/vmware/esx.conf"): model.SourceNotFound,
	})
}
