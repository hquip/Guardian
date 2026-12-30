package recovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestBuildPlanIncludesProviderStepsAndRiskActions(t *testing.T) {
	scan := collector.ScanResult{
		Host: collector.HostInfo{Hostname: "host1", Platform: "linux"},
		Connections: []collector.Connection{{
			RemoteAddr: "8.8.8.8",
			RemotePort: 4444,
			RiskLevel:  collector.RiskHigh,
		}},
		Accounts: []collector.AccountItem{{
			Username:  "backdoor",
			RiskLevel: collector.RiskHigh,
		}},
		Summary: collector.Summary{HighCount: 2},
	}

	plan := BuildPlan(scan, Options{OS: "linux", Provider: "restic", BackupSource: "sftp:repo", RestoreTarget: "/restore"})
	if plan.Provider != "restic" {
		t.Fatalf("Provider = %q, want restic", plan.Provider)
	}
	if len(plan.ProviderSteps) == 0 || !strings.Contains(strings.Join(plan.ProviderSteps, "\n"), "restic restore") {
		t.Fatalf("ProviderSteps missing restic restore: %#v", plan.ProviderSteps)
	}
	var sawBan, sawDisable bool
	for _, a := range plan.Actions {
		if a.Command == "ban 8.8.8.8" {
			sawBan = true
		}
		if a.Command == "disable-user backdoor" {
			sawDisable = true
		}
	}
	if !sawBan || !sawDisable {
		t.Fatalf("actions missing ban/disable: %#v", plan.Actions)
	}
}

func TestGenerateScriptForWindowsAndLinux(t *testing.T) {
	linuxPlan := BuildPlan(collector.ScanResult{}, Options{OS: "linux", Provider: "borg"})
	data, name, err := GenerateScript(linuxPlan)
	if err != nil {
		t.Fatalf("GenerateScript(linux) error: %v", err)
	}
	if name != "guardian-recovery.sh" || !strings.Contains(string(data), "#!/bin/sh") {
		t.Fatalf("unexpected linux script %q: %s", name, string(data))
	}

	winPlan := BuildPlan(collector.ScanResult{}, Options{OS: "windows", Provider: "wbadmin"})
	data, name, err = GenerateScript(winPlan)
	if err != nil {
		t.Fatalf("GenerateScript(windows) error: %v", err)
	}
	if name != "guardian-recovery.ps1" || !strings.Contains(string(data), "wbadmin") {
		t.Fatalf("unexpected windows script %q: %s", name, string(data))
	}
}

func TestGenerateScriptQuotesDynamicValues(t *testing.T) {
	const payload = "$(calc) `id` \"; whoami # '"
	const psPayload = "$(calc) `id` \"; whoami # ''"
	const shPayload = "$(calc) `id` \"; whoami # '\\''"
	scan := collector.ScanResult{
		Accounts:    []collector.AccountItem{{Username: payload, RiskLevel: collector.RiskHigh}},
		Connections: []collector.Connection{{RemoteAddr: "2001:db8::1", RiskLevel: collector.RiskHigh}},
	}
	for _, tc := range []struct {
		os   string
		want []string
	}{
		{"windows", []string{
			"$WorkDir = 'work " + psPayload + "'\n",
			"& 'guardian " + psPayload + "' -evidence auto\n",
			"Write-Host ' - 禁用可疑账号 " + psPayload + " (confirmed): 防止凭据继续被使用'\n",
			"Write-Host ' - 封禁 IP 2001:db8::1 (confirmed): 来自高危外联或 Web 攻击来源'\n",
			"Write-Host 'Provider: provider " + psPayload + " ’’'\n",
			"Write-Host 'Guidance " + psPayload + "'\n",
		}},
		{"linux", []string{
			"WORKDIR='work " + shPayload + "'\n",
			"GUARDIAN='guardian " + shPayload + "'\n",
			`"$GUARDIAN" -evidence auto`,
			`printf '%s\n' ` + "' - 禁用可疑账号 " + shPayload + " (confirmed): 防止凭据继续被使用'\n",
			`printf '%s\n' ` + "' - 封禁 IP 2001:db8::1 (confirmed): 来自高危外联或 Web 攻击来源'\n",
			`printf '%s\n' ` + "'Provider: provider " + shPayload + " ’'\n",
			`printf '%s\n' ` + "'Guidance " + shPayload + "'\n",
		}},
	} {
		t.Run(tc.os, func(t *testing.T) {
			plan := BuildPlan(scan, Options{
				OS: tc.os, Provider: "provider " + payload + " ’",
				GuardianPath: "guardian " + payload, WorkDir: "work " + payload,
			})
			plan.Generated = "first\r\nsecond"
			plan.ProviderSteps = []string{"Guidance " + payload}
			data, _, err := GenerateScript(plan)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range append(tc.want, "# Generated: first  second\n") {
				if !strings.Contains(string(data), want) {
					t.Errorf("script missing safely quoted text %q", want)
				}
			}
		})
	}
}

func TestLoadHostsSortsByPriority(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts.json")
	if err := os.WriteFile(path, []byte(`[
		{"name":"db","address":"10.0.0.2","os":"linux","priority":10},
		{"name":"web","address":"10.0.0.3","os":"linux","priority":30}
	]`), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts, err := LoadHosts(path)
	if err != nil {
		t.Fatalf("LoadHosts error: %v", err)
	}
	if len(hosts) != 2 || hosts[0].Name != "db" {
		t.Fatalf("hosts not sorted/read correctly: %#v", hosts)
	}
}

func TestExecuteStageDryRunWithoutConfirm(t *testing.T) {
	plan := BuildPlan(collector.ScanResult{}, Options{})
	res := ExecuteStage(plan, "contain", "")
	if !res.DryRun {
		t.Fatal("ExecuteStage without confirm should be dry-run")
	}
	if len(res.Actions) == 0 {
		t.Fatal("dry-run should list planned actions")
	}
}
