package collector

import (
	"testing"

	"guardian/collector/forensics"
)

func TestScoreRemoteTunnelRecords(t *testing.T) {
	for _, tc := range []struct {
		name, kind, path, wanted string
		score                    int
	}{
		{"AnyDesk.exe", "process", "", "远程控制工具", 40},
		{"ToDesk_Service", "service", `"C:\Program Files\ToDesk\ToDesk.exe" --service`, "远程控制工具", 45},
		{"SunloginClient.exe", "process", "", "远程控制工具", 40},
		{"向日葵", "install", "", "远程控制工具", 25},
		{"Oray", "install", "", "远程控制工具", 25},
		{"RustDesk", "process", "", "远程控制工具", 40},
		{"TeamViewer_Service", "service", "", "远程控制工具", 45},
		{"", "service", `C:\Program Files\frp\frpc.exe --config settings.toml`, "隧道工具", 65},
		{"frps.ini", "install", "", "隧道工具", 45},
		{"frp_0.61.0_windows_amd64", "install", "", "隧道工具", 45},
		{"frp_unrelated", "install", "", "", 0},
		{"chisel.exe", "process", "", "隧道工具", 60},
		{"ngrok.yml", "install", "", "隧道工具", 45},
		{"nps.exe", "process", "", "隧道工具", 60},
		{"npc", "service", "", "隧道工具", 65},
		{"ligolo-ng", "install", "", "隧道工具", 45},
		{"sevengrok", "process", "", "", 0},
		{"npcap", "service", "", "", 0},
		{"chiseled.exe", "process", "", "", 0},
		{"Updater", "service", `"C:\Vendor\Updater.exe" --ignore=chisel.exe`, "", 0},
		{"", "install", "", "", 0},
		{"chisel", "unknown", "", "", 0},
	} {
		row := remoteTunnelRecord{Kind: tc.kind, Name: tc.name, Path: tc.path}
		out := scoreRemoteTunnelRecords([]remoteTunnelRecord{row, row})
		if tc.score == 0 && len(out) != 0 || tc.score > 0 && (len(out) != 1 || out[0].RiskScore != tc.score || out[0].Category != tc.wanted) {
			t.Errorf("%#v: got %#v, want score %d", tc, out, tc.score)
		}
	}
	if len(scoreRemoteTunnelRecords(nil)) != 0 {
		t.Fatal("empty input produced findings")
	}
	if forensics.MatchAttackTool("chisel.exe") != "chisel" {
		t.Fatal("chisel missing from execution traces")
	}
}
