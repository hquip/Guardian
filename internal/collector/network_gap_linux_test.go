package collector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestARPAlertsSurviveSnapshotCap(t *testing.T) {
	var arp []arpEntry
	for i := 0; i < 55; i++ {
		arp = append(arp, arpEntry{IP: "192.0.2." + strconv.Itoa(i+1)})
	}
	arp = append(arp, arpEntry{IP: "206.238.220.215"})
	capped := arpNetItems(arp)[:50]
	if capped[0].Value != arp[55].IP || capped[0].RiskLevel != RiskHigh || capped[1].Value != arp[0].IP {
		t.Fatalf("first two items: %+v", capped[:2])
	}
}

func TestCollectProcFDs(t *testing.T) {
	root := t.TempDir()
	writeLinuxGapFixture(t, root, "proc/42/comm", "demo\n")
	dir := filepath.Join(root, "proc/42/fd")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for fd, target := range map[string]string{"1": "socket:[1234]", "2": "/tmp/tool", "3": "/etc/passwd", "4": "pipe:[1234]"} {
		if err := os.Symlink(target, filepath.Join(dir, fd)); err != nil {
			t.Fatal(err)
		}
	}
	owners, items, status := collectProcFDs(filepath.Join(root, "proc"), 1)
	if status.rootErr != nil || status.limited || !status.filesLimited || status.denied || owners[1234] != (socketOwner{42, "demo"}) ||
		len(items) != 1 || items[0].Kind != "OpenFile" || !strings.Contains(items[0].Detail, "PID 42 (demo) fd ") {
		t.Fatalf("owners=%+v items=%+v status=%+v", owners, items, status)
	}
	if owners, items, status := collectProcFDs(dir, 10); len(owners)+len(items) != 0 || status.rootErr != nil || status.limited || status.denied {
		t.Fatalf("empty proc: %+v %+v %+v", owners, items, status)
	}
	if _, _, status := collectProcFDs(filepath.Join(root, "missing"), 1); !os.IsNotExist(status.rootErr) {
		t.Fatalf("missing proc: %+v", status)
	}
}

func TestCollectFirewallSnapshots(t *testing.T) {
	tracker := NewSourceTracker()
	run := func(_ time.Duration, cmd string, _ ...string) (string, SourceState, string) {
		switch cmd {
		case "iptables-save":
			return "*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\nCOMMIT", SourceRead, ""
		case "ip6tables-save":
			return "", SourceMissingDep, "fixture"
		default:
			return "", SourceNoPermission, "fixture"
		}
	}
	items := firewallNetItems(collectFirewallSnapshots(run, tracker.Scope(DimNetRecon, "网络现场快照")))
	if len(items) != 1 || items[0].Kind != "Firewall" || len(items[0].RiskReasons) != 1 || !strings.Contains(items[0].Detail, "-A INPUT -j ACCEPT") {
		t.Fatalf("items: %+v", items)
	}
	if got := tracker.List(); len(got) != 3 || got[0].Count != 1 || got[1].Status != SourceMissingDep || got[2].Status != SourceNoPermission {
		t.Fatalf("statuses: %+v", got)
	}
	if items := firewallNetItems(nil); len(items) != 0 {
		t.Fatalf("empty: %+v", items)
	}
	nftBody := "table inet t {\n set allow {\n type ipv4_addr\n elements = { 192.0.2.1 }\n }\n}"
	items = firewallNetItems([]firewallSnapshot{{source: "nft list ruleset", body: nftBody, chains: parseNFTSnapshot(nftBody)}})
	if len(items) != 1 || !strings.Contains(items[0].Detail, "elements = { 192.0.2.1 }") {
		t.Fatalf("snapshot discarded nftables set contents: %+v", items)
	}
}
