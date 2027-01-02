package host

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestParseDSCLOutputsAndScoreDarwinAccounts(t *testing.T) {
	uids := parseDSCLUserAttrMap("root                    0\n_daemon                 1\nbackdoor                0\nalice                   501\n_www                    70\n")
	if uids["backdoor"] != "0" || uids["alice"] != "501" {
		t.Fatalf("unexpected uids: %+v", uids)
	}
	admins := parseDSCLGroupMembers("GroupMembership: root alice _www\n")
	if !admins["alice"] || !admins["_www"] || admins["bob"] {
		t.Fatalf("unexpected admins: %+v", admins)
	}

	raws := []darwinRawAccount{
		{Username: "root", UID: 0, GID: 0, HomeDir: "/var/root", Shell: "/bin/sh", IsAdmin: true},
		{Username: "_daemon", UID: 1, GID: 1, HomeDir: "/var/root", Shell: "/usr/bin/false"},
		{Username: "backdoor", UID: 0, GID: 0, HomeDir: "/var/tmp", Shell: "/bin/zsh", SSHKeys: 1, SSHKeyInfo: "ssh-ed25519 atk@c2"},
		{Username: "_www", UID: 70, GID: 70, HomeDir: "/Library/WebServer", Shell: "/bin/bash", IsAdmin: true},
		{Username: "alice", UID: 501, GID: 20, HomeDir: "/Users/alice", Shell: "/bin/zsh", IsAdmin: true},
	}
	got := scoreDarwinAccounts(raws)
	byName := map[string]model.AccountItem{}
	for _, a := range got {
		byName[a.Username] = a
	}
	if _, ok := byName["_daemon"]; ok {
		t.Fatal("benign non-interactive system daemon _daemon should be filtered out")
	}
	if bd, ok := byName["backdoor"]; !ok || bd.RiskLevel != model.RiskHigh || !strings.Contains(strings.Join(bd.RiskReasons, " "), "UID=0") {
		t.Fatalf("shadow root account not flagged high: %+v", bd)
	}
	if www, ok := byName["_www"]; !ok || www.RiskLevel != model.RiskHigh {
		t.Fatalf("compromised daemon _www with interactive shell+admin not flagged high: %+v", www)
	}
	if alice, ok := byName["alice"]; !ok || alice.RiskLevel == model.RiskHigh {
		t.Fatalf("normal admin alice should not be high: %+v", alice)
	}
}
