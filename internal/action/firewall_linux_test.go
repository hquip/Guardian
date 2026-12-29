//go:build linux

package action

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeFirewallTools(t *testing.T, ipv6 string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "commands")
	if err := os.Symlink("/bin/sh", filepath.Join(dir, "sh")); err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
name=${0##*/}
printf '%s %s\n' "$name" "$*" >> "$FW_LOG"
case "$1" in
  -C) exit 1 ;;
  -D) file="$FW_LOG.$name.$2"; [ ! -e "$file" ] || exit 1; : > "$file" ;;
  -S) if [ -n "$FW_PROBE_ERROR" ]; then printf '%s\n' "$FW_PROBE_ERROR" >&2; exit 1; fi ;;
esac
`
	t.Setenv("PATH", dir)
	t.Setenv("FW_LOG", log)
	t.Setenv("FW_PROBE_ERROR", ipv6)
	names := []string{"iptables"}
	if ipv6 != "missing" {
		names = append(names, "ip6tables")
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return log
}

func TestBanAndUnbanChooseIPTablesFamily(t *testing.T) {
	for _, tc := range []struct{ ip, arg, tables string }{
		{"192.0.2.2", "192.0.2.2", "iptables"},
		{"2001:db8::2", "2001:db8::2", "ip6tables"},
		{"::ffff:192.0.2.2", "192.0.2.2", "iptables"},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			log := fakeFirewallTools(t, "")
			if err := BanIP(tc.ip); err != nil {
				t.Fatal(err)
			}
			if err := UnbanIP(tc.ip); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if !strings.HasPrefix(line, tc.tables+" ") {
					t.Errorf("unexpected firewall family: %s", line)
				}
			}
			for _, args := range []string{" -A INPUT -s ", " -A OUTPUT -d ", " -D INPUT -s ", " -D OUTPUT -d "} {
				if want := tc.tables + args + tc.arg + " -j DROP\n"; !strings.Contains(string(data), want) {
					t.Errorf("missing %q", want)
				}
			}
		})
	}
}

func TestIsolationManagesAvailableFirewallFamilies(t *testing.T) {
	for _, tc := range []struct {
		name, probe string
		wantIPv6    bool
		wantError   bool
	}{
		{name: "enabled", wantIPv6: true},
		{name: "missing", probe: "missing"},
		{name: "disabled", probe: "socket: Address family not supported by protocol"},
		{name: "permission error", probe: "permission denied", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := fakeFirewallTools(t, tc.probe)
			for _, operation := range []func() error{IsolateHost, UnisolateHost} {
				if err := operation(); (err != nil) != tc.wantError {
					t.Fatalf("firewall error = %v, want error = %v", err, tc.wantError)
				}
			}
			data, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			for _, args := range []string{
				" -A GUARDIAN-ISOLATE -j DROP\n",
				" -I INPUT 1 -j GUARDIAN-ISOLATE\n",
				" -I OUTPUT 1 -j GUARDIAN-ISOLATE\n",
				" -D INPUT -j GUARDIAN-ISOLATE\n",
				" -D OUTPUT -j GUARDIAN-ISOLATE\n",
				" -X GUARDIAN-ISOLATE\n",
			} {
				if !strings.Contains(string(data), "iptables"+args) {
					t.Errorf("missing IPv4 command %q", args)
				}
				if got := strings.Contains(string(data), "ip6tables"+args); got != tc.wantIPv6 {
					t.Errorf("IPv6 command %q present = %v, want %v", args, got, tc.wantIPv6)
				}
			}
		})
	}
}
