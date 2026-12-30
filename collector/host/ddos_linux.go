//go:build linux

package host

import (
	"fmt"

	"guardian/collector/shared"
	"guardian/model"
)

func readNetworkDrops(src model.SourceScope, phase string) map[string]uint64 {
	out := make(map[string]uint64)
	for _, source := range []struct {
		path  string
		parse func(string) map[string]uint64
	}{
		{"/proc/net/snmp", parseNetworkMIB},
		{"/proc/net/netstat", parseNetworkMIB},
		{"/proc/net/dev", parseInterfaceDrops},
		{"/proc/net/softnet_stat", parseSoftnetDrops},
	} {
		body, state, detail := shared.ReadLinuxSnapshot(source.path, 1024*1024)
		values := source.parse(body)
		src.Record(source.path+" ("+phase+")", state, len(values), detail)
		if state == model.SourceRead {
			for name, count := range values {
				out[name] = count
			}
		}
	}
	return out
}

func collectRawSocketFindings(owners map[uint64]socketOwner, src model.SourceScope) []model.NetReconItem {
	var out []model.NetReconItem
	seen := make(map[int]bool)
	for _, path := range []string{"/proc/net/raw", "/proc/net/raw6"} {
		body, state, detail := shared.ReadLinuxSnapshot(path, 4*1024*1024)
		inodes := parseRawSockets(body)
		src.Record(path, state, len(inodes), detail)
		for _, inode := range inodes {
			o, ok := owners[inode]
			if !ok || o.pid <= 2 || o.name == "" || seen[o.pid] {
				continue
			}
			switch o.name {
			case "ping", "ping6", "traceroute", "traceroute6", "mtr", "mtr-packet",
				"NetworkManager", "systemd-network", "dhclient", "dhcpcd", "bird", "bird6",
				"ospfd", "ospf6d", "keepalived", "zebra":
				continue
			}
			seen[o.pid] = true
			out = append(out, floodNetItem("raw socket", fmt.Sprintf("PID %d (%s)，inode %d，%s", o.pid, o.name, inode, path), model.RiskMedium))
		}
	}
	return out
}
