package host

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestParseDarwinNetRecon(t *testing.T) {
	scutil := `DNS configuration
resolver #1
  search domain[0] : corp.local
  nameserver[0] : 192.168.1.1
  nameserver[1] : 8.8.8.8
  nameserver[2] : 192.168.1.1
  nameserver[3] : fe80::1%en0
`
	ips := parseDarwinScutilDNS(scutil)
	if len(ips) != 3 || ips[0] != "192.168.1.1" || ips[1] != "8.8.8.8" || ips[2] != "fe80::1" {
		t.Fatalf("unexpected DNS IPs: %v", ips)
	}
	dnsItems := darwinDNSItems(ips, "scutil")
	if dnsItems[0].RiskLevel != model.RiskInfo || dnsItems[1].RiskLevel != model.RiskLow {
		t.Fatalf("unexpected DNS risk levels: %+v", dnsItems)
	}

	arpOut := `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
? (192.168.1.2) at (incomplete) on en0 ifscope [ethernet]
`
	arps := parseDarwinARP(arpOut)
	if len(arps) != 2 || arps[0].Value != "192.168.1.1" || !strings.Contains(arps[0].Detail, "aa:bb:cc:dd:ee:ff") {
		t.Fatalf("unexpected ARP items: %+v", arps)
	}
	if strings.Contains(arps[1].Detail, "incomplete") {
		t.Fatalf("incomplete MAC should not be emitted literally: %+v", arps[1])
	}

	lsofOut := `COMMAND   PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
ControlCe 412   alice  10u  IPv4 0x1234567890abcdef      0t0  TCP *:7000 (LISTEN)
sshd      888   root    3u  IPv4 0xabcdef1234567890      0t0  TCP 127.0.0.1:22 (LISTEN)
`
	listens := parseDarwinLsofListen(lsofOut)
	if len(listens) != 2 || listens[0].Value != "*:7000" || !strings.Contains(listens[0].Detail, "全网卡监听") {
		t.Fatalf("unexpected listen items: %+v", listens)
	}
	if listens[1].Value != "127.0.0.1:22" || !strings.Contains(listens[1].Detail, "PID=888") {
		t.Fatalf("unexpected second listen item: %+v", listens[1])
	}
}
