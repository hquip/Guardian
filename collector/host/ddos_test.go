package host

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestSYNTableFindings(t *testing.T) {
	const in = "0: 00000000:0050 08080808:C100 03\n"
	const out = "1: 00000000000000000000000000000000:C200 B80D0120000000000000000001000000:0050 02\n"
	var s synSnapshot
	if n := parseSYNTable("header\nbad\n"+in+out, &s); n != 2 || len(s.findings()) != 0 {
		t.Fatalf("ordinary traffic: parsed=%d findings=%+v", n, s.findings())
	}
	parseSYNTable(strings.Repeat(in, 255)+strings.Repeat(out, 63), &s)
	got := s.findings()
	if len(got) != 2 || got[0].Value != "SYN_RECV" || got[0].RiskLevel != model.RiskHigh ||
		got[1].Value != "SYN_SENT" || got[1].RiskLevel != model.RiskMedium || !strings.Contains(got[1].Detail, "2001:db8::1") {
		t.Fatalf("SYN findings: %+v", got)
	}
}

func TestNetworkDropFindings(t *testing.T) {
	before := parseNetworkMIB("TcpExt: ListenDrops Bad TCPReqQFullDrop\nTcpExt: 1000 bad 0\nUdp: InErrors RcvbufErrors\nUdp: 1 0")
	after := parseNetworkMIB("TcpExt: ListenDrops TCPReqQFullDrop\nTcpExt: 1100 9\nUdp: InErrors RcvbufErrors\nUdp: 5 2")
	if len(before) != 4 || before["TcpExt:ListenDrops"] != 1000 || after["Udp:RcvbufErrors"] != 2 {
		t.Fatalf("MIB values: %v %v", before, after)
	}
	if got := parseInterfaceDrops("eth0: 0 0 2 3 0 0 0 0 0 0 4 5 0 0 0 0"); len(got) != 4 || got["eth0 TX drops"] != 5 || got["eth0 RX errors"] != 2 {
		t.Fatalf("interface counters: %v", got)
	}
	if got := parseSoftnetDrops("00000001 000000ff\nbad\n00000001 00000000"); len(got) != 2 || got["softnet CPU 0"] != 255 {
		t.Fatalf("softnet counters: %v", got)
	}
	if got := networkDropFindings(before, before); len(got) != 2 || got[0].RiskLevel != model.RiskInfo || got[1].RiskLevel != model.RiskInfo {
		t.Fatalf("historical drops: %+v", got)
	}
	if got := networkDropFindings(before, after); len(got) != 5 || got[0].Value != "RX pressure" || got[0].RiskLevel != model.RiskMedium {
		t.Fatalf("active drops: %+v", got)
	}
	if got := networkDropFindings(nil, after); len(got) != 0 {
		t.Fatalf("missing baseline: %+v", got)
	}
	if got := parseRawSockets("header\n0: 00000000:0001 00000000:0000 07 0 0 0 1000 0 1234\n1: incomplete"); len(got) != 1 || got[0] != 1234 {
		t.Fatalf("raw sockets: %v", got)
	}
}
