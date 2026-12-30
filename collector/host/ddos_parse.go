package host

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

type floodPeers struct {
	count int
	peers map[string]struct{}
}

type synSnapshot struct {
	in  map[uint32]*floodPeers
	out map[string]*floodPeers
}

func addFloodPeer[K comparable](groups map[K]*floodPeers, group K, peer string) {
	b := groups[group]
	if b == nil {
		b = &floodPeers{peers: make(map[string]struct{})}
		groups[group] = b
	}
	b.count++
	b.peers[peer] = struct{}{}
}

func parseSYNTable(body string, s *synSnapshot) int {
	n := 0
	for line := range strings.SplitSeq(body, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || (f[3] != "02" && f[3] != "03") {
			continue
		}
		_, port, ok := shared.ParseHexAddr(f[1])
		remote, remotePort, okRemote := shared.ParseHexAddr(f[2])
		ip := net.ParseIP(remote)
		if !ok || !okRemote || ip == nil || !ip.IsGlobalUnicast() || remotePort == 0 || port == 0 {
			continue
		}
		n++
		if f[3] == "03" {
			if s.in == nil {
				s.in = make(map[uint32]*floodPeers)
			}
			addFloodPeer(s.in, port, remote)
		} else if shared.IsPublicIP(remote) {
			if s.out == nil {
				s.out = make(map[string]*floodPeers)
			}
			addFloodPeer(s.out, remote, strconv.FormatUint(uint64(remotePort), 10))
		}
	}
	return n
}

func (s synSnapshot) findings() []model.NetReconItem {
	var out []model.NetReconItem
	for port, b := range s.in {
		if b.count >= 64 {
			out = append(out, floodNetItem("SYN_RECV", fmt.Sprintf("本地端口 %d：%d 条半开入站连接，来自 %d 个地址", port, b.count, len(b.peers)), floodSeverity(b.count)))
		}
	}
	for remote, b := range s.out {
		if b.count >= 64 {
			out = append(out, floodNetItem("SYN_SENT", fmt.Sprintf("远端 %s：%d 条待握手出站连接，涉及 %d 个端口", remote, b.count, len(b.peers)), floodSeverity(b.count)))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RiskLevel != out[j].RiskLevel {
			return out[i].RiskLevel == model.RiskHigh
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Detail < out[j].Detail
	})
	return out
}

func floodSeverity(n int) model.RiskLevel {
	if n >= 256 {
		return model.RiskHigh
	}
	return model.RiskMedium
}

func floodNetItem(value, detail string, level model.RiskLevel) model.NetReconItem {
	return model.NetReconItem{Kind: "DDoS", Value: value, Detail: detail, RiskLevel: level,
		RiskReasons: []string{value + "： " + detail}}
}

func parseRawSockets(body string) []uint64 {
	var out []uint64
	for line := range strings.SplitSeq(body, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		if ino, err := strconv.ParseUint(f[9], 10, 64); err == nil && ino != 0 {
			out = append(out, ino)
		}
	}
	return out
}

func parseNetworkMIB(body string) map[string]uint64 {
	out := make(map[string]uint64)
	var header []string
	for line := range strings.SplitSeq(body, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if len(f) != len(header) || f[0] != header[0] {
			header = f
			continue
		}
		for i, key := range header[1:] {
			switch header[0] + key {
			case "TcpExt:ListenOverflows", "TcpExt:ListenDrops", "TcpExt:TCPReqQFullDrop", "Udp:InErrors", "Udp:RcvbufErrors":
				if n, err := strconv.ParseUint(f[i+1], 10, 64); err == nil {
					out[header[0]+key] = n
				}
			}
		}
		header = nil
	}
	return out
}

func parseInterfaceDrops(body string) map[string]uint64 {
	out := make(map[string]uint64)
	for line := range strings.SplitSeq(body, "\n") {
		name, values, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		f := strings.Fields(values)
		if !ok || name == "" || len(f) < 16 {
			continue
		}
		for i, key := range []string{"RX errors", "RX drops", "TX errors", "TX drops"} {
			if n, err := strconv.ParseUint(f[[]int{2, 3, 10, 11}[i]], 10, 64); err == nil {
				out[name+" "+key] = n
			}
		}
	}
	return out
}

func parseSoftnetDrops(body string) map[string]uint64 {
	out := make(map[string]uint64)
	for i, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			if n, err := strconv.ParseUint(f[1], 16, 64); err == nil {
				out[fmt.Sprintf("softnet CPU %d", i)] = n
			}
		}
	}
	return out
}

func networkDropFindings(before, after map[string]uint64) []model.NetReconItem {
	var out []model.NetReconItem
	var pressures []string
	for key, count := range after {
		old, ok := before[key]
		if !ok || count < old || count == 0 {
			continue
		}
		delta := count - old
		if delta >= 100 && (strings.HasPrefix(key, "TcpExt:") || strings.HasPrefix(key, "Udp:") ||
			strings.HasPrefix(key, "softnet ") || strings.HasSuffix(key, "RX drops")) {
			pressures = append(pressures, fmt.Sprintf("%s +%d", key, delta))
		}
		out = append(out, model.NetReconItem{Kind: "NetStat", Value: key, RiskLevel: model.RiskInfo,
			Detail: fmt.Sprintf("累计 %d，扫描期间 +%d", count, delta)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	if len(pressures) > 0 {
		sort.Strings(pressures)
		out = append([]model.NetReconItem{floodNetItem("RX pressure", strings.Join(pressures, "；"), model.RiskMedium)}, out...)
	}
	return out
}
