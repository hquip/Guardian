package collector

import (
	"sort"
	"strings"

	gopsnet "github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
)

// CollectConnections 枚举网络连接并做可疑度评分。
// pidNames 可传入 pid->进程名 缓存（来自进程扫描）以省去重复查询，可为 nil。
func CollectConnections(pidNames map[int32]string) []Connection {
	src := SourceFor(DimNetwork, "网络连接")
	conns, err := gopsnet.Connections("all")
	if err != nil {
		if !src.RecordFileErr("网络连接表", err, "") {
			src.NoPermission("网络连接表", err.Error())
		}
		return []Connection{}
	}
	if pidNames == nil {
		pidNames = map[int32]string{}
	}

	out := make([]Connection, 0, len(conns))
	for _, c := range conns {
		name := pidNames[c.Pid]
		if name == "" && c.Pid > 0 {
			if p, err := process.NewProcess(c.Pid); err == nil {
				name, _ = p.Name()
				pidNames[c.Pid] = name
			}
		}

		conn := Connection{
			Proto:       protoName(c.Type),
			LocalAddr:   c.Laddr.IP,
			LocalPort:   c.Laddr.Port,
			RemoteAddr:  c.Raddr.IP,
			RemotePort:  c.Raddr.Port,
			Status:      c.Status,
			PID:         c.Pid,
			ProcessName: name,
		}
		scoreConnection(&conn)
		out = append(out, conn)
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].RiskScore > out[j].RiskScore
	})
	src.Read("网络连接表", len(out), "")
	return out
}

func protoName(t uint32) string {
	switch t {
	case 1:
		return "tcp"
	case 2:
		return "udp"
	default:
		return "other"
	}
}

func scoreConnection(c *Connection) {
	var r riskAccumulator
	established := strings.EqualFold(c.Status, "ESTABLISHED")
	listen := strings.EqualFold(c.Status, "LISTEN")

	if miningPorts[c.RemotePort] && c.RemoteAddr != "" {
		r.add(70, "外联疑似矿池端口")
		if isPublicIP(c.RemoteAddr) {
			r.add(10, "目标为公网地址")
		}
	}

	if established && isPublicIP(c.RemoteAddr) {
		r.add(10, "与公网建立的活动连接")
	}

	if listen && (c.LocalAddr == "0.0.0.0" || c.LocalAddr == "::") && c.LocalPort >= 1024 {
		r.add(15, "在所有网卡上监听高位端口（可能为后门）")
	}

	c.RiskLevel, c.RiskScore, c.RiskReasons = r.result()
}
