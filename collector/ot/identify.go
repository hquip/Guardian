package ot

import (
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"guardian/model"
)

const (
	plcRole = "PLC 工程站"
	hmiRole = "SCADA/HMI"
	icsRole = "OT/ICS 主机"
)

type product struct {
	name, role  string
	executables []string
}

var products = []product{
	{"OpenPLC", plcRole, []string{"openplc", "openplc.sh", "plc_runtime"}},
	{"CODESYS", plcRole, []string{"codesyscontrol", "codesys", "codesyscontrol.bin"}},
	{"Siemens WinCC / TIA / STEP7", plcRole, []string{"ccprojectmgr", "s7oiehsx", "siemens.automation.portal", "wincc", "winccrt", "winccrtstart"}},
	{"Rockwell", plcRole, []string{"rslinx", "rslinxng", "studio5000", "ftview", "rslogix5000"}},
	{"Ignition", hmiRole, []string{"ignition", "ignition-gateway"}},
	{"ScadaBR", hmiRole, []string{"scadabr"}},
	{"FUXA", hmiRole, []string{"fuxa"}},
	{"KepServerEX", hmiRole, []string{"kepserverex", "server_runtime"}},
	{"OPC UA", icsRole, []string{"opcua", "open62541"}},
	{"Modbus", icsRole, []string{"pymodbus", "mbpoll", "diagslave"}},
	{"KingView", hmiRole, []string{"kingview"}},
	{"MCGS", hmiRole, []string{"mcgs", "mcgsrun"}},
	{"ForceControl", hmiRole, []string{"forcecontrol"}},
	{"HollySys", hmiRole, []string{"hollysys", "facview"}},
	{"Supcon", hmiRole, []string{"supcon"}},
}

func productForName(name string) product {
	name = filepath.Base(strings.ReplaceAll(strings.ToLower(name), "\\", "/"))
	name = strings.TrimSuffix(name, ".exe")
	for _, p := range products {
		for _, exe := range p.executables {
			if name == exe {
				return p
			}
		}
	}
	return product{}
}

func productForProcess(p model.ProcessInfo) product {
	for _, name := range []string{p.Name, p.Exe} {
		if prod := productForName(name); prod.name != "" {
			return prod
		}
	}
	// Some products run under an interpreter or service wrapper.
	switch strings.TrimSuffix(strings.ToLower(p.Name), ".exe") {
	case "java", "wrapper", "node", "python", "python3", "bash", "sh":
		for _, arg := range strings.Fields(strings.ToLower(p.Cmdline)) {
			arg = strings.Trim(arg, "\"'")
			base := filepath.Base(strings.ReplaceAll(arg, "\\", "/"))
			switch base {
			case "ignition-gateway.jar", "ignition.conf":
				return products[4]
			case "scadabr.war":
				return products[5]
			case "fuxa", "@frangoteam/fuxa":
				return products[6]
			case "webserver.py":
				if strings.Contains(arg, "openplc") || strings.Contains(strings.ToLower(p.Cwd), "openplc") {
					return products[0]
				}
			}
		}
	}
	return product{}
}

var protocols = map[uint32]string{
	502: "Modbus TCP", 102: "S7comm", 4840: "OPC UA", 4843: "OPC UA",
	44818: "EtherNet/IP", 2222: "EtherNet/IP", 20000: "DNP3", 2404: "IEC 60870-5-104",
	47808: "BACnet", 34962: "PROFINET", 34963: "PROFINET", 34964: "PROFINET",
	2455: "CODESYS", 11740: "CODESYS", 1217: "CODESYS",
}

func connectionProtocol(c model.Connection) (name string, listener, established bool) {
	status := strings.ToUpper(c.Status)
	udp := strings.EqualFold(c.Proto, "udp")
	established = status == "ESTABLISHED" || (udp && c.RemotePort != 0)
	listener = status == "LISTEN" || (udp && c.RemotePort == 0)
	if !listener && !established {
		return "", false, false
	}
	name = protocolOnPort(c.LocalPort, udp)
	if name == "" && established {
		name = protocolOnPort(c.RemotePort, udp)
	}
	return
}

func protocolOnPort(port uint32, udp bool) string {
	if port == 2222 && !udp {
		return ""
	}
	return protocols[port]
}

func sessions(info *model.IndustrialInfo, procs []model.ProcessInfo, conns []model.Connection, detect func(product)) {
	byPID := make(map[int32]product)
	for _, p := range procs {
		if prod := productForProcess(p); prod.name != "" {
			detect(prod)
			if p.PID > 0 {
				byPID[p.PID] = prod
			}
		}
	}
	for _, c := range conns {
		name, listener, established := connectionProtocol(c)
		if name == "" {
			continue
		}
		prod := byPID[c.PID]
		if prod.name == "" {
			prod = productForName(c.ProcessName)
		}
		detect(prod)
		level := model.RiskInfo
		target := name + " " + net.JoinHostPort(c.LocalAddr, strconv.Itoa(int(c.LocalPort))) + " → " + net.JoinHostPort(c.RemoteAddr, strconv.Itoa(int(c.RemotePort)))
		if listener && (publicIP(c.LocalAddr) || c.LocalAddr == "" || c.LocalAddr == "0.0.0.0" || c.LocalAddr == "::") {
			level = model.RiskMedium
			addFinding(info, "protocol-exposure", target, "工业协议监听于公网或全部接口", level)
		}
		if established && publicIP(c.RemoteAddr) {
			level = model.RiskHigh
			addFinding(info, "protocol-public-peer", target, "工业协议与非私有地址建立连接", level)
		}
		if prod.name == "" && c.ProcessName != "" && c.ProcessName != "-" {
			level = model.RiskHigh
			addFinding(info, "protocol-unexpected-process", target, "工业端口的进程未识别为 OT 产品: "+c.ProcessName, level)
		}
		info.ProtocolSessions = append(info.ProtocolSessions, model.OTProtocolSession{
			Protocol: name, LocalAddr: c.LocalAddr, LocalPort: c.LocalPort, RemoteAddr: c.RemoteAddr,
			RemotePort: c.RemotePort, Status: c.Status, PID: c.PID, ProcessName: c.ProcessName, RiskLevel: level,
		})
	}
}

func publicIP(addr string) bool {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}
