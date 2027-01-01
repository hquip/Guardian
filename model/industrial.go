package model

import "time"

const DimIndustrial = "OT/ICS"

type IndustrialInfo struct {
	Detected          bool                `json:"detected"`
	Forced            bool                `json:"forced"`
	HostRole          string              `json:"hostRole"`
	Products          []string            `json:"products"`
	GuardrailsBlocked []string            `json:"guardrailsBlocked"`
	ProtocolSessions  []OTProtocolSession `json:"protocolSessions"`
	ProjectFiles      []OTProjectFile     `json:"projectFiles"`
	LogAlerts         []OTLogAlert        `json:"logAlerts"`
	Findings          []OTFinding         `json:"findings"`
}

type OTProtocolSession struct {
	Protocol    string    `json:"protocol"`
	LocalAddr   string    `json:"localAddr"`
	LocalPort   uint32    `json:"localPort"`
	RemoteAddr  string    `json:"remoteAddr"`
	RemotePort  uint32    `json:"remotePort"`
	Status      string    `json:"status"`
	PID         int32     `json:"pid"`
	ProcessName string    `json:"processName"`
	RiskLevel   RiskLevel `json:"riskLevel"`
}

type OTProjectFile struct {
	Path           string    `json:"path"`
	Product        string    `json:"product"`
	SHA256         string    `json:"sha256,omitempty"`
	Size           int64     `json:"size"`
	ModTime        time.Time `json:"modTime"`
	BaselineStatus string    `json:"baselineStatus"`
}

type OTLogAlert struct {
	Path      string    `json:"path"`
	Line      int       `json:"line"`
	Category  string    `json:"category"`
	Detail    string    `json:"detail"`
	RiskLevel RiskLevel `json:"riskLevel"`
}

type OTFinding struct {
	Category    string    `json:"category"`
	Target      string    `json:"target"`
	Detail      string    `json:"detail"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
}
