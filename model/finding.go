package model

// Finding summarizes a scored observation and identifies its evidence source.
type Finding struct {
	Category    string    `json:"category"`
	Title       string    `json:"title"`
	Source      string    `json:"source"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
	Standalone  bool      `json:"standalone,omitempty"`
}
