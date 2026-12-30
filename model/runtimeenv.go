package model

// 运行环境大类。
const (
	EnvPhysical  = "物理机"
	EnvVirtual   = "虚拟机"
	EnvContainer = "容器内"
	EnvWSL       = "WSL 内"
	EnvUnknown   = "未能判定"
	EnvOffline   = "离线证据"
)

// RuntimeEnv 本次扫描所处的运行环境，以及由此决定的结果适用范围。
type RuntimeEnv struct {
	// Kind 运行环境大类（物理机 / 虚拟机 / 容器内 / WSL 内 / 未能判定）。
	Kind string `json:"kind"`
	// Platform 具体平台：容器是 Docker/Kubernetes/LXC 等，虚拟机是 VMware/KVM/Hyper-V 等。
	Platform string `json:"platform"`
	// Isolated 视野是否受限于某个隔离环境。
	//
	// 只有容器与 WSL 为真。虚拟机**不算**：虚拟机对客户机而言就是一台完整主机，
	// 采集到的就是它的全部。把虚拟机标成受限，会让人以为报告有缺口而去做无谓的复查。
	Isolated bool `json:"isolated"`
	// Evidence 判定依据，每条都带上文件路径与读到的内容，好让人自己复核。
	Evidence []string `json:"evidence"`
	// Scope 本次结果覆盖到哪里、没覆盖到哪里、以及怎么把没覆盖的部分补齐。
	Scope []string `json:"scope"`
	// Blindspots 同一台宿主上存在、但本次采集进不去的环境（如 Windows 主机上的 WSL 发行版）。
	Blindspots []string `json:"blindspots"`
}

// Headline 一行式环境描述，供报告顶部展示。
func (e RuntimeEnv) Headline() string {
	if e.Kind == "" {
		return EnvUnknown
	}
	if e.Platform == "" {
		return e.Kind
	}
	return e.Kind + "（" + e.Platform + "）"
}
