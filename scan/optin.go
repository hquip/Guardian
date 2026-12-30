package scan

import (
	"guardian/collector/cloud"
	"guardian/collector/container"
)

const (
	cloudIMDSFlag = "-cloud-imds"
	k8sAPIFlag    = "-k8s-api"
)

func enabledOptInProbes(goos string) []string {
	var probes []string
	if cloud.IMDSEnabled() {
		probes = append(probes, cloudIMDSFlag)
	}
	if goos == "linux" && container.K8sAPIEnabled() {
		probes = append(probes, k8sAPIFlag)
	}
	return probes
}

// OptInNotes 返回 goos 上因未显式开启而没有执行的检查说明。
func OptInNotes(goos string) []string {
	var notes []string
	if !cloud.IMDSEnabled() {
		notes = append(notes, "云元数据 IMDSv1 检查默认关闭，本次未执行（-cloud-imds 开启）")
	}
	if goos == "linux" && !container.K8sAPIEnabled() {
		notes = append(notes, "Kubernetes API 检查（kubectl：DaemonSet/CronJob/RBAC/Webhook）默认关闭，本次未执行（-k8s-api 开启）")
	}
	return notes
}
