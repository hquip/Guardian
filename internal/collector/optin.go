package collector

import "sync/atomic"

var cloudIMDSOn, k8sAPIOn atomic.Bool

const (
	cloudIMDSFlag = "-cloud-imds"
	k8sAPIFlag    = "-k8s-api"
)

func enabledOptInProbes(goos string) []string {
	var probes []string
	if cloudIMDSOn.Load() {
		probes = append(probes, cloudIMDSFlag)
	}
	if goos == "linux" && k8sAPIOn.Load() {
		probes = append(probes, k8sAPIFlag)
	}
	return probes
}

// SetCloudIMDS 开关云元数据 IMDSv1 检查（opt-in -cloud-imds）。默认关：会向本机以外的元数据地址发请求。
func SetCloudIMDS(on bool) { cloudIMDSOn.Store(on) }

// SetK8sAPI 开关经 kubectl 的 Kubernetes API 检查（opt-in -k8s-api）。默认关：kubeconfig 可能指向远程集群。
func SetK8sAPI(on bool) { k8sAPIOn.Store(on) }

// OptInNotes 返回 goos 上因未显式开启而没有执行的检查说明。
func OptInNotes(goos string) []string {
	var notes []string
	if !cloudIMDSOn.Load() {
		notes = append(notes, "云元数据 IMDSv1 检查默认关闭，本次未执行（-cloud-imds 开启）")
	}
	if goos == "linux" && !k8sAPIOn.Load() {
		notes = append(notes, "Kubernetes API 检查（kubectl：DaemonSet/CronJob/RBAC/Webhook）默认关闭，本次未执行（-k8s-api 开启）")
	}
	return notes
}
