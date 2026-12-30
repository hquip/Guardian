package container

import "sync/atomic"

var k8sAPIOn atomic.Bool

// SetK8sAPI 开关经 kubectl 的 Kubernetes API 检查（opt-in -k8s-api）。默认关：kubeconfig 可能指向远程集群。
func SetK8sAPI(on bool) { k8sAPIOn.Store(on) }

func K8sAPIEnabled() bool { return k8sAPIOn.Load() }
