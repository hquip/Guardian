//go:build !linux && !windows

package host

import (
	"guardian/model"
)

// CollectRuntimeEnv 其它平台上不做环境判定，但仍然产出一条声明。
//
// 关键是不能返回零值：零值的 Kind 是空串，在报告顶部会渲染成一片空白，而空白
// 读起来像「这里没什么好说的」。本维度存在的全部意义就是不让人把「没查」读成
// 「没事」，它自己首先不能犯这个错——所以这里显式写明「本平台未做判定」，
// 并给出这句话的实际含义。
func CollectRuntimeEnv() (model.RuntimeEnv, []model.PersistenceItem) {
	return model.RuntimeEnv{
		Kind: model.EnvUnknown,
		Scope: []string{
			"本平台未实现运行环境判定（容器 / WSL / 虚拟化的识别目前只覆盖 Linux 与 Windows）",
			"这意味着无法确认本次采集是否受隔离环境遮挡；若本机实际跑在容器内，各维度的结论只适用于该容器，不适用于宿主机",
		},
	}, nil
}
