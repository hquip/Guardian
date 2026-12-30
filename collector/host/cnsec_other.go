//go:build !linux

package host

import (
	"guardian/model"
)

// CollectDomesticSecurity 国产化自研安全模块（银河麒麟 KYSEC、统信 UOS ELF 签名
// 校验、openEuler secDetector）只存在于 Linux，其它平台返回空。
//
// 标签写成 !linux 而不是列举具体平台，理由同 netrecon_other.go 的反面：这个维度
// 有且只有 Linux 一个真实现，任何新平台落到空壳上都是正确的；而如果写成
// !windows && !darwin，将来多一个平台就会在编译期报重复定义，而不是静默漏检——
// 后者才是危险的失败模式，前者只是一次编译错误。
//
// 这里刻意不调用 declareUnsupported（对比 rootkit_other.go / silverfox_other.go）：
// KYSEC、统信 ELF 签名校验、secDetector 在 Windows 上根本不存在，声明「没查国产化安全模块」
// 等于通知用户少了一块本来就不该有的东西。判准是「这个缺失会不会让读报告的人产生错误
// 期待」——没有人会在 Windows 上追问 KYSEC 查了没有，但所有人都默认 Windows 上查过 rootkit。
// 缺口声明的分量来自它的稀有，掺进必然为真的条目只会把真正的缺口淹掉。
func CollectDomesticSecurity() []model.PersistenceItem { return nil }
