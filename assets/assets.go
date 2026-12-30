package assets

import _ "embed"

// SilverfoxIOCSeed 内置银狐(ValleyRAT/Winos) IOC 库，编译进二进制、默认始终生效，
// 无需 -ioc 手动导入即可比对数千条 C2 域名/IP/哈希/文件名。
//
//go:embed silverfox-ioc-seed.txt
var SilverfoxIOCSeed string
