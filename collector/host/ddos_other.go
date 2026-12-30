//go:build !linux

package host

import (
	"guardian/collector/shared"
	"guardian/model"
)

func init() {
	shared.DeclareUnsupported(model.DimNetRecon, "DDoS 网络协议栈", "当前平台不提供 Linux 内核协议栈快照；仍可研判 Web 日志和出站连接")
}
