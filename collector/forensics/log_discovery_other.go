//go:build !linux

package forensics

import (
	"fmt"
	"os"
	"time"

	"guardian/model"
)

func discoverPlatformLogs(model.SourceScope) []DiscoveredLog {
	return nil
}

func openDiscoveredLog(path string) (*os.File, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("不是普通文件")
	}
	return os.Open(path)
}

func expandDiscoveredLog(log DiscoveredLog, _ model.SourceScope) []DiscoveredLog {
	return []DiscoveredLog{log}
}

func collectDiscoveredAudit(logs []DiscoveredLog, _ time.Time, src model.SourceScope) []model.EventLogItem {
	for _, log := range logs {
		src.Record(log.Path, model.SourceUnsupported, 0, "当前平台不支持 Auditd 日志解析（来源: "+log.Origin+"）")
	}
	return nil
}

func isCompressedAuditLog(DiscoveredLog) bool {
	return false
}
