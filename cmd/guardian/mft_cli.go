package main

import (
	"fmt"
	"os"

	"guardian/collector/forensics"
)

// runMFTExport 处理 -mft-export / -mft-csv。两者同时给出时，清单取自刚导出的原始表，
// 使两份产物对应同一时刻的内容。
func runMFTExport(source, rawOut, csvOut string) bool {
	if rawOut != "" {
		result, err := forensics.ExportMFT(source, rawOut)
		if err != nil {
			fmt.Fprintln(os.Stderr, "$MFT 导出失败:", err)
			return false
		}
		fmt.Printf("已导出原始 $MFT: %s（%d 字节，记录 %d 字节，%d 个数据区段）\nSHA256: %s\n",
			rawOut, result.Bytes, result.RecordSize, result.Fragments, result.SHA256)
		source = rawOut
	}
	if csvOut != "" {
		result, err := forensics.ExportMFTInventory(source, csvOut)
		if err != nil {
			fmt.Fprintln(os.Stderr, "$MFT 清单生成失败:", err)
			return false
		}
		fmt.Printf("已生成 $MFT 记录清单: %s\n槽位 %d：在用 %d / 未在用 %d / 扩展记录 %d / 从未使用 %d / 损坏或不完整 %d；父路径无法还原 %d\n",
			csvOut, result.Slots, result.InUse, result.Free, result.Extension, result.Empty, result.Corrupt, result.Orphaned)
		if result.Corrupt > 0 {
			fmt.Println("注意：存在损坏或不完整的记录，清单中 status 列已标出；在线卷读取期间的写入也会造成此类记录。")
		}
	}
	return true
}
