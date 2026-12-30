//go:build !windows

package forensics

import (
	"errors"
	"os"
)

// openNTFSVolume 打开 NTFS 块设备、卷镜像或原始 $MFT 文件。
func openNTFSVolume(spec string) (*os.File, error) {
	if spec == "" {
		return nil, errors.New("请指定 NTFS 设备、卷镜像或原始 $MFT 文件路径")
	}
	return os.Open(spec)
}
