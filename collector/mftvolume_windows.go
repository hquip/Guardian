//go:build windows

package collector

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// openNTFSVolume 接受盘符（"C:"）、设备路径（含卷影副本）或镜像文件；空串为系统盘。
func openNTFSVolume(spec string) (*os.File, error) {
	if spec == "" {
		spec = windowsForensicsDrive()
	}
	if drive := strings.TrimRight(spec, `\`); len(drive) == 2 && drive[1] == ':' {
		spec = `\\.\` + drive
	}
	handle, err := openWinForensicsFile(spec, windows.GENERIC_READ)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: spec, Err: err}
	}
	return os.NewFile(uintptr(handle), spec), nil
}
