//go:build !linux && !windows

package oa

func processRoots(c *oaCheck) []string {
	c.src.Unavailable("OA 进程安装路径", "此平台不支持进程路径发现")
	return nil
}
