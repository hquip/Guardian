//go:build !windows

package collector

func mssqlRegistryInstalled() bool {
	return false
}
