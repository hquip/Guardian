//go:build !windows

package database

func mssqlRegistryInstalled() bool {
	return false
}
