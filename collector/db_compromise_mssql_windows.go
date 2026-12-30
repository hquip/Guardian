//go:build windows

package collector

import "golang.org/x/sys/windows/registry"

func mssqlRegistryInstalled() bool {
	const path = `SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL`
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|view)
		if err != nil {
			continue
		}
		names, _ := key.ReadValueNames(1)
		key.Close()
		if len(names) != 0 {
			return true
		}
	}
	return false
}
