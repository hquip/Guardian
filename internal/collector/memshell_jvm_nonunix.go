//go:build !unix

package collector

import "os"

func setJVMOutputOwner(_ int32, _ string) error { return nil }

func trustedJavaFile(info os.FileInfo) bool {
	return info.Mode().IsRegular()
}
