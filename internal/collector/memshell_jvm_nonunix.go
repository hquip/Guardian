//go:build !unix

package collector

import "os"

func trustedJavaFile(info os.FileInfo) bool {
	return info.Mode().IsRegular()
}
