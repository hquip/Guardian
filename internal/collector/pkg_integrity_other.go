//go:build !linux

package collector

func newPackageVerifier() pkgFileVerifier {
	return func(path string, src SourceScope) pkgFileStatus {
		src.MissingDep("软件包完整性: "+path, "本平台没有受支持的系统软件包校验来源")
		return pkgUnknown
	}
}
