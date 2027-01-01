//go:build !linux

package shared

import "guardian/model"

func NewPackageVerifier() PkgFileVerifier {
	return func(path string, src model.SourceScope) PkgFileStatus {
		src.MissingDep("软件包完整性: "+path, "本平台没有受支持的系统软件包校验来源")
		return PkgUnknown
	}
}

func LoadPkgOwnedEtc() map[string]bool { return nil }
