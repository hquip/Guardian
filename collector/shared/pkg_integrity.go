package shared

import (
	"fmt"

	"guardian/model"
)

type PkgFileStatus uint8

const (
	PkgUnknown PkgFileStatus = iota
	PkgVerified
	PkgModified
	PkgUnowned
)

func (s PkgFileStatus) Detail() string {
	switch s {
	case PkgVerified:
		return "软件包校验和匹配"
	case PkgModified:
		return "与软件包校验和不符"
	case PkgUnowned:
		return "未归属任何系统软件包"
	default:
		return "软件包完整性未核实"
	}
}

func (s PkgFileStatus) Suspicious() bool { return s == PkgModified || s == PkgUnowned }

type PkgFileVerifier func(string, model.SourceScope) PkgFileStatus

func VerifyPackageFile(path string, src model.SourceScope) PkgFileStatus {
	return NewPackageVerifier()(path, src)
}

func RecordIntegrityError(src model.SourceScope, source string, err error) {
	if !src.RecordFileErr(source, err, "") {
		src.NoPermission(source, fmt.Sprintf("无法读取完整性证据：%v", err))
	}
}
