package collector

import "fmt"

type pkgFileStatus uint8

const (
	pkgUnknown pkgFileStatus = iota
	pkgVerified
	pkgModified
	pkgUnowned
)

func (s pkgFileStatus) detail() string {
	switch s {
	case pkgVerified:
		return "软件包校验和匹配"
	case pkgModified:
		return "与软件包校验和不符"
	case pkgUnowned:
		return "未归属任何系统软件包"
	default:
		return "软件包完整性未核实"
	}
}

func (s pkgFileStatus) suspicious() bool { return s == pkgModified || s == pkgUnowned }

type pkgFileVerifier func(string, SourceScope) pkgFileStatus

func verifyPackageFile(path string, src SourceScope) pkgFileStatus {
	return newPackageVerifier()(path, src)
}

func recordIntegrityError(src SourceScope, source string, err error) {
	if !src.RecordFileErr(source, err, "") {
		src.NoPermission(source, fmt.Sprintf("无法读取完整性证据：%v", err))
	}
}
