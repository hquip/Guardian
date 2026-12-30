package forensics

import (
	"errors"
	"os"
	"path/filepath"

	"guardian/collector/shared"
	"guardian/model"
)

func CollectMacTCC() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, MacTCCCategory)
	var out []model.PersistenceItem
	read := func(location, user string) {
		wal := location + "-wal"
		if info, err := os.Stat(wal); err == nil {
			if info.Size() > 0 {
				src.Unavailable(wal, "存在预写日志；只读取主库，可能遗漏尚未检查点合并的授权变更")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			if !src.RecordFileErr(wal, err, "") {
				src.Unavailable(wal, err.Error())
			}
		}
		db, err := openSQLite(location)
		if err != nil {
			switch {
			case errors.Is(err, os.ErrPermission):
				src.NoPermission(location, err.Error()+"；可能需要完全磁盘访问权限或 root")
			case errors.Is(err, errSQLiteTooBig):
				src.HitLimit(location, 0, err.Error())
			default:
				if !src.RecordFileErr(location, err, "") {
					src.Unavailable(location, err.Error())
				}
			}
			return
		}
		items, n, truncated, err := parseTCC(db, location, user)
		out = append(out, items...)
		switch {
		case err != nil:
			src.Unavailable(location, err.Error())
		case truncated:
			src.HitLimit(location, n, "TCC access 表达到 10000 行上限")
		default:
			src.Read(location, n, "TCC access 表")
		}
	}
	const suffix = "Library/Application Support/com.apple.TCC/TCC.db"
	read("/"+suffix, "")
	for _, home := range shared.MacHomes(src) {
		read(filepath.Join(home.Path, suffix), home.User)
	}
	return shared.SortPersistence(out)
}
