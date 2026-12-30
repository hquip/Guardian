//go:build windows

package forensics

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	srumDatabaseLimit = 128 << 20
	srumRowLimit      = 100000
)

func collectSRUM() []model.ExecArtifactItem {
	src := shared.SourceFor(model.DimExecArtifacts, "SRUM")
	path := filepath.Join(windowsForensicsRoot(), "System32", "sru", "SRUDB.dat")
	in, err := os.Open(path)
	if err != nil {
		RecordWinArtifactError(src, path, err)
		return nil
	}
	defer in.Close()
	var header [240]byte
	if _, err := io.ReadFull(in, header[:]); err != nil {
		RecordWinArtifactError(src, path, err)
		return nil
	}
	pageSize, ok := InspectSRUMHeader(header[:])
	if !ok {
		src.HitLimit(path, 0, "无法识别 SRUM 的 ESE 页格式")
		return nil
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		RecordWinArtifactError(src, path, err)
		return nil
	}
	dir, err := os.MkdirTemp("", "guardian-srum-*")
	if err != nil {
		RecordWinArtifactError(src, path, err)
		return nil
	}
	defer os.RemoveAll(dir)
	copyPath := filepath.Join(dir, "SRUDB.dat")
	if err := copySRUMDatabase(in, copyPath); err != nil {
		RecordWinArtifactError(src, path, err)
		return nil
	}
	db, err := openSRUMESE(dir, copyPath, pageSize)
	if err != nil {
		var jet eseError
		switch {
		case errors.As(err, &jet) && jet.code == -1032:
			src.NoPermission(path, err.Error())
		case errors.As(err, &jet) && jet.code == -550:
			src.HitLimit(path, 0, "ESE 副本需要日志恢复；未修改现场数据库，请结合一致性副本离线解析")
		case errors.As(err, &jet):
			src.HitLimit(path, 0, err.Error())
		default:
			src.MissingDep(path, err.Error())
		}
		return nil
	}
	defer db.close()
	rows, err := db.rows()
	if err != nil {
		src.HitLimit(path, len(rows), err.Error())
	} else {
		src.Read(path, len(rows), "ESE 应用用量及网络流量表")
	}
	return ParseSRUMTextRows(rows)
}

func copySRUMDatabase(in io.Reader, path string) error {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, srumDatabaseLimit+1))
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if n > srumDatabaseLimit {
		return errWinArtifactLimit
	}
	return closeErr
}

type eseError struct {
	op   string
	code int32
}

func (e eseError) Error() string { return fmt.Sprintf("%s: ESE %d", e.op, e.code) }

type srumESE struct {
	dll               *windows.DLL
	procs             map[string]*windows.Proc
	instance, session uintptr
	database          uint32
	begun, opened     bool
}

func openSRUMESE(dir, path string, pageSize uint32) (*srumESE, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	dll, err := windows.LoadDLL(filepath.Join(sys, "esent.dll"))
	if err != nil {
		return nil, err
	}
	e := &srumESE{dll: dll, procs: map[string]*windows.Proc{}}
	for _, name := range []string{"JetCreateInstanceW", "JetSetSystemParameterW", "JetInit", "JetBeginSessionW", "JetAttachDatabaseW",
		"JetOpenDatabaseW", "JetOpenTableA", "JetCloseTable", "JetGetTableColumnInfoA", "JetRetrieveColumn", "JetMove",
		"JetCloseDatabase", "JetEndSession", "JetTerm"} {
		e.procs[name], err = dll.FindProc(name)
		if err != nil {
			e.close()
			return nil, err
		}
	}
	if err := e.open(dir, path, pageSize); err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

//go:uintptrescapes
func (e *srumESE) code(op string, args ...uintptr) int32 {
	r, _, _ := e.procs[op].Call(args...)
	return int32(r)
}

func (e *srumESE) open(dir, path string, pageSize uint32) error {
	name := windows.StringToUTF16("Guardian-" + filepath.Base(dir))
	dirPath := windows.StringToUTF16(dir + string(filepath.Separator))
	tempPath := windows.StringToUTF16(filepath.Join(dir, "temp.edb"))
	dbPath := windows.StringToUTF16(path)
	off := windows.StringToUTF16("Off")
	call := func(op string, code int32) error {
		if code < 0 {
			return eseError{op, code}
		}
		return nil
	}
	if err := call("JetCreateInstanceW", e.code("JetCreateInstanceW", uintptr(unsafe.Pointer(&e.instance)), uintptr(unsafe.Pointer(&name[0])))); err != nil {
		return err
	}
	for _, param := range []struct {
		id, number uintptr
		text       []uint16
	}{{0, 0, dirPath}, {1, 0, tempPath}, {2, 0, dirPath}, {34, 0, off}, {64, uintptr(pageSize), nil}} {
		var text *uint16
		if len(param.text) > 0 {
			text = &param.text[0]
		}
		if err := call("JetSetSystemParameterW", e.code("JetSetSystemParameterW", uintptr(unsafe.Pointer(&e.instance)), 0, param.id, param.number, uintptr(unsafe.Pointer(text)))); err != nil {
			return err
		}
	}
	if err := call("JetInit", e.code("JetInit", uintptr(unsafe.Pointer(&e.instance)))); err != nil {
		return err
	}
	if err := call("JetBeginSessionW", e.code("JetBeginSessionW", e.instance, uintptr(unsafe.Pointer(&e.session)), 0, 0)); err != nil {
		return err
	}
	e.begun = true
	if err := call("JetAttachDatabaseW", e.code("JetAttachDatabaseW", e.session, uintptr(unsafe.Pointer(&dbPath[0])), 1)); err != nil {
		return err
	}
	if err := call("JetOpenDatabaseW", e.code("JetOpenDatabaseW", e.session, uintptr(unsafe.Pointer(&dbPath[0])), 0, uintptr(unsafe.Pointer(&e.database)), 1)); err != nil {
		return err
	}
	e.opened = true
	return nil
}

func (e *srumESE) close() {
	if e.opened {
		e.code("JetCloseDatabase", e.session, uintptr(e.database), 0)
	}
	if e.begun {
		e.code("JetEndSession", e.session, 0)
	}
	if e.instance != 0 {
		e.code("JetTerm", e.instance)
	}
	e.dll.Release()
}

func (e *srumESE) table(name string, fields []string, visit func(uintptr, []uint32) error) error {
	var table uintptr
	code := e.code("JetOpenTableA", e.session, uintptr(e.database), uintptr(unsafe.Pointer(&[]byte(name + "\x00")[0])),
		0, 0, 4, uintptr(unsafe.Pointer(&table)))
	if code < 0 {
		return eseError{"JetOpenTableA " + name, code}
	}
	defer e.code("JetCloseTable", e.session, table)
	ids := make([]uint32, len(fields))
	for i, field := range fields {
		var def [28]byte
		code = e.code("JetGetTableColumnInfoA", e.session, table, uintptr(unsafe.Pointer(&[]byte(field + "\x00")[0])),
			uintptr(unsafe.Pointer(&def[0])), uintptr(len(def)), 0)
		if code < 0 {
			return eseError{"JetGetTableColumnInfoA " + field, code}
		}
		ids[i] = winLE.Uint32(def[4:])
	}
	deadline := time.Now().Add(20 * time.Second)
	for i, move := 0, uintptr(0x80000000); ; i, move = i+1, 1 {
		code = e.code("JetMove", e.session, table, move, 0)
		if code == -1603 {
			return nil
		}
		if code < 0 {
			return eseError{"JetMove", code}
		}
		if i >= srumRowLimit || time.Now().After(deadline) {
			return errWinArtifactLimit
		}
		if err := visit(table, ids); err != nil {
			return err
		}
	}
}

func (e *srumESE) retrieve(table uintptr, id uint32, buf []byte) ([]byte, error) {
	var n uint32
	code := e.code("JetRetrieveColumn", e.session, table, uintptr(id), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), 0, 0)
	if code < 0 {
		return nil, eseError{"JetRetrieveColumn", code}
	}
	if n > uint32(len(buf)) {
		return nil, errWinArtifactLimit
	}
	return buf[:n], nil
}

func (e *srumESE) rows() ([]SRUMRow, error) {
	apps := map[uint32]string{}
	var idBuf, blobBuf [4]byte
	pathBuf := make([]byte, 8192)
	err := e.table("SruDbIdMapTable", []string{"IdIndex", "IdType", "IdBlob"}, func(table uintptr, cols []uint32) error {
		kind, err := e.retrieve(table, cols[1], blobBuf[:])
		if err != nil || len(kind) == 0 || kind[0] == 3 {
			return err // IdType 3 contains a user SID rather than an application path.
		}
		id, err := e.retrieve(table, cols[0], idBuf[:])
		if err != nil || len(id) != 4 {
			return err
		}
		path, err := e.retrieve(table, cols[2], pathBuf)
		if err == nil && len(path)%2 == 0 {
			apps[winLE.Uint32(id)] = winUTF16(path)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	var rows []SRUMRow
	var firstErr error
	for _, provider := range []struct {
		name    string
		columns []string
	}{
		{"{973F5D5C-1D90-4944-BE8E-24B94231A174}", []string{"AppId", "TimeStamp", "BytesSent", "BytesRecvd"}},
		{"{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", []string{"AppId", "TimeStamp"}},
	} {
		err := e.table(provider.name, provider.columns, func(table uintptr, cols []uint32) error {
			id, err := e.retrieve(table, cols[0], idBuf[:])
			if err != nil || len(id) != 4 {
				return err
			}
			app := apps[winLE.Uint32(id)]
			if app == "" {
				return nil
			}
			row := SRUMRow{AppPath: app}
			var value [8]byte
			for i, col := range cols[1:] {
				b, err := e.retrieve(table, col, value[:])
				if err != nil {
					return err
				}
				if len(b) != 8 {
					continue
				}
				v := winLE.Uint64(b)
				switch i {
				case 0:
					row.Timestamp = srumTimestamp(v)
				case 1:
					row.BytesSent = v
				case 2:
					row.BytesReceived = v
				}
			}
			rows = append(rows, row)
			return nil
		})
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return rows, firstErr
}

func srumTimestamp(bits uint64) string {
	days := math.Float64frombits(bits)
	if days > 25569 && days < 2958466 {
		return time.Unix(int64(math.Round((days-25569)*86400)), 0).Local().Format(winArtifactTimeFormat)
	}
	return ""
}
