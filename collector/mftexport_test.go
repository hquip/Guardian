package collector

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// testNTFSAttr 生成常驻属性。
func testNTFSAttr(kind uint32, name string, value []byte) []byte {
	start := (24 + 2*len(name) + 7) &^ 7
	attr := make([]byte, (start+len(value)+7)&^7)
	winLE.PutUint32(attr, kind)
	winLE.PutUint32(attr[4:], uint32(len(attr)))
	attr[9] = byte(len(name))
	winLE.PutUint16(attr[10:], 24)
	copy(attr[24:], winTestUTF16(name))
	winLE.PutUint32(attr[16:], uint32(len(value)))
	winLE.PutUint16(attr[20:], uint16(start))
	copy(attr[start:], value)
	return attr
}

func testNTFSData(startVCN uint64, size int, runs ...byte) []byte {
	attr := make([]byte, (64+len(runs)+1+7)&^7)
	winLE.PutUint32(attr, 0x80)
	winLE.PutUint32(attr[4:], uint32(len(attr)))
	attr[8] = 1
	winLE.PutUint64(attr[16:], startVCN)
	winLE.PutUint16(attr[32:], 64)
	winLE.PutUint64(attr[48:], uint64(size))
	copy(attr[64:], runs)
	return attr
}

func testNTFSName(parent uint64, parentSeq uint16, namespace byte, name string) []byte {
	v := make([]byte, 66)
	winLE.PutUint64(v, parent|uint64(parentSeq)<<48)
	winLE.PutUint64(v[8:], winTestTime)
	v[64], v[65] = byte(len(name)), namespace
	return testNTFSAttr(0x30, "", append(v, winTestUTF16(name)...))
}

// testNTFSRecord 生成带更新序列数组的 1024 字节记录，与磁盘上的格式一致。
func testNTFSRecord(sequence, flags uint16, base uint64, attrs ...[]byte) []byte {
	r := make([]byte, 1024)
	copy(r, "FILE")
	winLE.PutUint16(r[4:], 48)
	winLE.PutUint16(r[6:], 3)
	winLE.PutUint16(r[16:], sequence)
	winLE.PutUint16(r[20:], 56)
	winLE.PutUint16(r[22:], flags)
	winLE.PutUint32(r[28:], 1024)
	winLE.PutUint64(r[32:], base)
	pos := 56
	for _, a := range attrs {
		pos += copy(r[pos:], a)
	}
	winLE.PutUint32(r[pos:], 0xffffffff)
	winLE.PutUint32(r[24:], uint32(pos+8))
	winLE.PutUint16(r[48:], 0x0101)
	for i := 1; i < 3; i++ {
		end := i*512 - 2
		copy(r[48+2*i:], r[end:end+2])
		winLE.PutUint16(r[end:], 0x0101)
	}
	return r
}

// testNTFSVolume 构造一个 $MFT 分成两段、第二段只能经属性列表定位的卷。
func testNTFSVolume(t *testing.T) (volume, mft []byte) {
	t.Helper()
	const cluster = 4096
	volume = make([]byte, 64*cluster)
	copy(volume[3:], "NTFS    ")
	winLE.PutUint16(volume[11:], 512)
	volume[13] = 8
	winLE.PutUint64(volume[40:], 64*8)
	winLE.PutUint64(volume[48:], 4)
	volume[64] = 0xf6 // 2^10 字节记录

	mft = make([]byte, 16*1024)
	put := func(index int, r []byte) { copy(mft[index*1024:], r) }
	listEntry := func(kind uint32, vcn, ref uint64) []byte {
		e := make([]byte, 32)
		winLE.PutUint32(e, kind)
		winLE.PutUint16(e[4:], 32)
		winLE.PutUint64(e[8:], vcn)
		winLE.PutUint64(e[16:], ref)
		return e
	}
	list := append(listEntry(0x80, 0, 0), listEntry(0x80, 2, 1|1<<48)...)
	// 前两簇在 LCN 4，后两簇在 LCN 20。
	put(0, testNTFSRecord(1, 1, 0,
		testNTFSAttr(0x20, "", list),
		testNTFSName(5, 5, 3, "$MFT"),
		testNTFSData(0, len(mft), 0x11, 2, 4)))
	put(1, testNTFSRecord(1, 1, 1<<48, testNTFSData(2, 0, 0x11, 2, 20)))
	put(5, testNTFSRecord(5, 3, 0, testNTFSName(5, 5, 3, ".")))
	si := make([]byte, 48)
	winLE.PutUint64(si, winTestTime)
	winLE.PutUint32(si[32:], 0x20)
	// 目录排在第二段，引用它的文件排在第一段。
	put(9, testNTFSRecord(2, 3, 0, testNTFSName(5, 5, 1, "tmp")))
	put(2, testNTFSRecord(1, 1, 0, testNTFSAttr(0x10, "", si),
		testNTFSName(9, 2, 2, "PAYLOA~1.EXE"), testNTFSName(9, 2, 1, "payload.exe"), testNTFSName(5, 5, 0, "link.exe"),
		testNTFSAttr(0x80, "", []byte("MZ")), testNTFSAttr(0x80, "Zone.Identifier", []byte("x"))))
	// 删除后序号加一；父目录同样已删除。
	put(10, testNTFSRecord(4, 2, 0, testNTFSName(5, 5, 1, "gone")))
	put(11, testNTFSRecord(2, 0, 0, testNTFSName(10, 3, 1, "=old.ps1")))
	put(12, testNTFSRecord(1, 0, 0, testNTFSName(9, 7, 1, "orphan.dll")))
	// 名称在扩展记录里。
	put(13, testNTFSRecord(1, 1, 0))
	put(14, testNTFSRecord(1, 1, 13|1<<48, testNTFSName(9, 2, 1, "extended.sys")))
	broken := testNTFSRecord(1, 1, 0, testNTFSName(5, 5, 1, "torn"))
	broken[510] ^= 0xff
	put(15, broken)
	copy(volume[4*cluster:], mft[:2*cluster])
	copy(volume[20*cluster:], mft[2*cluster:])
	return volume, mft
}

func readTestInventory(t *testing.T, path string) map[string]map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]map[string]string)
	for _, row := range rows[1:] {
		m := make(map[string]string)
		for i, column := range rows[0] {
			m[column] = row[i]
		}
		out[m["record"]] = m
	}
	return out
}

func TestMFTExportAndInventory(t *testing.T) {
	volume, mft := testNTFSVolume(t)
	dir := t.TempDir()
	image, raw := filepath.Join(dir, "vol.img"), filepath.Join(dir, "mft.bin")
	if err := os.WriteFile(image, volume, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ExportMFT(image, raw)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(raw)
	if !bytes.Equal(got, mft) || result.Bytes != int64(len(mft)) || result.Fragments != 2 || len(result.SHA256) != 64 {
		t.Fatalf("export = %+v, %d bytes", result, len(got))
	}
	if _, err := ExportMFT(image, raw); err == nil {
		t.Fatal("existing evidence file was overwritten")
	}
	for name, source := range map[string]string{"volume": image, "raw": raw} {
		out := filepath.Join(dir, name+".csv")
		summary, err := ExportMFTInventory(source, out)
		if err != nil {
			t.Fatal(err)
		}
		want := MFTInventoryResult{Slots: 16, InUse: 5, Free: 3, Extension: 2, Empty: 5, Corrupt: 1, Orphaned: 1}
		if summary != want {
			t.Fatalf("%s summary = %+v; want %+v", name, summary, want)
		}
		rows := readTestInventory(t, out)
		for record, want := range map[string]map[string]string{
			"2": {"path": `\tmp\payload.exe`, "other_paths": `\link.exe`, "data_streams": "Zone.Identifier", "size": "2",
				"in_use": "true", "file_attributes": "0x00000020", "si_created_utc": mftTime(winTestTime), "fn_created_utc": mftTime(winTestTime)},
			"11": {"name": "'=old.ps1", "path": `\gone\=old.ps1`, "in_use": "false"},
			"12": {"path": `$Orphan\orphan.dll`},
			"13": {"path": `\tmp\extended.sys`},
			"14": {"base_record": "13"},
			"15": {"status": "corrupt"},
		} {
			for column, value := range want {
				if rows[record][column] != value {
					t.Errorf("%s record %s %s = %q; want %q", name, record, column, rows[record][column], value)
				}
			}
		}
		if len(rows) != 16-summary.Empty {
			t.Errorf("%s rows = %d", name, len(rows))
		}
	}
}

func TestMFTInventoryRejectsPartialRaw(t *testing.T) {
	_, mft := testNTFSVolume(t)
	dir := t.TempDir()
	damaged := bytes.Clone(mft)
	damaged[510] ^= 0xff
	for name, data := range map[string][]byte{"short": mft[:8*1024], "bad-record-0": damaged} {
		source, out := filepath.Join(dir, name), filepath.Join(dir, name+".csv")
		if err := os.WriteFile(source, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ExportMFTInventory(source, out); err == nil {
			t.Errorf("%s: inventory succeeded", name)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%s: inventory written", name)
		}
	}
}

func TestMFTExportKeepsRecord0Snapshot(t *testing.T) {
	volume, mft := testNTFSVolume(t)
	stream, err := openMFTStream(bytes.NewReader(volume))
	if err != nil {
		t.Fatal(err)
	}
	// 定位之后表增长，卷上的记录 0 被改写。
	at := bytes.Index(volume, mft[:1024])
	grown := bytes.Clone(mft[:1024])
	grown[100] ^= 0xff
	copy(volume[at:], grown)
	var out bytes.Buffer
	if _, err := stream.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), mft) {
		t.Fatal("export does not match the table as located")
	}
}

func TestMFTExportRejectsIncompleteMapping(t *testing.T) {
	volume, _ := testNTFSVolume(t)
	dir := t.TempDir()
	for name, damage := range map[string]func([]byte){
		"not ntfs":      func(v []byte) { v[3] = 'X' },
		"lost extent":   func(v []byte) { v[4*4096+1024] = 'X' },
		"truncated":     nil,
		"bad record 0":  func(v []byte) { v[4*4096] = 'X' },
		"bad boot size": func(v []byte) { v[13] = 3 },
	} {
		data := bytes.Clone(volume)
		if damage == nil {
			data = data[:20*4096]
		} else {
			damage(data)
		}
		image := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		if err := os.WriteFile(image, data, 0o600); err != nil {
			t.Fatal(err)
		}
		out := image + ".mft"
		if _, err := ExportMFT(image, out); err == nil {
			t.Errorf("%s: export succeeded", name)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%s: incomplete export left under the final name", name)
		}
	}
}

func TestMFTExportRejectsMislocatedRecord0(t *testing.T) {
	volume, _ := testNTFSVolume(t)
	const cluster = 4096
	copy(volume[8*cluster:], volume[4*cluster:6*cluster])
	winLE.PutUint64(volume[48:], 8)
	if _, err := openMFTStream(bytes.NewReader(volume)); err == nil || !strings.Contains(err.Error(), "起始簇不一致") {
		t.Fatalf("expected an MFT starting cluster mismatch, got %v", err)
	}
	dir := t.TempDir()
	image, out := filepath.Join(dir, "volume.img"), filepath.Join(dir, "mft.bin")
	if err := os.WriteFile(image, volume, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportMFT(image, out); err == nil {
		t.Fatal("export succeeded despite the starting cluster mismatch")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("incomplete export left under the final name: %v", err)
	}
}

func TestMFTInventoryFormulaCells(t *testing.T) {
	for in, want := range map[string]string{
		"=cmd|' /c calc'!A1": "'=cmd|' /c calc'!A1", "+1": "'+1", "-1": "'-1", "@SUM(A1)": "'@SUM(A1)",
		"\tx": "'\tx", "\rx": "'\rx", "a=b": "a=b", "": "",
	} {
		if got := csvText(in); got != want {
			t.Errorf("csvText(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestMFTCreateNewKeepsEarlierPartials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out")
	for _, content := range []string{"first", "second"} {
		err := createNew(path, func(w io.Writer) error {
			_, _ = io.WriteString(w, content)
			return errors.New("boom")
		})
		if err == nil {
			t.Fatal("no error")
		}
	}
	for name, want := range map[string]string{path + ".partial": "first", path + ".partial.1": "second"} {
		if got, err := os.ReadFile(name); err != nil || string(got) != want {
			t.Errorf("%s = %q %v; want %q", name, got, err, want)
		}
	}
}

// 用 ntfs-3g 制作的真实卷对照 ntfscat 的独立实现。
func TestMFTExportRealNTFSImage(t *testing.T) {
	for _, tool := range []string{"mkntfs", "ntfscp", "ntfscat"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("ntfs-3g tools not installed")
		}
	}
	dir := t.TempDir()
	image, source := filepath.Join(dir, "vol.img"), filepath.Join(dir, "source")
	if err := os.WriteFile(source, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(image, make([]byte, 16<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) []byte {
		out, err := exec.Command(name, args...).Output()
		if err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
		return out
	}
	run("mkntfs", "-F", "-q", "-c", "4096", image)
	const files = 200
	for i := range files {
		run("ntfscp", "-q", image, source, "file-"+strconv.Itoa(i)+".exe")
	}
	raw, out := filepath.Join(dir, "mft.bin"), filepath.Join(dir, "mft.csv")
	if _, err := ExportMFT(image, raw); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(raw)
	// ntfscat 输出的是还原过更新序列的记录，原始导出则保留磁盘上的字节。
	want := run("ntfscat", "-i", "0", "-a", "0x80", image)
	if len(got) != len(want) {
		t.Fatalf("exported %d bytes; ntfscat read %d", len(got), len(want))
	}
	for off := 0; off < len(got); off += 1024 {
		record := got[off : off+1024]
		if restored, _, _ := prepareMFTRecord(record, true); restored != nil {
			record = restored
		}
		if !bytes.Equal(record, want[off:off+1024]) {
			t.Fatalf("record %d differs from ntfscat", off/1024)
		}
	}
	summary, err := ExportMFTInventory(raw, out)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, row := range readTestInventory(t, out) {
		if strings.HasPrefix(row["path"], `\file-`) && row["size"] == "7" {
			found++
		}
	}
	if found != files || summary.Corrupt != 0 || summary.Orphaned != 0 {
		t.Fatalf("found %d of %d files; summary %+v", found, files, summary)
	}
	volume, err := os.ReadFile(image)
	if err != nil {
		t.Fatal(err)
	}
	// An intact record 0 at $MFTMirr must not make a bad boot-sector pointer valid.
	winLE.PutUint64(volume[48:], winLE.Uint64(volume[56:]))
	if _, err := openMFTStream(bytes.NewReader(volume)); err == nil || !strings.Contains(err.Error(), "起始簇不一致") {
		t.Fatalf("expected a mismatch when the boot sector points to $MFTMirr, got %v", err)
	}
}
