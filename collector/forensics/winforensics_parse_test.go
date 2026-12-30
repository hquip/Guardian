package forensics

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"guardian/collector/shared"
	"guardian/model"
)

const winTestTime = 132537600000000000

func winTestUTF16(text string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(text)) {
		b = winLE.AppendUint16(b, c)
	}
	return b
}

func TestShimCache(t *testing.T) {
	path := winTestUTF16(`C:\Users\a\Downloads\example.exe`)
	for _, tc := range []struct {
		name, sig      string
		start, trailer int
	}{{"win10", "10ts", 48, 8}, {"win8", "00ts", 128, 22}, {"win81", "10ts", 128, 22}} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, tc.start+14+len(path)+tc.trailer)
			copy(data[tc.start:], tc.sig)
			winLE.PutUint32(data[tc.start+8:], uint32(len(path)+tc.trailer+2))
			winLE.PutUint16(data[tc.start+12:], uint16(len(path)))
			copy(data[tc.start+14:], path)
			stamp := tc.start + 14 + len(path)
			if tc.trailer == 22 {
				stamp += 10
			}
			winLE.PutUint64(data[stamp:], winTestTime)
			got := ParseShimCache(data)
			if len(got) != 1 || got[0].Name != "example.exe" || got[0].Time != shared.FiletimeToStr(data[stamp:]) {
				t.Fatalf("parsed %+v", got)
			}
			if got := ParseShimCache(data[:len(data)-1]); len(got) != 0 {
				t.Fatalf("parsed truncated cache: %+v", got)
			}
		})
	}
	for _, size := range []int{32, 48} {
		data := make([]byte, 128+size+len(path))
		winLE.PutUint32(data, 0xbadc0fee)
		winLE.PutUint32(data[4:], 1)
		winLE.PutUint16(data[128:], uint16(len(path)))
		winLE.PutUint16(data[130:], uint16(len(path)))
		ptr, stamp := 132, 136
		if size == 48 {
			ptr, stamp = 136, 144
		}
		winLE.PutUint32(data[ptr:], uint32(128+size))
		winLE.PutUint64(data[stamp:], winTestTime)
		copy(data[128+size:], path)
		if got := ParseShimCache(data); len(got) != 1 || got[0].Name != "example.exe" {
			t.Fatalf("win7 %d-byte entry parsed %+v", size, got)
		}
	}
	if got := ParseShimCache(nil); len(got) != 0 {
		t.Fatalf("parsed empty cache: %+v", got)
	}
}

func TestSRUM(t *testing.T) {
	head := make([]byte, 240)
	winLE.PutUint32(head[4:], 0xefcdab89)
	winLE.PutUint32(head[236:], 8192)
	if size, ok := InspectSRUMHeader(head); !ok || size != 8192 {
		t.Fatalf("size=%d ok=%v", size, ok)
	}
	if _, ok := InspectSRUMHeader(head[:239]); ok {
		t.Fatal("accepted incomplete header")
	}
	rows := []SRUMRow{
		{AppPath: `C:\Windows\System32\svchost.exe`, BytesSent: 1 << 30},
		{AppPath: `C:\Program Files\data.exe`, BytesSent: 100 << 20, BytesReceived: 25, Timestamp: "2026-01-01"},
		{AppPath: `C:\Temp\mimikatz.exe`},
		{},
	}
	got := ParseSRUMTextRows(rows)
	if len(got) != 2 || got[0].Name != "data.exe" || got[0].Time != rows[1].Timestamp ||
		!strings.Contains(got[0].Detail, "104857600") || !strings.Contains(got[0].Detail, "25") || got[1].RiskLevel != model.RiskMedium {
		t.Fatalf("parsed %+v", got)
	}
	if got := ParseSRUMTextRows(nil); len(got) != 0 {
		t.Fatalf("parsed empty SRUM: %+v", got)
	}
}

func TestPrefetch(t *testing.T) {
	for _, tc := range []struct {
		version    uint32
		run, count int
		metrics    uint32
	}{{17, 120, 144, 152}, {23, 128, 152, 240}, {26, 128, 208, 304}, {30, 128, 208, 304}, {30, 128, 200, 296}} {
		data := make([]byte, tc.metrics)
		winLE.PutUint32(data, tc.version)
		copy(data[4:], "SCCA")
		copy(data[16:], winTestUTF16("EXAMPLE.EXE"))
		winLE.PutUint32(data[84:], tc.metrics)
		winLE.PutUint64(data[tc.run:], winTestTime)
		winLE.PutUint32(data[tc.count:], 42)
		if tc.version >= 26 {
			winLE.PutUint64(data[tc.run+8:], winTestTime-36000000000)
		}
		info, ok := ParsePrefetch("EXAMPLE.EXE-ABCDEFGH.pf", data)
		if !ok || info.Executable != "EXAMPLE.EXE" || info.RunCount != 42 || len(info.LastRuns) == 0 || tc.version >= 26 && len(info.LastRuns) != 2 {
			t.Fatalf("Prefetch v%d: %+v ok=%v", tc.version, info, ok)
		}
		it := PrefetchToItem("", "mtime", data)
		if !strings.Contains(it.Detail, "42") || it.Time != info.LastRuns[0] {
			t.Fatalf("unexpected item: %+v", it)
		}
	}
	if info, ok := ParsePrefetch("", []byte("MAM\x04")); ok || !info.Compressed {
		t.Fatalf("MAM: %+v ok=%v", info, ok)
	}
	if _, ok := ParsePrefetch("", nil); ok {
		t.Fatal("accepted empty Prefetch")
	}
}

func winTestLNK() []byte {
	lnk := make([]byte, 76)
	copy(lnk, lnkSignature)
	winLE.PutUint32(lnk[20:], 0x01|0x02|0x04|0x08|0x10|0x20|0x40|0x80)
	winLE.PutUint64(lnk[44:], winTestTime)
	lnk = append(lnk, 2, 0, 0, 0) // TargetIDList with a terminal item, then LinkInfo.
	link := make([]byte, 28)
	winLE.PutUint32(link[4:], 28)
	winLE.PutUint32(link[8:], 1)
	winLE.PutUint32(link[16:], 28)
	link = append(link, []byte("C:\\Windows\\System32\\powershell.exe\x00")...)
	winLE.PutUint32(link[24:], uint32(len(link)))
	link = append(link, []byte("powershell.exe\x00")...)
	winLE.PutUint32(link, uint32(len(link)))
	lnk = append(lnk, link...)
	for _, s := range []string{"说明", `.\powershell.exe`, `C:\Work`, "-enc example", "icon"} {
		u := winTestUTF16(s)
		lnk = winLE.AppendUint16(lnk, uint16(len(u)/2))
		lnk = append(lnk, u...)
	}
	return lnk
}

func TestLNK(t *testing.T) {
	data := winTestLNK()
	lnk, ok := ParseLNK(data)
	if !ok || lnk.Target != `C:\Windows\System32\powershell.exe` || lnk.Description != "说明" ||
		lnk.RelativePath != `.\powershell.exe` || lnk.Arguments != "-enc example" || lnk.IconLocation != "icon" ||
		lnk.WorkingDir != `C:\Work` || lnk.Modified == "" {
		t.Fatalf("LNK %+v ok=%v", lnk, ok)
	}
	it := LNKToItem("test", "mtime", data)
	if it.RiskLevel != model.RiskMedium || !strings.Contains(it.Detail, lnk.Arguments) {
		t.Fatalf("item %+v", it)
	}
	ansi := make([]byte, 76)
	copy(ansi, lnkSignature)
	winLE.PutUint32(ansi[20:], 0x08)
	path := `\\server\share\hello.exe`
	ansi = append(winLE.AppendUint16(ansi, uint16(len(path))), path...)
	if it := LNKToItem("unc", "mtime", ansi); it.Name != path || it.RiskLevel != model.RiskLow {
		t.Fatalf("ANSI UNC item %+v", it)
	}
	if _, ok := ParseLNK(data[:len(data)-1]); ok {
		t.Fatal("accepted truncated string data")
	}
	if _, ok := ParseLNK(nil); ok {
		t.Fatal("accepted empty LNK")
	}
}

func TestJumpList(t *testing.T) {
	lnk := winTestLNK()
	custom := append([]byte("header"), lnk...)
	custom = winLE.AppendUint32(custom, 0xbabffbab)
	got := ParseJumpList("abc.customDestinations-ms", "cmd", "mtime", custom)
	if len(got) != 1 || got[0].RiskLevel != model.RiskMedium || !strings.Contains(got[0].Detail, "-enc example") {
		t.Fatalf("custom %+v", got)
	}
	// CFB sectors: FAT, directory, mini FAT, root mini stream.
	data := make([]byte, 5*512)
	copy(data, cfbSignature)
	winLE.PutUint16(data[26:], 3)
	winLE.PutUint16(data[28:], 0xfffe)
	winLE.PutUint16(data[30:], 9)
	winLE.PutUint16(data[32:], 6)
	winLE.PutUint32(data[44:], 1)
	winLE.PutUint32(data[48:], 1)
	winLE.PutUint32(data[56:], 4096)
	winLE.PutUint32(data[60:], 2)
	winLE.PutUint32(data[64:], 1)
	winLE.PutUint32(data[68:], cfbEnd)
	fat := data[512:1024]
	winLE.PutUint32(fat, 0xfffffffd)
	for i := 1; i <= 3; i++ {
		winLE.PutUint32(fat[i*4:], cfbEnd)
	}
	dir := data[1024:1536]
	dir[66], dir[128+66] = 5, 2
	winLE.PutUint32(dir[116:], 3)
	winLE.PutUint64(dir[120:], 512)
	winLE.PutUint64(dir[128+120:], uint64(len(lnk)))
	miniFAT, mini := data[1536:2048], data[2048:]
	// Put the chunks in a different order than their physical offsets.
	chain := []int{0, 3, 1, 5, 2, 6, 4, 7}
	chunks := (len(lnk) + 63) / 64
	for i := 0; i < chunks; i++ {
		copy(mini[chain[i]*64:(chain[i]+1)*64], lnk[i*64:])
		next := cfbEnd
		if i+1 < chunks {
			next = uint32(chain[i+1])
		}
		winLE.PutUint32(miniFAT[chain[i]*4:], next)
	}
	got = ParseJumpList("abc.automaticDestinations-ms", "cmd", "mtime", data)
	if len(got) != 1 || !strings.Contains(got[0].Name, "powershell.exe") || !strings.Contains(got[0].Detail, "-enc example") {
		t.Fatalf("automatic %+v", got)
	}
	if got := ParseJumpList("abc.automaticDestinations-ms", "", "", data[:511]); len(got) != 0 {
		t.Fatalf("parsed truncated CFB: %+v", got)
	}
	if got := ParseJumpList("empty.customDestinations-ms", "", "", nil); len(got) != 0 {
		t.Fatalf("parsed empty JumpList: %+v", got)
	}
}

func TestJumpListAppIDFallback(t *testing.T) {
	const filename = "example.customDestinations-ms"
	empty := winLE.AppendUint32(nil, 0xbabffbab)
	for _, app := range []string{"mstsc(RDP)", "powershell", "cmd", "notepad"} {
		wantRisk := model.RiskLow
		if app == "notepad" {
			wantRisk = model.RiskInfo
		}
		items := ParseJumpList(filename, app, "mtime", empty)
		if len(items) != 1 || items[0].Name != app || items[0].Time != "mtime" ||
			items[0].RiskLevel != wantRisk || !strings.Contains(items[0].Detail, filename) {
			t.Fatalf("%s fallback: %+v", app, items)
		}
	}
	if items := ParseJumpList(filename, "", "mtime", empty); len(items) != 0 {
		t.Fatalf("unexpected fallback for an unknown application: %+v", items)
	}
	if items, parsed := parseJumpList(filename, "cmd", "mtime", []byte("invalid")); parsed || len(items) != 1 {
		t.Fatalf("malformed list should still report app evidence without marking it parsed: %+v parsed=%v", items, parsed)
	}
}

func TestZoneIdentifier(t *testing.T) {
	data := "\ufeff[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://test.invalid/app.zip?x=1\r\nReferrerUrl=https://test.invalid/\r\n"
	it, ok := ParseZoneIdentifier(`C:\Files\app.zip`, data, "mtime")
	if !ok || it.Name != "app.zip" || it.RiskLevel != model.RiskMedium ||
		!strings.Contains(it.Detail, "HostUrl=https://test.invalid/app.zip?x=1") || !strings.Contains(it.Detail, "ReferrerUrl=") {
		t.Fatalf("item %+v ok=%v", it, ok)
	}
	for _, bad := range []string{"", "ZoneId=wat", "ZoneId=3 extra", "[Other]\nZoneId=3"} {
		if _, ok := ParseZoneIdentifier("", bad, ""); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
	if it, ok := ParseZoneIdentifier("x.txt", "ZoneId=2", ""); !ok || it.RiskLevel != model.RiskInfo {
		t.Fatalf("local zone item %+v ok=%v", it, ok)
	}
}

func TestUSN(t *testing.T) {
	text := "USN: 10\nFile name: setup.exe\nReason: 0x00000200: File delete\nTime stamp: 2026-01-01 00:00:00\n\nUSN: 11\nFile name: update.exe\nReason: RENAME_NEW_NAME\nTime stamp: 2026-01-01 01:00:00"
	for _, data := range []string{text, "USN,File name,Reason,Time stamp\n10,setup.exe,0x00000200,2026-01-01 00:00:00\n11,update.exe,RENAME_NEW_NAME,2026-01-01 01:00:00\n12,notes.txt,FILE_DELETE,2026-01-01 01:00:00"} {
		if got := ParseUSNJournalOutput(data); len(got) != 2 || got[0].Name != "setup.exe" || got[1].Time != "2026-01-01 01:00:00" {
			t.Fatalf("parsed %+v", got)
		}
	}
	if got := ParseUSNJournalOutput("File name: test.exe\nReason:\n"); len(got) != 0 {
		t.Fatalf("parsed incomplete text: %+v", got)
	}
	for _, v := range []uint16{2, 3} {
		recordLen, stamp, reason := 60, 32, 40
		if v == 3 {
			recordLen, stamp, reason = 76, 48, 56
		}
		name := winTestUTF16("update.exe")
		data := make([]byte, recordLen+len(name))
		winLE.PutUint32(data, uint32(len(data)))
		winLE.PutUint16(data[4:], v)
		winLE.PutUint64(data[stamp:], winTestTime)
		winLE.PutUint32(data[reason:], 0x2000)
		winLE.PutUint16(data[recordLen-4:], uint16(len(name)))
		winLE.PutUint16(data[recordLen-2:], uint16(recordLen))
		copy(data[recordLen:], name)
		got, count, ok := parseUSNRecords(data)
		if len(got) != 1 || got[0].Name != "update.exe" || got[0].Time == "" || count != 1 || !ok {
			t.Fatalf("binary USN v%d: %+v count=%d ok=%v", v, got, count, ok)
		}
		if _, _, ok := parseUSNRecords(data[:len(data)-1]); ok {
			t.Fatalf("accepted truncated USN v%d", v)
		}
	}
}

func TestUSNRenameRemovesExecutableExtension(t *testing.T) {
	text := "USN,File name,Reason,Time stamp\n20,sample.exe,RENAME_OLD_NAME,2026-01-01 01:00:00\n21,sample.tmp,RENAME_NEW_NAME,2026-01-01 01:00:00"
	if got := ParseUSNJournalOutput(text); len(got) != 1 || got[0].Name != "sample.exe" || got[0].RiskLevel != model.RiskLow {
		t.Fatalf("text USN rename: %+v", got)
	}

	record := func(filename string, reason uint32) []byte {
		name := winTestUTF16(filename)
		row := make([]byte, 60+len(name))
		winLE.PutUint32(row, uint32(len(row)))
		winLE.PutUint16(row[4:], 2)
		winLE.PutUint32(row[40:], reason)
		winLE.PutUint16(row[56:], uint16(len(name)))
		winLE.PutUint16(row[58:], 60)
		copy(row[60:], name)
		return row
	}
	data := append(record("sample.exe", 0x1000), record("sample.tmp", 0x2000)...)
	if got, count, valid := parseUSNRecords(data); !valid || count != 2 || len(got) != 1 || got[0].Name != "sample.exe" {
		t.Fatalf("binary USN rename: %+v count=%d valid=%v", got, count, valid)
	}
}

func TestUSNRecentStart(t *testing.T) {
	const first = 6000
	for _, next := range []uint64{0, first, first + winUSNRecentSpan} {
		if got := recentUSNStart(first, next); got != first {
			t.Fatalf("short journal ending at %d: start = %d, want %d", next, got, first)
		}
	}
	const next = 64<<20 + 1
	start := recentUSNStart(first, next)
	if start <= first || start >= next || next-start > winUSNRecentSpan || start%4096 != 0 {
		t.Fatalf("long journal ending at %d: start = %d, want an aligned offset within the recent read budget", next, start)
	}
}

func testMFTRecord(name string, flags uint16) ([]byte, int) {
	record := make([]byte, 1024)
	copy(record, "FILE")
	winLE.PutUint16(record[20:], 56)
	winLE.PutUint16(record[22:], flags)
	pos := 56
	add := func(kind uint32, value []byte) {
		attr := record[pos:]
		size := (24 + len(value) + 7) &^ 7
		winLE.PutUint32(attr, kind)
		winLE.PutUint32(attr[4:], uint32(size))
		winLE.PutUint32(attr[16:], uint32(len(value)))
		winLE.PutUint16(attr[20:], 24)
		copy(attr[24:], value)
		pos += size
	}
	si := make([]byte, 48)
	winLE.PutUint64(si, winTestTime)
	winLE.PutUint64(si[8:], winTestTime+1)
	add(0x10, si)
	fn := make([]byte, 66)
	winLE.PutUint64(fn[8:], winTestTime+72000000000)
	winLE.PutUint64(fn[16:], winTestTime+72000000001)
	fn[64], fn[65] = byte(len(name)), 1
	add(0x30, append(fn, winTestUTF16(name)...))
	winLE.PutUint32(record[pos:], 0xffffffff)
	winLE.PutUint32(record[24:], uint32(pos+4))
	return record, pos
}

func TestMFT(t *testing.T) {
	const name = "sample.exe"
	record, pos := testMFTRecord(name, 1)
	info, ok := ParseMFTRecord(record)
	if !ok || !info.InUse || info.IsDir || info.Filename != name || info.FNCreated.Sub(info.SICreated) != 2*time.Hour || info.SIModified.IsZero() || info.FNModified.IsZero() {
		t.Fatalf("record %+v ok=%v", info, ok)
	}
	if it, ok := DetectMFTTimestomp(info); !ok || it.RiskLevel != model.RiskLow {
		t.Fatalf("timestomp %+v ok=%v", it, ok)
	}
	info.FNCreated = info.SICreated.Add(time.Hour)
	if it, ok := DetectMFTTimestomp(info); ok {
		t.Fatalf("flagged at threshold: %+v", it)
	}
	if _, ok := ParseMFTRecord(record[:pos]); ok {
		t.Fatal("accepted truncated NTFS record")
	}
	if _, ok := ParseMFTRecord(bytes.Repeat([]byte{0}, 1024)); ok {
		t.Fatal("accepted empty NTFS record")
	}
}

func TestMFTVolumeFindingEnrichment(t *testing.T) {
	const path = `C:\Windows\Temp\sample.exe`
	const sequence = 3
	scan := mftVolumeScan{scanned: 42}
	record, _ := testMFTRecord("sample.exe", 1)
	info, ok := ParseMFTRecord(record)
	if !ok || scan.enrichFinding(sequence<<48|42, path) {
		t.Fatal("empty volume findings should not match a sampled path")
	}
	scan.addFinding(info, sequence)
	if len(scan.items) != 1 {
		t.Fatalf("expected one volume finding before enrichment: %+v", scan.items)
	}
	original := scan.items[0].Detail
	if scan.enrichFinding((sequence+1)<<48|42, path) {
		t.Fatal("a newer occupant of the same MFT slot must not enrich an older finding")
	}
	if scan.enrichFinding(sequence<<48|42, `C:\Windows\Temp\alias.exe`) || scan.items[0].Detail != original {
		t.Fatal("a hard link with a different basename must not enrich the finding")
	}
	const matchingPath = `C:\Windows\Temp\SAMPLE.EXE`
	if !scan.enrichFinding(sequence<<48|42, matchingPath) || len(scan.items) != 1 ||
		scan.items[0].Name != "sample.exe" || scan.items[0].Detail != matchingPath+"；"+original {
		t.Fatalf("expected one finding with the full path and original evidence: %+v", scan.items)
	}
	info.InUse = false
	scan.scanned++
	scan.addFinding(info, sequence)
	if scan.enrichFinding(sequence<<48|43, path) || len(scan.items) != 2 {
		t.Fatalf("deleted record must not be associated with a live file path: %+v", scan.items)
	}
}

func TestMFTDeletedRecords(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint16
		risk  model.RiskLevel
	}{
		{"sample.exe", 0, model.RiskLow},
		{"collect.ps1", 0, model.RiskLow},
		{"mimikatz", 0, model.RiskMedium},
		{"notes.txt", 0, ""},
		{"sample.exe", 2, ""},
		{"sample.exe", 1, model.RiskLow},
	} {
		record, _ := testMFTRecord(tc.name, tc.flags)
		winLE.PutUint16(record[4:], 48)
		winLE.PutUint16(record[6:], 3)
		for _, offset := range []int{48, 510, 1022} {
			winLE.PutUint16(record[offset:], 0xcafe)
		}
		info, ok := parseMFTRecord(record, true)
		if !ok || info.InUse != (tc.flags&1 != 0) || info.IsDir != (tc.flags&2 != 0) {
			t.Fatalf("%s flags %d: parsed %+v ok=%v", tc.name, tc.flags, info, ok)
		}
		if item, ok := mftRecordFinding(info); ok != (tc.risk != "") || ok && (item.RiskLevel != tc.risk || !info.InUse && item.Time != "") {
			t.Fatalf("%s flags %d: got %+v ok=%v, want %s", tc.name, tc.flags, item, ok, tc.risk)
		}
		record[510] ^= 1
		if _, ok := parseMFTRecord(record, true); ok {
			t.Fatalf("%s: parsed raw record with a mismatched sector trailer", tc.name)
		}
	}
}

func TestMFTDataRuns(t *testing.T) {
	record := make([]byte, 1024)
	copy(record, "FILE")
	winLE.PutUint16(record[20:], 56)
	winLE.PutUint32(record[24:], 56+80+4)
	attr := record[56:]
	winLE.PutUint32(attr, 0x80)
	winLE.PutUint32(attr[4:], 80)
	attr[8] = 1
	winLE.PutUint16(attr[32:], 64)
	winLE.PutUint32(attr[80:], 0xffffffff)
	mapping := []byte{0x11, 3, 20, 0x11, 2, 0xf6, 0}
	copy(attr[64:], mapping)
	if got := mftDataRuns(record, 40); len(got) != 2 || got[0] != (mftRun{20, 3}) || got[1] != (mftRun{10, 2}) {
		t.Fatalf("got %+v, want two noncontiguous data runs", got)
	}
	if got := mftDataRuns(record, 22); len(got) != 0 {
		t.Fatalf("accepted out-of-volume mapping: %+v", got)
	}
	if got := parseMFTRuns(mapping[:len(mapping)-1], 40); len(got) != 0 {
		t.Fatalf("accepted truncated mapping: %+v", got)
	}
}
