package offline

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"guardian/model"
)

const (
	sysmonTestChannel     = "Microsoft-Windows-Sysmon/Operational"
	powershellTestChannel = "Microsoft-Windows-PowerShell/Operational"
)

type fixtureBinXML struct {
	b          []byte
	base       int
	names      map[string]int
	dependency bool
}

func (f *fixtureBinXML) name(s string) {
	if off, ok := f.names[s]; ok {
		f.b = binary.LittleEndian.AppendUint32(f.b, uint32(off))
		return
	}
	off := f.base + len(f.b) + 4
	if f.names != nil {
		f.names[s] = off
	}
	f.b = binary.LittleEndian.AppendUint32(f.b, uint32(off))
	f.b = append(f.b, 0, 0, 0, 0, 0, 0)
	f.utf16(s)
	f.b = append(f.b, 0, 0)
}

func (f *fixtureBinXML) utf16(s string) {
	chars := utf16.Encode([]rune(s))
	f.b = binary.LittleEndian.AppendUint16(f.b, uint16(len(chars)))
	for _, ch := range chars {
		f.b = binary.LittleEndian.AppendUint16(f.b, ch)
	}
}

func (f *fixtureBinXML) text(s string) {
	f.b = append(f.b, 5, 1)
	f.utf16(s)
}

func (f *fixtureBinXML) elem(name, attrName, attr string, children func()) {
	token := byte(1)
	if attrName != "" {
		token = 0x41
	}
	f.b = append(f.b, token)
	if f.dependency {
		f.b = append(f.b, 0xff, 0xff)
	}
	size := len(f.b)
	f.b = append(f.b, 0, 0, 0, 0)
	f.name(name)
	if attrName != "" {
		pos := len(f.b)
		f.b = append(f.b, 0, 0, 0, 0, 6)
		f.name(attrName)
		f.text(attr)
		binary.LittleEndian.PutUint32(f.b[pos:], uint32(len(f.b)-pos-4))
	}
	if children == nil {
		f.b = append(f.b, 3)
	} else {
		f.b = append(f.b, 2)
		children()
		f.b = append(f.b, 4)
	}
	binary.LittleEndian.PutUint32(f.b[size:], uint32(len(f.b)-size-4))
}

func (f *fixtureBinXML) leaf(name, value string) {
	f.elem(name, "", "", func() { f.text(value) })
}

type fixtureEvent struct {
	id                int
	channel, computer string
	fields            [][2]string
}

func (e fixtureEvent) record(f *fixtureBinXML) {
	f.b = append(f.b, 0x0f, 1, 1, 0)
	f.elem("Event", "", "", func() {
		f.elem("System", "", "", func() {
			f.elem("Provider", "Name", "FixtureProvider", nil)
			f.leaf("EventID", fmt.Sprint(e.id))
			f.leaf("Level", "3")
			f.leaf("Channel", e.channel)
			f.leaf("Computer", e.computer)
		})
		f.elem("EventData", "", "", func() {
			for _, field := range e.fields {
				f.elem("Data", "Name", field[0], func() { f.text(field[1]) })
			}
		})
	})
	f.b = append(f.b, 0)
}

func fixtureFile(stamp time.Time, records ...func(*fixtureBinXML)) []byte {
	data := make([]byte, evtxFileHeader)
	copy(data, "ElfFile\x00")
	binary.LittleEndian.PutUint64(data[24:], uint64(len(records)+1))
	binary.LittleEndian.PutUint32(data[32:], 128)
	binary.LittleEndian.PutUint16(data[36:], 1)
	binary.LittleEndian.PutUint16(data[38:], 3)
	binary.LittleEndian.PutUint16(data[40:], evtxFileHeader)
	if len(records) == 0 {
		binary.LittleEndian.PutUint32(data[124:], crc32.ChecksumIEEE(data[:120]))
		return data
	}
	binary.LittleEndian.PutUint16(data[42:], 1)
	binary.LittleEndian.PutUint32(data[124:], crc32.ChecksumIEEE(data[:120]))
	chunk := make([]byte, evtxChunkSize)
	copy(chunk, "ElfChnk\x00")
	binary.LittleEndian.PutUint64(chunk[8:], 1)
	binary.LittleEndian.PutUint64(chunk[16:], uint64(len(records)))
	binary.LittleEndian.PutUint64(chunk[24:], 1)
	binary.LittleEndian.PutUint64(chunk[32:], uint64(len(records)))
	binary.LittleEndian.PutUint32(chunk[40:], 128)
	names := map[string]int{}
	start := evtxChunkHeader
	for i, record := range records {
		f := fixtureBinXML{base: start + 24, names: names, dependency: true}
		record(&f)
		size := (24 + len(f.b) + 4 + 7) &^ 7
		binary.LittleEndian.PutUint32(chunk[44:], uint32(start))
		binary.LittleEndian.PutUint32(chunk[start:], 0x2a2a)
		binary.LittleEndian.PutUint32(chunk[start+4:], uint32(size))
		binary.LittleEndian.PutUint64(chunk[start+8:], uint64(i+1))
		binary.LittleEndian.PutUint64(chunk[start+16:], filetimeTicks(stamp))
		copy(chunk[start+24:], f.b)
		for pad := start + 24 + len(f.b); pad < start+size-4; pad++ {
			chunk[pad] = 0xaa
		}
		binary.LittleEndian.PutUint32(chunk[start+size-4:], uint32(size))
		start += size
	}
	binary.LittleEndian.PutUint32(chunk[48:], uint32(start))
	binary.LittleEndian.PutUint32(chunk[52:], crc32.ChecksumIEEE(chunk[evtxChunkHeader:start]))
	crc := crc32.Update(crc32.ChecksumIEEE(chunk[:120]), crc32.IEEETable, chunk[128:evtxChunkHeader])
	binary.LittleEndian.PutUint32(chunk[124:], crc)
	return append(data, chunk...)
}

func filetimeTicks(t time.Time) uint64 {
	return uint64(t.Unix()+11_644_473_600)*10_000_000 + uint64(t.Nanosecond()/100)
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzeEVTXCleanAndEmpty(t *testing.T) {
	for _, tc := range []struct {
		name   string
		events []func(*fixtureBinXML)
	}{
		{"benign", []func(*fixtureBinXML){
			(fixtureEvent{4688, "Security", "HOST", [][2]string{{"CommandLine", "notepad.exe"}}}).record,
			(fixtureEvent{1102, "Application", "HOST", nil}).record, // same ID, unrelated channel
			(fixtureEvent{1, sysmonTestChannel, "HOST", [][2]string{{"Image", `C:\Windows\System32\notepad.exe`}}}).record,
		}},
		{"empty", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sample.evtx")
			writeFixture(t, path, fixtureFile(time.Now(), tc.events...))
			items, sources := AnalyzeEVTX(path, 0)
			if len(items) != 0 || len(sources) != 1 || sources[0].Status != model.SourceRead || sources[0].Count != len(tc.events) {
				t.Fatalf("items=%+v sources=%+v", items, sources)
			}
		})
	}
}

func TestAnalyzeEVTXFindings(t *testing.T) {
	now := time.Now()
	cases := []struct {
		event  fixtureEvent
		score  int
		reason string
	}{
		{fixtureEvent{4688, "Security", "HOST", [][2]string{{"CommandLine", "mimikatz.exe"}}}, 90, "T1003"},
		{fixtureEvent{1102, "Security", "HOST", nil}, 90, "反取证"},
		{fixtureEvent{104, "System", "HOST", [][2]string{{"Channel", "Security"}}}, 80, "反取证"},
		{fixtureEvent{7045, "System", "HOST", [][2]string{{"ServiceName", "UnknownSvc"}}}, 55, "7045"},
		{fixtureEvent{4697, "Security", "HOST", [][2]string{{"ServiceName", "UnknownSvc"}}}, 55, "4697"},
		{fixtureEvent{4104, powershellTestChannel, "HOST", [][2]string{{"ScriptBlockText", "Invoke-Mimikatz"}}}, 190, "T1003"},
		{fixtureEvent{4624, "Security", "HOST", [][2]string{{"LogonType", "10"}, {"TargetUserName", "operator"}}}, 55, "T1021.001"},
		{fixtureEvent{4648, "Security", "HOST", [][2]string{{"TargetServerName", "other-host"}}}, 60, "T1021"},
		{fixtureEvent{4720, "Security", "HOST", nil}, 60, "4720"},
		{fixtureEvent{4728, "Security", "HOST", [][2]string{{"TargetSid", "S-1-5-21-123-512"}}}, 60, "4728"},
		{fixtureEvent{4732, "Security", "HOST", [][2]string{{"TargetSid", "S-1-5-32-544"}}}, 70, "T1098"},
		{fixtureEvent{4756, "Security", "HOST", [][2]string{{"TargetUserName", "Enterprise Admins"}}}, 60, "4756"},
		{fixtureEvent{1, sysmonTestChannel, "HOST", [][2]string{{"Image", `C:\fixture\mimikatz.exe`}}}, 75, "可疑"},
		{fixtureEvent{10, sysmonTestChannel, "HOST", [][2]string{{"TargetImage", `C:\Windows\System32\lsass.exe`}}}, 65, "LSASS"},
		{fixtureEvent{4698, "Security", "HOST", [][2]string{{"TaskName", "UnknownTask"}}}, 50, "4698"},
		{fixtureEvent{4662, "Security", "HOST", [][2]string{{"SubjectUserName", "operator"}, {"Properties", "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"}}}, 90, "T1003.006"},
		{fixtureEvent{4769, "Security", "HOST", [][2]string{{"TicketEncryptionType", "0x17"}, {"Status", "0x0"}}}, 60, "RC4"},
		{fixtureEvent{5140, "Security", "HOST", [][2]string{{"ShareName", `\\*\ADMIN$`}}}, 40, "T1021.002"},
		{fixtureEvent{5145, "Security", "HOST", [][2]string{{"ShareName", `\\*\C$`}, {"RelativeTargetName", "unknown.exe"}}}, 60, "T1021.002"},
	}
	records := []func(*fixtureBinXML){}
	for _, tc := range cases {
		records = append(records, tc.event.record)
	}
	burst := fixtureEvent{4625, "Security", "HOST", [][2]string{{"IpAddress", "192.0.2.5"}, {"TargetUserName", "fixture-user"}}}
	for range 20 {
		records = append(records, burst.record)
	}
	records = append(records, (fixtureEvent{4648, "Security", "HOST", [][2]string{{"TargetServerName", "host"}}}).record)
	path := filepath.Join(t.TempDir(), "mixed.evtx")
	writeFixture(t, path, fixtureFile(now, records...))
	items, sources := AnalyzeEVTX(path, 1)
	if len(sources) != 1 || sources[0].Status != model.SourceRead || sources[0].Count != len(records) {
		t.Fatalf("sources=%+v", sources)
	}
	for _, tc := range cases {
		if !slices.ContainsFunc(items, func(item model.EventLogItem) bool {
			return item.EventID == tc.event.id && item.RiskScore == tc.score && strings.Contains(strings.Join(item.RiskReasons, " "), tc.reason)
		}) {
			t.Errorf("missing event %d with score %d and reason %q", tc.event.id, tc.score, tc.reason)
		}
	}
	if !slices.ContainsFunc(items, func(item model.EventLogItem) bool {
		return item.EventID == 4625 && item.RiskLevel == model.RiskHigh && strings.Contains(item.Detail, "192.0.2.5")
	}) {
		t.Error("missing high-risk login failure burst")
	}
	explicit := 0
	for _, item := range items {
		if item.EventID == 4648 {
			explicit++
		}
	}
	if explicit != 1 {
		t.Errorf("expected one remote explicit credential event, got %d", explicit)
	}
}

func TestAnalyzeEVTXCompleteScriptWithTrailingWhitespace(t *testing.T) {
	event := fixtureEvent{4104, powershellTestChannel, "HOST", [][2]string{{"ScriptBlockText", "Invoke-Mimikatz \r\n"}}}
	filename := filepath.Join(t.TempDir(), "script.evtx")
	writeFixture(t, filename, fixtureFile(time.Now(), event.record))
	items, _ := AnalyzeEVTX(filename, 1)
	if len(items) != 1 || items[0].RiskLevel != model.RiskHigh ||
		strings.Contains(strings.Join(items[0].RiskReasons, " "), "本次仅判定了前") {
		t.Fatalf("complete script misreported: %+v", items)
	}
}

func TestAnalyzeEVTXOverlappingExports(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	event := fixtureEvent{1102, "Security", "HOST", nil}
	otherHost := fixtureEvent{1102, "Security", "OTHER", nil}
	writeFixture(t, filepath.Join(dir, "a.evtx"), fixtureFile(now, event.record))
	writeFixture(t, filepath.Join(dir, "b.evtx"), fixtureFile(now, event.record))
	writeFixture(t, filepath.Join(dir, "c.evtx"), fixtureFile(now, otherHost.record))
	writeFixture(t, filepath.Join(dir, "d.evtx"), fixtureFile(now.Add(time.Second), event.record))
	items, sources := AnalyzeEVTX(dir, 1)
	if len(items) != 3 || len(sources) != 4 {
		t.Fatalf("items=%+v sources=%+v", items, sources)
	}
	for _, s := range sources {
		if s.Status != model.SourceRead || s.Count != 1 {
			t.Errorf("unexpected coverage: %+v", s)
		}
	}
}

func TestAnalyzeEVTXRetainsDistinctPayloads(t *testing.T) {
	events := newOfflineEVTXEvents(time.Time{})
	partial := EvtxEvent{RecordID: 7, TimeCreated: time.Now(), EventID: 4688, Channel: "Security", Computer: "HOST",
		EventData: map[string]string{"TargetUserName": "fixture"}, UserData: map[string]string{}}
	events.add(partial)
	intact := partial
	intact.UserData = map[string]string{"CommandLine": "mimikatz.exe", "Additional": "detail"}
	events.add(intact)
	intact.UserData = map[string]string{"Additional": "detail", "CommandLine": "mimikatz.exe"}
	events.add(intact)
	if len(events.hosts["HOST"]) != 2 || !slices.ContainsFunc(events.items(), func(item model.EventLogItem) bool {
		return item.EventID == 4688 && item.RiskLevel == model.RiskHigh
	}) {
		t.Fatalf("records=%+v, detections=%+v", events.hosts["HOST"], events.items())
	}
}

func TestAnalyzeEVTXDirectoryAndWindow(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	event := fixtureEvent{1102, "Security", "HOST", nil}
	older := time.Now().AddDate(0, 0, -10)
	writeFixture(t, filepath.Join(sub, "security.EVTX"), fixtureFile(older, event.record))
	writeFixture(t, filepath.Join(dir, "system.evtx"), fixtureFile(older))
	writeFixture(t, filepath.Join(dir, "ignore.txt"), []byte("not an EVTX"))
	items, sources := AnalyzeEVTX(dir, 1)
	if len(items) != 0 || len(sources) != 2 || sources[0].Status != model.SourceRead || sources[0].Count != 1 || sources[1].Status != model.SourceRead {
		t.Fatalf("windowed items=%+v sources=%+v", items, sources)
	}
	items, _ = AnalyzeEVTX(dir, 0)
	if len(items) != 1 || items[0].EventID != 1102 {
		t.Fatalf("unfiltered items=%+v", items)
	}
}

func TestAnalyzeEVTXCoverageFailures(t *testing.T) {
	dir := t.TempDir()
	event := fixtureEvent{1102, "Security", "HOST", nil}
	good := fixtureFile(time.Now(), event.record)
	badChunk := slices.Clone(good)
	badChunk[evtxFileHeader] = 0
	badCRC := slices.Clone(good)
	badCRC[evtxFileHeader+52] ^= 1
	badRecord := slices.Clone(good)
	last := evtxFileHeader + evtxChunkHeader
	badRecord[last+int(u32(badRecord[last+4:]))-4] = 0
	for _, tc := range []struct {
		name   string
		data   []byte
		state  model.SourceState
		count  int
		detail string
	}{
		{"missing", nil, model.SourceError, 0, "file"},
		{"short file", []byte("ElfFile\x00"), model.SourceError, 0, "file header"},
		{"missing chunk", good[:evtxFileHeader], model.SourceError, 0, "chunks"},
		{"bad chunk", badChunk, model.SourceError, 0, "chunk 0"},
		{"truncated chunk", good[:len(good)-16], model.SourcePartial, 1, "chunk 0"},
		{"checksum mismatch", badCRC, model.SourcePartial, 1, "checksum"},
		{"corrupt record", badRecord, model.SourceError, 0, "record size mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".evtx")
			if tc.data != nil {
				writeFixture(t, path, tc.data)
			}
			items, sources := AnalyzeEVTX(path, 0)
			if len(sources) != 1 || !sources[0].Valid() || !sources[0].Incomplete() ||
				sources[0].Status != tc.state || sources[0].Count != tc.count || !strings.Contains(sources[0].Detail, tc.detail) ||
				len(items) != tc.count {
				t.Fatalf("items=%+v sources=%+v", items, sources)
			}
		})
	}
	items, sources := AnalyzeEVTX(t.TempDir(), 0)
	if len(items) != 0 || len(sources) != 1 || sources[0].Status != model.SourceError || !strings.Contains(sources[0].Detail, "no .evtx") {
		t.Fatalf("empty directory: items=%+v sources=%+v", items, sources)
	}
}

func TestReadEVTXTemplateAndNestedBinXML(t *testing.T) {
	stamp := time.Date(2025, 2, 3, 4, 5, 6, 123456700, time.UTC)
	templateOffset := 0
	record := func(f *fixtureBinXML) {
		f.b = append(f.b, 0x0f, 1, 1, 0, 0x0c, 1, 1, 0, 0, 0)
		inline := templateOffset == 0
		if inline {
			templateOffset = f.base + len(f.b) + 4
		}
		f.b = binary.LittleEndian.AppendUint32(f.b, uint32(templateOffset))
		if inline {
			def := len(f.b)
			f.b = append(f.b, make([]byte, 24)...)
			f.b = append(f.b, 0x0f, 1, 1, 0)
			f.elem("Event", "", "", func() {
				f.elem("System", "", "", func() {
					f.elem("Provider", "Name", "Provider", nil)
					f.elem("EventID", "", "", func() { f.b = append(f.b, 0x0d, 0, 0, 6) })
					f.leaf("Channel", "System")
					f.leaf("Computer", "WORKSTATION")
				})
				f.elem("EventData", "", "", func() {
					f.elem("Data", "Name", "Optional", func() { f.b = append(f.b, 0x0e, 1, 0, 1) })
				})
				f.elem("UserData", "", "", func() { f.b = append(f.b, 0x0d, 2, 0, 0x21) })
			})
			f.b = append(f.b, 0)
			binary.LittleEndian.PutUint32(f.b[def+20:], uint32(len(f.b)-def-24))
		}
		f.b = append(f.b, 3, 0, 0, 0, 2, 0, 6, 0, 0, 0, 0, 0)
		nested := fixtureBinXML{base: f.base + len(f.b) + 6, names: f.names}
		nested.elem("log:Clear", "", "", func() {
			nested.leaf("log:Channel", "Security")
		})
		f.b = binary.LittleEndian.AppendUint16(f.b, uint16(len(nested.b)))
		f.b = append(f.b, 0x21, 0)
		f.b = binary.LittleEndian.AppendUint16(f.b, 104)
		f.b = append(f.b, nested.b...)
		f.b = append(f.b, 0)
	}
	path := filepath.Join(t.TempDir(), "template.evtx")
	writeFixture(t, path, fixtureFile(stamp, record, record))
	events, err := ReadEVTX(path)
	if err != nil || len(events) != 2 {
		t.Fatalf("read %d events: %v", len(events), err)
	}
	for i, e := range events {
		if e.RecordID != uint64(i+1) || !e.TimeCreated.Equal(stamp) || e.EventID != 104 || e.Provider != "Provider" ||
			e.Channel != "System" || e.Computer != "WORKSTATION" || len(e.EventData) != 0 ||
			!reflect.DeepEqual(e.UserData, map[string]string{"Channel": "Security"}) {
			t.Errorf("decoded event %+v", e)
		}
	}
}

func TestBinXMLValueTypes(t *testing.T) {
	le16 := binary.LittleEndian.AppendUint16
	le32 := binary.LittleEndian.AppendUint32
	le64 := binary.LittleEndian.AppendUint64
	for _, tc := range []struct {
		typ  int
		data []byte
		want string
	}{
		{0, nil, ""}, {1, []byte{'A', 0, 0, 0}, "A"}, {2, []byte{'b', 0}, "b"},
		{3, []byte{255}, "-1"}, {4, []byte{255}, "255"}, {5, le16(nil, 65534), "-2"}, {6, le16(nil, 65534), "65534"},
		{7, le32(nil, 0xfffffffd), "-3"}, {8, le32(nil, 0xfffffffd), "4294967293"},
		{9, le64(nil, ^uint64(3)), "-4"}, {0x0a, le64(nil, ^uint64(3)), "18446744073709551612"},
		{0x0d, le32(nil, 1), "true"}, {0x0e, []byte{0xab, 0xcd}, "ABCD"},
		{0x0f, []byte{0x78, 0x56, 0x34, 0x12, 0xcd, 0xab, 0x22, 0x11, 0, 1, 2, 3, 4, 5, 6, 7}, "{12345678-abcd-1122-0001-020304050607}"},
		{0x11, le64(nil, filetimeTicks(time.Unix(1, 100))), "1970-01-01T00:00:01.0000001Z"},
		{0x12, []byte{0xe9, 7, 2, 0, 0, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0}, "2025-02-03T04:05:06.007Z"},
		{0x13, le32(le32([]byte{1, 2, 0, 0, 0, 0, 0, 5}, 32), 544), "S-1-5-32-544"},
		{0x14, le32(nil, 23), "0x17"}, {0x15, le64(nil, 0x123456789), "0x123456789"},
		{0x81, []byte{'a', 0, 0, 0, 'b', 0, 0, 0}, "a, b"},
	} {
		if got, err := formatBinValue(tc.typ, tc.data); err != nil || got != tc.want {
			t.Errorf("type %#x: got %q (%v), want %q", tc.typ, got, err, tc.want)
		}
	}
	if _, err := formatBinValue(0x13, []byte{1, 2}); err == nil {
		t.Error("accepted truncated SID")
	}
}
