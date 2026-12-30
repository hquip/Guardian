package offline

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"guardian/collector/memshell"
	ioc "guardian/ioc/indicators"
	"guardian/model"
)

func minidumpFixture(module string, memory, memory64 []byte) []byte {
	const dir = 32
	b := make([]byte, dir+4*12)
	copy(b, "MDMP")
	diskLE.PutUint16(b[4:], 0xa793)
	diskLE.PutUint32(b[8:], 4)
	diskLE.PutUint32(b[12:], dir)
	add := func(i int, kind uint32, size int) int {
		at := len(b)
		entry := b[dir+i*12:]
		diskLE.PutUint32(entry, kind)
		diskLE.PutUint32(entry[4:], uint32(size))
		diskLE.PutUint32(entry[8:], uint32(at))
		b = append(b, make([]byte, size)...)
		return at
	}
	sys := add(0, 7, 56)
	diskLE.PutUint16(b[sys:], 9)
	mod := add(1, 4, 112)
	ml := add(2, 5, 20)
	wide := add(3, 9, 32)
	diskLE.PutUint32(b[mod:], 1)
	diskLE.PutUint64(b[mod+4:], 0x1000)
	diskLE.PutUint32(b[mod+12:], 0x1000)
	diskLE.PutUint32(b[mod+24:], uint32(len(b)))
	name := utf16.Encode([]rune(module))
	b = diskLE.AppendUint32(b, uint32(len(name)*2))
	for _, c := range name {
		b = diskLE.AppendUint16(b, c)
	}
	diskLE.PutUint32(b[ml:], 1)
	diskLE.PutUint64(b[ml+4:], 0x1000)
	diskLE.PutUint32(b[ml+12:], uint32(len(memory)))
	diskLE.PutUint32(b[ml+16:], uint32(len(b)))
	b = append(b, memory...)
	diskLE.PutUint64(b[wide:], 1)
	diskLE.PutUint64(b[wide+8:], uint64(len(b)))
	diskLE.PutUint64(b[wide+16:], 0x8000)
	diskLE.PutUint64(b[wide+24:], uint64(len(memory64)))
	return append(b, memory64...)
}

func elfDumpFixture(order interface {
	binary.ByteOrder
	binary.AppendByteOrder
}, module string, memory []byte) []byte {
	var notes []byte
	note := func(kind uint32, desc []byte) {
		notes = order.AppendUint32(notes, 5)
		notes = order.AppendUint32(notes, uint32(len(desc)))
		notes = order.AppendUint32(notes, kind)
		notes = append(notes, "CORE\x00\x00\x00\x00"...)
		notes = append(notes, desc...)
		notes = append(notes, make([]byte, -len(notes)&3)...)
	}
	pr := make([]byte, 136)
	copy(pr[40:], "fixture-proc")
	note(3, pr)
	var mapped []byte
	for _, word := range []uint64{1, 4096, 0x400000, 0x401000, 0} {
		mapped = order.AppendUint64(mapped, word)
	}
	mapped = append(append(mapped, module...), 0)
	note(0x46494c45, mapped)
	const header, prog = 64, 56
	b := make([]byte, header+2*prog)
	copy(b, elf.ELFMAG)
	b[4], b[5], b[6] = 2, 1, 1
	if order == binary.BigEndian {
		b[5] = 2
	}
	order.PutUint16(b[16:], uint16(elf.ET_CORE))
	order.PutUint16(b[18:], uint16(elf.EM_X86_64))
	order.PutUint32(b[20:], 1)
	order.PutUint64(b[32:], header)
	order.PutUint16(b[52:], header)
	order.PutUint16(b[54:], prog)
	order.PutUint16(b[56:], 2)
	for i, s := range []struct {
		kind    elf.ProgType
		address uint64
		data    []byte
	}{
		{elf.PT_NOTE, 0, notes},
		{elf.PT_LOAD, 0x400000, memory},
	} {
		p := b[header+i*prog:]
		order.PutUint32(p, uint32(s.kind))
		order.PutUint64(p[8:], uint64(len(b)))
		order.PutUint64(p[16:], s.address)
		order.PutUint64(p[32:], uint64(len(s.data)))
		order.PutUint64(p[40:], uint64(len(s.data)))
		b = append(b, s.data...)
	}
	return b
}

func dumpAnalyzeFixture(t *testing.T, data []byte, db *ioc.DB) (MemDumpResult, model.SourceStatus) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "memory.dmp")
	if data != nil {
		writeFixture(t, f, data)
	}
	out, coverage := AnalyzeMemoryDump(f, db)
	if len(coverage) != 1 || !coverage[0].Valid() {
		t.Fatalf("invalid memory coverage: %+v", coverage)
	}
	return out, coverage[0]
}

func dumpFixturePE() []byte {
	b := make([]byte, 128)
	copy(b, "MZ")
	diskLE.PutUint32(b[0x3c:], 64)
	copy(b[64:], "PE\x00\x00")
	diskLE.PutUint16(b[68:], 0x8664)
	diskLE.PutUint16(b[70:], 1)
	diskLE.PutUint16(b[86:], 2)
	diskLE.PutUint16(b[88:], 0x20b)
	return b
}

func TestMinidumpRuntimeTokensAndCrossRangeMatches(t *testing.T) {
	db := ioc.Parse("fixture.example.invalid")
	runtime := []byte("base64_decode system( frombase64string deflatestream reflection.assembly fixture.example.invalid")
	for _, name := range []string{
		`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll`,
		`C:\Windows\System32\clr.dll`,
		`C:\Program Files\dotnet\shared\Microsoft.NETCore.App\coreclr.dll`,
	} {
		out, status := dumpAnalyzeFixture(t, minidumpFixture(name, runtime, []byte("base64_decode deflatestream")), &db)
		if status.Status != model.SourceRead || len(out.RuleHits) != 0 || len(out.Findings) != 1 || out.Findings[0].Title != "ioc" {
			t.Errorf("%s: hits=%+v findings=%+v status=%+v", name, out.RuleHits, out.Findings, status)
		}
	}
	untrusted := `C:\Users\fixture\coreclr.dll`
	out, _ := dumpAnalyzeFixture(t, minidumpFixture(untrusted, []byte("base64_decode"), []byte("system(")), nil)
	if len(out.RuleHits) != 0 {
		t.Errorf("unrelated ranges combined: %+v", out.RuleHits)
	}
	out, _ = dumpAnalyzeFixture(t, minidumpFixture(untrusted, runtime, nil), &db)
	if len(out.RuleHits) != 2 || len(out.Findings) != 1 {
		t.Errorf("untrusted matches suppressed: hits=%+v findings=%+v", out.RuleHits, out.Findings)
	}
}

func TestMinidumpFrameworkAssemblyLocation(t *testing.T) {
	data := []byte("deflatestream frombase64string gzipstream")
	for _, name := range []string{
		`C:\Windows\Microsoft.NET\assembly\GAC_MSIL\System\v4.0_4.0.0.0__b77a5c561934e089\System.dll`,
		`C:\Windows\assembly\GAC_MSIL\System\2.0.0.0__b77a5c561934e089\System.dll`,
		`C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.dll`,
		`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.dll`,
	} {
		out, status := dumpAnalyzeFixture(t, minidumpFixture(name, data, nil), nil)
		if status.Status != model.SourceRead || len(out.RuleHits) != 0 {
			t.Errorf("%s: hits=%+v status=%+v", name, out.RuleHits, status)
		}
	}
	for _, name := range []string{
		`C:\Users\Public\System.dll`,
		`C:\Users\Public\Windows\Microsoft.NET\assembly\GAC_MSIL\System.dll`,
		`C:\Windows\Microsoft.NET\assembly\GAC_MSIL_fake\System.dll`,
	} {
		out, status := dumpAnalyzeFixture(t, minidumpFixture(name, data, nil), nil)
		if status.Status != model.SourceRead || len(out.RuleHits) != 1 || out.RuleHits[0].Rule != "PowerShell_Obfuscation" {
			t.Errorf("%s: hits=%+v status=%+v", name, out.RuleHits, status)
		}
		if strings.HasPrefix(name, `C:\Users\Public\`) &&
			(len(out.Findings) != 1 || out.Findings[0].Title != "writable-module-path") {
			t.Errorf("%s: writable-module finding missing: %+v", name, out.Findings)
		}
	}
}

func TestAnalyzeMemoryDumpClean(t *testing.T) {
	pe := dumpFixturePE()
	exe := elfDumpFixture(diskLE, "/usr/bin/fixture", []byte("not an executable payload"))
	diskLE.PutUint16(exe[16:], uint16(elf.ET_DYN))
	for _, c := range []struct {
		format, arch, process string
		modules, anomalies    int
		data                  []byte
	}{
		{"raw", "", "", 0, 1, pe},
		{"minidump", "amd64", "", 1, 0, minidumpFixture(`C:\Windows\System32\fixture.dll`, pe, []byte("benign range"))},
		{"elf-core", "EM_X86_64", "fixture-proc", 1, 0, elfDumpFixture(diskLE, "/usr/bin/fixture", exe)},
	} {
		t.Run(c.format, func(t *testing.T) {
			out, status := dumpAnalyzeFixture(t, c.data, nil)
			if status.Status != model.SourceRead || len(out.Findings) != 0 || len(out.RuleHits) != 0 ||
				out.Format != c.format || out.Architecture != c.arch || out.ProcessName != c.process ||
				len(out.Modules) != c.modules || len(out.Anomalies) != c.anomalies {
				t.Fatalf("unexpected clean result: %+v, %+v", out, status)
			}
		})
	}
}

func TestAnalyzeMemoryDumpPatternsAcrossChunks(t *testing.T) {
	memshell.SetExtraRulesText("[Fixture_Overlap|test|3]\nstr:marker-across-boundary\nhex:0D00FE\nre:fixture-openq+fixture-close\n")
	t.Cleanup(func() { memshell.SetExtraRulesText("") })
	b := make([]byte, dumpChunkSize+200<<10)
	copy(b[dumpChunkSize-6:], "MARKER-ACROSS-BOUNDARY")
	copy(b[12:], []byte{0x0d, 0, 0xfe, 0xff})
	copy(b[24:], "fixture-open")
	copy(b[36:], bytes.Repeat([]byte{'q'}, 80<<10))
	copy(b[36+(80<<10):], "fixture-close")
	copy(b[200<<10:], "SEKURLSA::LOGONPASSWORDS")
	copy(b[250<<10:], "prefix.avoid.example bad.example.com 1192.0.2.5")
	copy(b[251<<10:], "203.0.113.15:443")
	for i, w := range utf16.Encode([]rune("hit.example")) {
		diskLE.PutUint16(b[(260<<10)+2*i:], w)
	}
	db := ioc.Parse("avoid.example\nbad.example\n192.0.2.5\n203.0.113.15\nhit.example\nmarker-across-boundary")
	out, status := dumpAnalyzeFixture(t, b, &db)
	if status.Status != model.SourceRead {
		t.Fatal(status)
	}
	found := map[string]bool{}
	for _, a := range out.Anomalies {
		found[a.RiskReasons[0]] = true
		if a.Kind == "credential-dump-command" && a.Address != 200<<10 {
			t.Errorf("unexpected command address: %#x", a.Address)
		}
		if a.Kind == "ioc" && strings.HasSuffix(a.RiskReasons[0], "marker-across-boundary") && a.Address != dumpChunkSize-6 {
			t.Errorf("unexpected overlap hit address: %#x", a.Address)
		}
	}
	for _, i := range []string{"IOC:hit.example", "IOC:203.0.113.15", "IOC:marker-across-boundary"} {
		if !found[i] {
			t.Errorf("missing %s: %+v", i, out.Anomalies)
		}
	}
	for _, i := range []string{"IOC:avoid.example", "IOC:bad.example", "IOC:192.0.2.5"} {
		if found[i] {
			t.Errorf("non-boundary match: %s", i)
		}
	}
	rules := map[string]string{}
	for _, r := range out.RuleHits {
		rules[r.Rule] = r.Matched
	}
	if !strings.Contains(rules["Fixture_Overlap"], "marker-across-boundary") || rules["Mimikatz"] == "" || len(out.Findings) != 6 {
		t.Errorf("missing custom, built-in, or High findings: %+v", out)
	}
}

func TestAnalyzeMemoryDumpSuspiciousMappings(t *testing.T) {
	for _, c := range []struct {
		data       []byte
		kind, path string
		address    uint64
	}{
		{minidumpFixture(`C:\Users\Public\fixture.dll`, []byte("METERPRETER"), []byte("IOC-FIXTURE")), "writable-module-path", `C:\Users\Public\fixture.dll`, 0x1000},
		{elfDumpFixture(binary.BigEndian, "/tmp/fixture (deleted)", []byte("METERPRETER IOC-FIXTURE")), "deleted-mapping", "/tmp/fixture (deleted)", 0x400000},
		{elfDumpFixture(diskLE, "/dev/shm/fixture", []byte("METERPRETER IOC-FIXTURE")), "writable-file-mapping", "/dev/shm/fixture", 0x400000},
	} {
		t.Run(c.kind, func(t *testing.T) {
			db := ioc.Parse("ioc-fixture")
			out, s := dumpAnalyzeFixture(t, c.data, &db)
			if s.Status != model.SourceRead || len(out.Anomalies) != 2 || len(out.RuleHits) != 1 ||
				out.Anomalies[0].Kind != c.kind || out.Anomalies[0].Path != c.path || out.Anomalies[0].Address != c.address ||
				out.Anomalies[1].Kind != "ioc" || out.RuleHits[0].Rule != "Meterpreter" {
				t.Fatalf("expected mapping, IOC, and memory rule: %+v %+v", out, s)
			}
		})
	}
}

func TestAnalyzeMemoryDumpSourceFailures(t *testing.T) {
	md := minidumpFixture(`C:\Windows\System32\fixture.dll`, []byte("innocuous"), []byte("second range"))
	badMD := bytes.Clone(md)
	diskLE.PutUint32(badMD[12:], 0xffffffff)
	core := elfDumpFixture(diskLE, "/usr/bin/fixture", []byte("innocuous"))
	badNote := bytes.Clone(core)
	diskLE.PutUint32(badNote[64+112+4:], 0xffffffff)
	for _, c := range []struct {
		name   string
		data   []byte
		want   model.SourceState
		detail string
	}{
		{"missing", nil, model.SourceError, ""},
		{"empty", []byte{}, model.SourceError, "nonempty"},
		{"truncated signature", []byte("MDM"), model.SourceError, "signature"},
		{"short minidump", []byte("MDMP"), model.SourceError, "truncated"},
		{"invalid directory", badMD, model.SourceError, "directory"},
		{"truncated minidump memory", md[:len(md)-3], model.SourcePartial, "truncated"},
		{"short ELF", []byte(elf.ELFMAG), model.SourceError, ""},
		{"truncated ELF note", badNote, model.SourcePartial, "note"},
		{"truncated ELF segment", core[:len(core)-2], model.SourcePartial, "truncated"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, s := dumpAnalyzeFixture(t, c.data, nil)
			if s.Status != c.want || !s.Incomplete() || !strings.Contains(strings.ToLower(s.Detail), c.detail) || len(out.Findings) != 0 {
				t.Fatalf("unexpected coverage: %+v, %+v", out, s)
			}
		})
	}
}
