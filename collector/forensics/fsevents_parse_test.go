package forensics

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func fsTestPage(magic, name string, width int) []byte {
	data := make([]byte, 12+len(name)+1+width)
	copy(data, magic)
	binary.LittleEndian.PutUint32(data[8:], uint32(len(data)))
	copy(data[12:], name)
	e := data[13+len(name):]
	binary.LittleEndian.PutUint64(e, 99)
	binary.LittleEndian.PutUint32(e[8:], 0x00800100)
	if width >= 20 {
		binary.LittleEndian.PutUint64(e[12:], 123)
	}
	return data
}

func TestFSEventsUserTemp(t *testing.T) {
	for _, root := range []string{"var/folders", "private/var/folders", "System/Volumes/Data/private/var/folders"} {
		if _, ok := fseventFinding(fsEvent{Path: root + "/ab/userhash/T/script.sh"}, "", false); !ok {
			t.Errorf("missed temporary script under %s", root)
		}
		if _, ok := fseventFinding(fsEvent{Path: root + "/ab/userhash/C/script.sh"}, "", false); ok {
			t.Errorf("reported cached script under %s", root)
		}
	}
}

func TestFSEventsZshenv(t *testing.T) {
	for _, p := range []string{"etc/zshenv", "private/etc/zshenv", "Users/test/.zshenv"} {
		item, ok := fseventFinding(fsEvent{Path: p}, "", false)
		if !ok || item.Category != "Shell 配置文件变动" {
			t.Errorf("%s: %+v, found=%v", p, item, ok)
		}
	}
}

func TestFSEventsParse(t *testing.T) {
	name := "Library/LaunchAgents/example.plist"
	data := append(fsTestPage("DLP1", name, 12), fsTestPage("DLP2", name, 20)...)
	data = append(data, fsTestPage("3SLD", "private/etc/sudoers", 24)...)
	var zipped bytes.Buffer
	gz := gzip.NewWriter(&zipped)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{data, zipped.Bytes()} {
		var rows []fsEvent
		n, err := parseFSEvents(bytes.NewReader(input), 3, func(e fsEvent) { rows = append(rows, e) })
		if err != nil || n != 3 || len(rows) != 3 || rows[0] != (fsEvent{name, 99, 0x00800100, 0}) || rows[1].NodeID != 123 || rows[2].NodeID != 123 {
			t.Fatalf("%+v %d %v", rows, n, err)
		}
		e, ok := fseventFinding(rows[0], "chunk-time", false)
		if !ok || e.Time != "" || !strings.Contains(e.Detail, "chunk-time") {
			t.Fatalf("%+v %v", e, ok)
		}
		if _, ok := fseventFinding(fsEvent{Path: "tmp/file.txt"}, "", false); ok {
			t.Fatal("matched unrelated event")
		}
		if _, ok := fseventFinding(fsEvent{Path: "Users/Shared/.hidden", Flags: 0x00800000}, "", false); !ok {
			t.Fatal("missed extensionless hidden file in a shared directory")
		}
		if _, ok := fseventFinding(fsEvent{Path: "private/tmp/build-helper", Flags: 0x00800000}, "", true); !ok {
			t.Fatal("missed current extensionless executable in a temporary directory")
		}
	}
	noop := func(fsEvent) {}
	if n, err := parseFSEvents(bytes.NewReader(nil), 1, noop); n != 0 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := parseFSEvents(bytes.NewReader(data), 1, noop); !errors.Is(err, errMacEventLimit) {
		t.Fatalf("%v", err)
	}
	for _, bad := range [][]byte{data[:10], data[:len(data)-1], fsTestPage("xxxx", name, 12)} {
		if _, err := parseFSEvents(bytes.NewReader(bad), 10, noop); err == nil {
			t.Fatal("accepted malformed input")
		}
	}
}
