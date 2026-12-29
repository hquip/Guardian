package collector

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func TestDecodeTaskXML(t *testing.T) {
	const command = "C:\\工具\\任务.exe"
	const arguments = "--name 測試🚀 &amp; more"
	const body = `<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>` +
		command + `</Command><Arguments>` + arguments + `</Arguments></Exec></Actions></Task>`
	tests := []struct {
		name string
		data []byte
	}{
		{"UTF-8", []byte(`<?xml version="1.0" encoding="UTF-8"?>` + body)},
		{"UTF-8 with BOM", []byte("\xef\xbb\xbf" + body)},
		{"UTF-16LE with BOM", taskXMLUTF16(binary.LittleEndian, true, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16BE with BOM", taskXMLUTF16(binary.BigEndian, true, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16LE without BOM", taskXMLUTF16(binary.LittleEndian, false, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16BE without BOM", taskXMLUTF16(binary.BigEndian, false, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16BE without declaration", taskXMLUTF16(binary.BigEndian, false, "\n"+body)},
		{"explicit UTF-16LE", taskXMLUTF16(binary.LittleEndian, false, `<?xml version="1.0" encoding="UTF-16LE"?>`+body)},
		{"explicit UTF-16BE", taskXMLUTF16(binary.BigEndian, false, `<?xml version="1.0" encoding="UTF-16BE"?>`+body)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var task taskXML
			if err := decodeTaskXML(tt.data, &task); err != nil {
				t.Fatal(err)
			}
			exec := task.Actions.Exec
			if len(exec) != 1 || exec[0].Command != command || exec[0].Arguments != "--name 測試🚀 & more" {
				t.Fatalf("unexpected actions: %+v", exec)
			}
		})
	}
}

func TestDecodeTaskXMLInvalid(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"truncated UTF-16", []byte{0xff, 0xfe, '<'}},
		{"malformed XML", taskXMLUTF16(binary.LittleEndian, true, "<Task>")},
		{"unsupported declaration", taskXMLUTF16(binary.BigEndian, true, `<?xml version="1.0" encoding="ISO-8859-1"?><Task/>`)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := decodeTaskXML(tt.data, &taskXML{}); err == nil {
				t.Fatal("invalid task XML was accepted")
			}
		})
	}
}

func taskXMLUTF16(order binary.AppendByteOrder, bom bool, text string) []byte {
	var data []byte
	if bom {
		data = order.AppendUint16(data, 0xfeff)
	}
	for _, unit := range utf16.Encode([]rune(text)) {
		data = order.AppendUint16(data, unit)
	}
	return data
}
