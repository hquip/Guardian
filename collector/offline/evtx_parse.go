package offline

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	evtxFileHeader  = 4096
	evtxChunkSize   = 64 * 1024
	evtxChunkHeader = 512
)

// EvtxEvent is a Windows event decoded without provider message resources.
type EvtxEvent struct {
	RecordID    uint64
	TimeCreated time.Time
	EventID     int
	Level       int
	Channel     string
	Provider    string
	Computer    string
	EventData   map[string]string
	UserData    map[string]string
}

var (
	u16 = binary.LittleEndian.Uint16
	u32 = binary.LittleEndian.Uint32
	u64 = binary.LittleEndian.Uint64
)

type evtxRead struct {
	count       int
	problems    int
	first, last error
}

func (r *evtxRead) note(err error) {
	if r.problems == 0 {
		r.first = err
	}
	r.last = err
	r.problems++
}

func (r evtxRead) err() error {
	if r.problems < 2 {
		return r.first
	}
	return fmt.Errorf("%d issues (first: %v; last: %v)", r.problems, r.first, r.last)
}

// ReadEVTX parses a single file. Recovered events are returned alongside any
// error; a caller must not infer complete coverage from the events alone.
func ReadEVTX(path string) ([]EvtxEvent, error) {
	var events []EvtxEvent
	result := readEVTX(path, func(e EvtxEvent) { events = append(events, e) })
	return events, result.err()
}

func readEVTX(path string, emit func(EvtxEvent)) (out evtxRead) {
	info, err := os.Stat(path)
	if err != nil {
		out.note(err)
		return
	}
	if !info.Mode().IsRegular() {
		out.note(errors.New("not a regular EVTX file"))
		return
	}
	f, err := os.Open(path)
	if err != nil {
		out.note(err)
		return
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		out.note(err)
		return
	}
	if !info.Mode().IsRegular() {
		out.note(errors.New("not a regular EVTX file"))
		return
	}
	return readEVTXStream(f, info.Size(), emit)
}

func readEVTXStream(f io.Reader, size int64, emit func(EvtxEvent)) (out evtxRead) {
	header := make([]byte, evtxFileHeader)
	if _, err := io.ReadFull(f, header); err != nil {
		out.note(fmt.Errorf("EVTX file header: %w", err))
		return
	}
	if string(header[:8]) != "ElfFile\x00" || u32(header[32:]) != 128 || u16(header[40:]) != evtxFileHeader {
		out.note(errors.New("invalid EVTX file header"))
		return
	}
	if u16(header[38:]) != 3 || (u16(header[36:]) != 1 && u16(header[36:]) != 2) {
		out.note(fmt.Errorf("unsupported EVTX version %d.%d", u16(header[38:]), u16(header[36:])))
		return
	}
	if crc32.ChecksumIEEE(header[:120]) != u32(header[124:]) {
		out.note(errors.New("EVTX file header checksum mismatch"))
	}
	declared := int64(u16(header[42:]))
	payload := size - evtxFileHeader
	slots := (payload + evtxChunkSize - 1) / evtxChunkSize
	if declared > slots {
		out.note(fmt.Errorf("EVTX header declares %d chunks, only %d present", declared, slots))
	}
	chunk := make([]byte, evtxChunkSize)
	for i := int64(0); i < slots; i++ {
		n, err := io.ReadFull(f, chunk)
		switch {
		case err != nil:
			out.note(fmt.Errorf("chunk %d: read %d of %d bytes: %w", i, n, evtxChunkSize, err))
			if n >= evtxChunkHeader {
				readEVTXChunk(chunk[:n], i, &out, emit)
			}
			return
		case i >= declared && allZero(chunk):
			// EVTX can preallocate blank chunks beyond the logical file.
		default:
			if i >= declared {
				out.note(fmt.Errorf("chunk %d: populated beyond the declared chunk count", i))
			}
			readEVTXChunk(chunk, i, &out, emit)
		}
	}
	if _, err := io.ReadFull(f, chunk[:1]); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected data beyond EVTX file size")
		}
		out.note(err)
	}
	return
}

func allZero(b []byte) bool {
	return len(b) == bytes.Count(b, []byte{0})
}

func readEVTXChunk(chunk []byte, index int64, out *evtxRead, emit func(EvtxEvent)) {
	note := func(format string, args ...any) {
		out.note(fmt.Errorf("chunk %d: %s", index, fmt.Sprintf(format, args...)))
	}
	if string(chunk[:8]) != "ElfChnk\x00" || u32(chunk[40:]) != 128 {
		note("invalid EVTX chunk header")
		return
	}
	checksum := crc32.Update(crc32.ChecksumIEEE(chunk[:120]), crc32.IEEETable, chunk[128:evtxChunkHeader])
	if checksum != u32(chunk[124:]) {
		note("chunk header checksum mismatch")
	}
	last, end := int(u32(chunk[44:])), int(u32(chunk[48:]))
	if end < evtxChunkHeader || end > evtxChunkSize {
		note("invalid free-space offset %d", end)
		return
	}
	if last != 0 && (last < evtxChunkHeader || last >= end) {
		note("invalid last-record offset %d", last)
		return
	}
	if end <= len(chunk) && crc32.ChecksumIEEE(chunk[evtxChunkHeader:end]) != u32(chunk[52:]) {
		note("event records checksum mismatch")
	}
	var previous int
	for start := evtxChunkHeader; start < min(end, len(chunk)); {
		if start > last {
			if allZero(chunk[start:min(end, len(chunk))]) {
				break // some archived chunks include zero padding in free-space offset
			}
			note("unexpected data at offset %#x beyond last record", start)
			break
		}
		remaining := chunk[start:min(end, len(chunk))]
		if len(remaining) < 28 || u32(remaining) != 0x2a2a {
			note("invalid record header at offset %#x", start)
			return
		}
		size := int(u32(remaining[4:]))
		if size < 28 || size > len(remaining) {
			note("invalid record size %d at offset %#x", size, start)
			return
		}
		previous = start
		if u32(remaining[size-4:]) != uint32(size) {
			note("record size mismatch at offset %#x", start)
		} else if event, err := decodeEVTXRecord(chunk[:min(end, len(chunk))], start, start+size); err != nil {
			note("record %d at offset %#x: %v", u64(remaining[8:]), start, err)
		} else {
			out.count++
			emit(event)
		}
		start += size
	}
	if previous != last {
		note("last record at offset %#x, expected %#x", previous, last)
	}
}

func decodeEVTXRecord(chunk []byte, start, end int) (EvtxEvent, error) {
	record := chunk[start:end]
	decoder := binXML{chunk: chunk, budget: 4 * evtxChunkSize}
	roots, err := decoder.fragment(start+24, end-4, nil, false, 0)
	if err != nil {
		return EvtxEvent{}, err
	}
	if len(roots) != 1 || localXMLName(roots[0].name) != "Event" {
		return EvtxEvent{}, errors.New("invalid BinXML event root")
	}
	root := roots[0]
	system := root.child("System")
	if system == nil {
		return EvtxEvent{}, errors.New("missing BinXML System element")
	}
	e := EvtxEvent{
		RecordID: u64(record[8:]), TimeCreated: filetime(u64(record[16:])),
		EventData: make(map[string]string), UserData: make(map[string]string),
	}
	e.EventID, err = strconv.Atoi(strings.TrimSpace(system.childText("EventID")))
	if err != nil || e.EventID < 0 {
		return EvtxEvent{}, errors.New("invalid BinXML EventID")
	}
	if level := strings.TrimSpace(system.childText("Level")); level != "" {
		e.Level, err = strconv.Atoi(level)
		if err != nil || e.Level < 0 {
			return EvtxEvent{}, errors.New("invalid BinXML Level")
		}
	}
	if provider := system.child("Provider"); provider != nil {
		e.Provider = provider.attrs["Name"]
	}
	if created := system.child("TimeCreated"); created != nil && created.attrs["SystemTime"] != "" {
		e.TimeCreated, err = time.Parse(time.RFC3339Nano, created.attrs["SystemTime"])
		if err != nil {
			return EvtxEvent{}, fmt.Errorf("invalid BinXML SystemTime: %w", err)
		}
	}
	e.Channel, e.Computer = system.childText("Channel"), system.childText("Computer")
	if data := root.child("EventData"); data != nil {
		unnamed := 0
		for _, field := range data.children {
			name := field.attrs["Name"]
			if name == "" {
				name = localXMLName(field.name)
				if name == "Data" {
					unnamed++
					name = "Data" + strconv.Itoa(unnamed)
				}
			}
			e.EventData[name] = field.text
		}
	}
	if data := root.child("UserData"); data != nil {
		flattenUserData(data, e.UserData)
	}
	return e, nil
}

func flattenUserData(parent *xmlNode, dst map[string]string) {
	for _, child := range parent.children {
		if len(child.children) == 0 || strings.TrimSpace(child.text) != "" {
			dst[localXMLName(child.name)] = child.text
		}
		flattenUserData(child, dst)
	}
}

func filetime(ticks uint64) time.Time {
	return time.Unix(int64(ticks/10_000_000)-11_644_473_600, int64(ticks%10_000_000)*100).UTC()
}
