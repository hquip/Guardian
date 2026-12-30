package forensics

import (
	"testing"
	"unsafe"
)

func TestWinUSNReadBuffers(t *testing.T) {
	in := winUSNReadInput{
		start: 1, reasonMask: 2, returnOnlyOnClose: 3, timeout: 4, bytesToWaitFor: 5,
		journalID: 6, minMajor: 2, maxMajor: 3,
	}
	if legacy, versioned := in.size(56), in.size(80); legacy != 40 || versioned != 48 {
		t.Fatalf("READ_USN_JOURNAL_DATA sizes: V0=%d V1=%d", legacy, versioned)
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&in)), in.size(80))
	if winLE.Uint64(raw) != 1 || winLE.Uint32(raw[8:]) != 2 || winLE.Uint32(raw[12:]) != 3 ||
		winLE.Uint64(raw[16:]) != 4 || winLE.Uint64(raw[24:]) != 5 || winLE.Uint64(raw[32:]) != 6 ||
		winLE.Uint16(raw[40:]) != 2 || winLE.Uint16(raw[42:]) != 3 {
		t.Errorf("unexpected READ_USN_JOURNAL_DATA layout: %x", raw)
	}
	buf := makeWinUSNReadBuffer()
	if len(buf) != winUSNReadBuffer || uintptr(unsafe.Pointer(&raw[0]))%4 != 0 ||
		uintptr(unsafe.Pointer(&buf[0]))%4 != 0 {
		t.Errorf("unaligned USN addresses: in=%p out=%p, output length=%d", &raw[0], &buf[0], len(buf))
	}
}
