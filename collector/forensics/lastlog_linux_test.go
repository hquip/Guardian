//go:build linux

package forensics

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestLoginRecordLayouts(t *testing.T) {
	for _, tc := range []struct {
		arch    string
		utmp    utmpLayout
		lastlog lastlogLayout
		sec     int64
	}{
		{"amd64", utmpLayout{384, 340, 4, 348}, lastlogLayout{292, 4, 4, 36}, 1<<31 + 123},
		{"arm64", utmpLayout{400, 344, 8, 360}, lastlogLayout{296, 8, 8, 40}, 1<<32 + 123},
		{"loong64", utmpLayout{400, 344, 8, 360}, lastlogLayout{296, 8, 8, 40}, 1<<32 + 123},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			u, l := loginLayouts(tc.arch)
			if u != tc.utmp || l != tc.lastlog {
				t.Fatalf("layouts = %+v, %+v; want %+v, %+v", u, l, tc.utmp, tc.lastlog)
			}
			for _, file := range []struct {
				name string
				typ  uint16
			}{
				{"wtmp", utUserProcess},
				{"btmp", utLoginProcess},
				{"utmp", utUserProcess},
			} {
				t.Run(file.name, func(t *testing.T) {
					want := []utmpEntry{
						{typ: file.typ, user: "alice", line: "pts/1", host: "first.example", addr: "192.0.2.1", tv: time.Unix(tc.sec, 0)},
						{typ: file.typ, user: "bob", line: "pts/2", host: "second.example", addr: "2001:db8::2", tv: time.Unix(tc.sec+1, 0)},
					}
					data := make([]byte, 2*tc.utmp.recordSize+1)
					for i, e := range want {
						rec := data[i*tc.utmp.recordSize : (i+1)*tc.utmp.recordSize]
						binary.LittleEndian.PutUint16(rec[0:2], e.typ)
						copy(rec[8:40], e.line)
						copy(rec[44:76], e.user)
						copy(rec[76:332], e.host)
						putLoginTestSeconds(rec[tc.utmp.tvSecOffset:][:tc.utmp.timeSize], e.tv.Unix())
						ip := net.ParseIP(e.addr)
						if ipv4 := ip.To4(); ipv4 != nil {
							ip = ipv4
						}
						copy(rec[tc.utmp.addrOffset:][:16], ip)
					}
					if got := parseUtmpData(data[:u.recordSize-1], u); len(got) != 0 {
						t.Fatalf("short input decoded %d records", len(got))
					}
					got := parseUtmpData(data, u)
					if len(got) != len(want) {
						t.Fatalf("got %d records, want %d", len(got), len(want))
					}
					for i, e := range want {
						if got[i] != e {
							t.Errorf("record %d = %+v, want %+v", i, got[i], e)
						}
					}
				})
			}
			t.Run("lastlog", func(t *testing.T) {
				data := make([]byte, 4*tc.lastlog.recordSize+1)
				want := []string{"root @ 192.0.2.1 (pts/0)", "alice @ 2001:db8::2 (pts/1)"}
				for i, host := range []string{"192.0.2.1", "2001:db8::2"} {
					rec := data[i*tc.lastlog.recordSize : (i+1)*tc.lastlog.recordSize]
					putLoginTestSeconds(rec[:tc.lastlog.timeSize], tc.sec+int64(i))
					copy(rec[tc.lastlog.lineOffset:tc.lastlog.hostOffset], "pts/"+string(rune('0'+i)))
					copy(rec[tc.lastlog.hostOffset:], host)
				}
				putLoginTestSeconds(data[3*tc.lastlog.recordSize:][:tc.lastlog.timeSize], tc.sec+3)
				names := map[int]string{0: "root", 1: "alice", 2: "never-logged-in"}
				if got := parseLastlogData(data[:l.recordSize-1], names, l); len(got) != 0 {
					t.Fatalf("short input decoded %d records", len(got))
				}
				got := parseLastlogData(data, names, l)
				if len(got) != len(want) {
					t.Fatalf("got %d records, want %d", len(got), len(want))
				}
				for i, e := range got {
					at := time.Unix(tc.sec+int64(i), 0).Format(time.DateTime)
					if e.Channel != "lastlog" || e.Detail != want[i] || e.Time != at {
						t.Errorf("record %d = %+v, want lastlog %q at %s", i, e, want[i], at)
					}
				}
			})
		})
	}
}

func TestParseUtmpMissingFile(t *testing.T) {
	if got := parseUtmp(filepath.Join(t.TempDir(), "missing")); len(got) != 0 {
		t.Fatalf("missing file decoded %d records", len(got))
	}
}

func putLoginTestSeconds(raw []byte, sec int64) {
	if len(raw) == 8 {
		binary.LittleEndian.PutUint64(raw, uint64(sec))
	} else {
		binary.LittleEndian.PutUint32(raw, uint32(sec))
	}
}
