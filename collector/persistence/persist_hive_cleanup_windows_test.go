package persistence

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWinPersistStaleHiveMounts(t *testing.T) {
	session := strings.Repeat("A", 26)
	suffix := strings.Repeat("1", 32)
	liveOwner := "GuardianTmp_10_" + session + "_90_" + suffix
	liveLoader := "GuardianTmp_90_" + session + "_11_" + suffix
	regStillRunning := "GuardianTmp_90_" + session + "_12_" + suffix
	stale := "GuardianTmp_90_" + session + "_91_" + suffix
	legacy := "GuardianTmp_" + suffix
	names := []string{liveOwner, liveLoader, regStillRunning, stale, legacy, "GuardianTmp_Unknown", "S-1-5-21-1-2-3-4"}
	reg := windows.ProcessEntry32{ParentProcessID: 12}
	copy(reg.ExeFile[:], windows.StringToUTF16("reg.exe"))
	ps := windows.ProcessEntry32{}
	copy(ps.ExeFile[:], windows.StringToUTF16("PowerShell.EXE"))
	running := map[uint32]windows.ProcessEntry32{10: {}, 11: ps, 13: reg}

	if got := staleUserHiveMounts(names, running); !slices.Equal(got, []string{stale}) {
		t.Fatalf("stale mounts with live collectors: %q", got)
	}
	if got := staleUserHiveMounts(names, nil); !slices.Equal(got, names[:5]) {
		t.Fatalf("stale mounts without live collectors: %q", got)
	}
	if got := staleUserHiveMounts(nil, running); len(got) != 0 {
		t.Fatalf("unexpected stale mounts: %q", got)
	}
}

func TestWinPersistWaitHiveLoader(t *testing.T) {
	scratch := t.TempDir()
	if err := waitUserHiveLoader(scratch); err != nil {
		t.Fatalf("no fallback attempted: %v", err)
	}
	marker := filepath.Join(scratch, winHiveLoaderFile)
	if err := os.WriteFile(marker, []byte("invalid PID"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := waitUserHiveLoader(scratch); err == nil {
		t.Fatal("invalid loader PID did not report an error")
	}
}
