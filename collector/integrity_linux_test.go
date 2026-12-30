package collector

import (
	"path/filepath"
	"testing"
)

func TestIntegrityRPMSource(t *testing.T) {
	top := filepath.Join(t.TempDir(), "top")
	for _, tt := range []struct {
		name, output string
		exit, want   SourceState
		items        int
	}{
		{"clean", "", SourceRead, SourceRead, 0},
		{"missing RPM target", "missing     " + top, SourceNoPermission, SourceRead, 1},
		{"modified RPM target", "S.5....T.    " + top, SourceNoPermission, SourceRead, 1},
		{"optional target not installed", "error: file " + top + ": No such file or directory", SourceNoPermission, SourceRead, 0},
		{"RPM database denied", "error: cannot open Packages database in /var/lib/rpm", SourceNoPermission, SourceNoPermission, 0},
		{"unreadable target", "..?......    " + top, SourceNoPermission, SourceNoPermission, 0},
		{"unknown command failure", "", SourceNoPermission, SourceNoPermission, 0},
		{"timeout", "", SourceHitLimit, SourceHitLimit, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewSourceTracker()
			got := integrityRPM([]string{top}, tr.Scope(DimIntegrity, "测试"), func(_ string, args ...string) (string, SourceState, string) {
				if args[len(args)-1] != top {
					t.Fatalf("RPM did not receive missing target: %v", args)
				}
				return tt.output, tt.exit, tt.output
			})
			if len(got) != tt.items {
				t.Fatalf("findings = %+v, want %d", got, tt.items)
			}
			dbAssertState(t, tr.List(), "rpm -V", tt.want)
		})
	}
}
