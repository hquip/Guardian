package shared

import "testing"

func TestMacRiskyUserTempPath(t *testing.T) {
	for _, root := range []string{"/var/folders", "/private/var/folders", "/System/Volumes/Data/private/var/folders"} {
		for _, tc := range []struct {
			suffix string
			want   bool
		}{
			{"/ab/userhash/T/helper", true},
			{"/ab/userhash/C/helper", false},
			{"/ab/userhash/C/T/helper", false},
			{"/ab/userhash/T/../C/helper", false},
		} {
			if p := root + tc.suffix; MacRiskyExecutionPath(p) != tc.want {
				t.Errorf("MacRiskyExecutionPath(%q) != %v", p, tc.want)
			}
		}
	}
}
