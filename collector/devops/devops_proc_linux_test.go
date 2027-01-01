//go:build linux

package devops

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"testing"
)

func TestJenkinsProcessHomeEnvironmentAndUIDFallback(t *testing.T) {
	proc := t.TempDir()
	home := t.TempDir()
	putFile(t, proc, "environ", "VALUE="+strings.Repeat("x", 5000)+"\x00HOME="+home+"\x00", 0600)
	if got := jenkinsProcessHome(proc); got != home {
		t.Errorf("process HOME = %q, want %q", got, home)
	}
	uid := strconv.Itoa(os.Getuid())
	u, err := user.LookupId(uid)
	if err != nil {
		t.Skipf("local UID lookup unavailable: %v", err)
	}
	putFile(t, proc, "environ", "UNRELATED=anything\x00", 0600)
	putFile(t, proc, "status", fmt.Sprintf("Name:\tjava\nUid:\t%s\t%s\t%s\t%s\n", uid, uid, uid, uid), 0600)
	if got := jenkinsProcessHome(proc); got != u.HomeDir {
		t.Errorf("process UID home = %q, want %q", got, u.HomeDir)
	}
}
