package action

import (
	"errors"
	"net"
	"testing"

	gopsnet "github.com/shirou/gopsutil/v3/net"
)

func TestOTGuardBlocksActions(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		explicit  bool
	}{{"explicit", "", true}, {"environment", "1", false}, {"environment yes", " YeS ", false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GUARDIAN_OT_HOST", tc.env)
			SetOTGuard(tc.explicit, "test")
			t.Cleanup(func() { SetOTGuard(false, "") })
			if err := KillProcess(1); !errors.Is(err, ErrOTGuard) {
				t.Fatalf("KillProcess guard error = %v", err)
			}
			// Verify the guard independently before calling a mutating API.
			if enabled, _ := IsOTGuardEnabled(); !enabled {
				t.Fatal("isolation guard is not enabled")
			}
			if err := IsolateHost(); !errors.Is(err, ErrOTGuard) {
				t.Fatalf("IsolateHost guard error = %v", err)
			}
		})
	}
}

func TestOTGuardIgnoresLiveTCP2222(t *testing.T) {
	if detectLiveOTGuard() {
		t.Skip("host already has live OT indicators")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:2222")
	if err != nil {
		t.Skipf("cannot bind test port: %v", err)
	}
	defer listener.Close()
	sockets, err := gopsnet.Connections("all")
	if err != nil {
		t.Skipf("cannot inspect local socket table: %v", err)
	}
	for _, socket := range sockets {
		if socket.Type == 1 && socket.Laddr.Port == 2222 && socket.Status == "LISTEN" {
			if detectLiveOTGuard() {
				t.Fatal("TCP port 2222 incorrectly activated live OT protection")
			}
			return
		}
	}
	t.Skip("TCP test listener is not visible in the local socket table")
}

func TestOTGuardDetectsLiveLocalPort(t *testing.T) {
	t.Setenv("GUARDIAN_OT_HOST", "")
	SetOTGuard(false, "")
	listener, err := net.Listen("tcp4", "127.0.0.1:4840")
	if err != nil {
		t.Skipf("cannot bind test port: %v", err)
	}
	defer listener.Close()
	if err := KillProcess(1); !errors.Is(err, ErrOTGuard) {
		t.Fatalf("live guard error = %v", err)
	}
}
