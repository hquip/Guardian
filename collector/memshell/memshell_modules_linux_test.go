package memshell

import (
	"fmt"
	"strings"
	"testing"

	"guardian/model"
)

func TestRuntimeMappedModules(t *testing.T) {
	const maps = `111-222 r-xp 0000 08:02 1 /tmp/with space/addon.node
222-333 r-xp 0000 08:02 1 /tmp/with space/addon.node
333-444 r-xp 0000 08:02 1 /dev/shm/hook.so.1
444-555 r-xp 0000 08:02 1 /usr/lib/deleted.so (deleted)
555-666 r-xp 0000 08:02 1 /var/tmp/loader.so
666-777 r-xp 0000 08:02 1 /usr/lib/legitimate.so.6
777-888 r-xp 0000 08:02 1 /tmpish/not-in-tmp.so
888-999 r--p 0000 08:02 1 /tmp/not-executed.so
999-aaa r-xp 0000 08:02 1 /tmp/not-a-module.so.bak
aaa-bbb r-xp 0000 08:02 1
`
	hits, state, detail := runtimeMappedModules(strings.NewReader(maps))
	if state != model.SourceRead || detail != "" || len(hits) != 4 {
		t.Fatalf("module scan: %v %q %q", hits, state, detail)
	}
	for i, want := range []string{"/tmp/with space/addon.node", "/dev/shm/hook.so.1", "/usr/lib/deleted.so", "/var/tmp/loader.so"} {
		if !strings.Contains(hits[i], want) {
			t.Errorf("hit %d = %q, want %q", i, hits[i], want)
		}
	}
	if hits, state, _ := runtimeMappedModules(strings.NewReader("")); len(hits) != 0 || state != model.SourceRead {
		t.Fatalf("empty mappings: %v %q", hits, state)
	}
	var many strings.Builder
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&many, "111-222 r-xp 0000 08:02 1 /tmp/addon%d.node\n", i)
	}
	if hits, state, _ := runtimeMappedModules(strings.NewReader(many.String())); len(hits) != 64 || state != model.SourceHitLimit {
		t.Fatalf("limited mappings: %d %q", len(hits), state)
	}
}
