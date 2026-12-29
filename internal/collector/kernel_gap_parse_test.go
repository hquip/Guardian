package collector

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseModulesDep(t *testing.T) {
	body := "kernel/net/foo-bar.ko.zst: kernel/dep.ko.xz\nkernel/dep.ko.xz:\nnot-a-module:\nmalformed\nupdates/demo.ko.gz:\n/unsafe/other.ko:"
	want := map[string]string{"foo_bar": "kernel/net/foo-bar.ko.zst", "dep": "kernel/dep.ko.xz", "demo": "updates/demo.ko.gz", "other": "/unsafe/other.ko"}
	if got := parseModulesDep(body); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := parseModulesDep(""); len(got) != 0 {
		t.Fatal(got)
	}
	if got := parseProcModules("demo 12 0 - Live 0x0\nloading 12 0 - Loading 0x0\ninvalid"); len(got) != 2 || !got["demo"] || got["loading"] {
		t.Fatal(got)
	}
}

func TestParseEbpfPrograms(t *testing.T) {
	j := `[{"id":7,"type":"kprobe","name":"odd","tag":"abcd","gpl_compatible":true,"uid":0,"pids":[{"pid":36,"comm":"demo"}]}, {"id":8,"type":"xdp"}]`
	txt := "7: kprobe name odd tag abcd gpl\n  loaded_at 2025-01-01 uid 0\n  pids demo(36)\n8: xdp"
	fromJSON, err := parseEbpfJSON(j)
	fromText := parseEbpfText(txt)
	if err != nil || len(fromJSON) != 2 || !reflect.DeepEqual(fromJSON, fromText) {
		t.Fatalf("JSON: %+v, text: %+v, err: %v", fromJSON, fromText, err)
	}
	if desc := fromJSON[0].describe(); !strings.Contains(desc, "pids=36(demo)") || !strings.Contains(desc, "uid=0") {
		t.Fatal(desc)
	}
	if got, err := parseEbpfJSON("[]"); err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, broken := range []string{"", "[", "[{}]", `{"error":"denied"}`} {
		if _, err := parseEbpfJSON(broken); err == nil {
			t.Fatalf("accepted %q", broken)
		}
	}
	if got := parseEbpfText("invalid\n  pids demo(36)\nnope: hook"); len(got) != 0 {
		t.Fatal(got)
	}
}
