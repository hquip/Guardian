package rules

import (
	"strings"
	"testing"
)

func TestYARAStandard(t *testing.T) {
	input := "/* comment */ rule sample : test {\n" +
		"meta: description = \"demo\" score = 72\n" +
		"strings: $a1 = \"ABC\" ascii wide nocase fullword\n" +
		"$a2 = { FF A? [1-3] ( 20 | 30 31 ) }\n" +
		"$b = /sentinel[0-9]+/i $c = \"oo\" $d = \"reject\"\n" +
		"condition: uint16(0) == 0x5a4d and filesize < 1KB and all of ($a*) and $a1 at 3 and $b and #c == 2 and not $d\n}"
	r, skipped := ParseYARA("fixture.yar", []byte(input))
	if len(r) != 1 || len(skipped) > 0 || r[0].Meta["description"] != "demo" || r[0].Tags[0] != "test" {
		t.Fatalf("rules=%v skipped=%v", r, skipped)
	}
	body := "MZ a\x00B\x00C\x00 \xff\xaf\x00\x30\x31 SENTINEL2 ooo"
	if ok, evidence := r[0].Match([]byte(body)); !ok || len(evidence) != 4 {
		t.Fatalf("matched=%v evidence=%v", ok, evidence)
	}
	for _, negative := range []string{body[1:], body + " reject", strings.Replace(body, " a\x00", "x\x00a\x00", 1), strings.Replace(body, "ooo", "oo", 1), strings.Replace(body, "MZ ", "MZ  ", 1)} {
		if ok, _ := r[0].Match([]byte(negative)); ok {
			t.Errorf("unexpected match on %q", negative)
		}
	}
	if r[0].MemorySupported() {
		t.Fatal("file-only condition was enabled for chunked memory")
	}
}

func TestYARASkipsAndMemory(t *testing.T) {
	input := "import \"pe\"\n" +
		"rule skipped { condition: pe.is_pe }\n" +
		"rule unsupported { strings: $a = \"hi\" xor condition: $a }\n" +
		"rule supported { strings: $a = \"alpha\" $b = \"beta\" $c = \"gamma\" condition: 2 of them }\n"
	r, skipped := ParseYARA("fixture.yar", []byte(input))
	if len(r) != 1 || len(skipped) != 2 || skipped[0].Rule != "skipped" || skipped[1].Rule != "unsupported" {
		t.Fatalf("rules=%v skipped=%v", r, skipped)
	}
	m := r[0].NewMemory()
	m.Feed([]byte("alpha"))
	if yes, _ := m.Result(); yes {
		t.Fatal("threshold reached too early")
	}
	m.Feed([]byte("beta"))
	if yes, evidence := m.Result(); !yes || len(evidence) != 2 {
		t.Fatalf("match=%v evidence=%v", yes, evidence)
	}
	r, skipped = ParseYARA("global.yar", []byte("global rule gate { condition: false }\n"+input))
	if len(r) != 0 || len(skipped) != 4 {
		t.Fatalf("global gate was silently ignored: rules=%v skipped=%v", r, skipped)
	}
}
