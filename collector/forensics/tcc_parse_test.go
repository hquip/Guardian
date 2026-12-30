package forensics

import (
	"testing"

	"guardian/model"
)

func TestTCCFinding(t *testing.T) {
	str := func(s string) sqliteVal { return sqliteVal{Text: s} }
	num := func(n int64) sqliteVal { return sqliteVal{Int: n, IsInt: true} }
	for _, tt := range []struct {
		service, client string
		auth            int64
		legacy          bool
		want            model.RiskLevel
	}{
		{"SystemPolicyAllFiles", "com.example.app", 2, false, model.RiskMedium},
		{"Accessibility", "/private/tmp/agent", 2, false, model.RiskHigh},
		{"Microphone", "/usr/bin/python3.11", 2, false, model.RiskHigh},
		{"AppleEvents", "/Users/test/app", 2, false, model.RiskHigh},
		{"ScreenCapture", "com.example.app", 1, true, model.RiskLow},
		{"Accessibility", "com.apple.Finder", 2, false, ""},
		{"Camera", "/tmp/agent", 0, false, ""},
		{"Camera", "/tmp/agent", 1, false, ""},
		{"Documents", "/tmp/agent", 2, false, ""},
		{"Camera", "", 2, false, ""},
	} {
		row := sqliteRow{"service": str("kTCCService" + tt.service), "client": str(tt.client), "last_modified": num(123)}
		if tt.legacy {
			row["allowed"] = num(tt.auth)
		} else {
			row["auth_value"] = num(tt.auth)
		}
		item, ok := tccFinding(row, "TCC.db", "tester")
		if ok != (tt.want != "") || ok && (item.RiskLevel != tt.want || item.ModUnix != 123 || item.Location != "TCC.db" || item.User != "tester") {
			t.Errorf("%+v got %+v (%v)", tt, item, ok)
		}
	}
	if _, ok := tccFinding(nil, "", ""); ok {
		t.Fatal("empty row emitted finding")
	}
	if _, ok := tccFinding(sqliteRow{"auth_value": str("2"), "service": str("kTCCServiceCamera"), "client": str("/bin/sh")}, "", ""); ok {
		t.Fatal("invalid authorization type emitted finding")
	}
	db, err := openSQLite("testdata/chrome_history.db")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := parseTCC(db, "testdata/chrome_history.db", ""); err == nil {
		t.Fatal("missing access table accepted")
	}
}
