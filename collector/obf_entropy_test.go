package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/collector/forensics"
	"guardian/collector/shared"
)

func TestPowerShellObfuscationRule(t *testing.T) {
	var rule ScanRule
	found := false
	for _, r := range builtinRules() {
		if r.Name == "PowerShell_Obfuscation" {
			rule = r
			found = true
			break
		}
	}
	if !found {
		t.Fatal("内置 PowerShell_Obfuscation 规则缺失")
	}
	content := []byte("$x = [System.Convert]::FromBase64String($b); IEX($x); Invoke-Expression $y")
	h, _ := matchRule(content, strings.ToLower(string(content)), rule)
	if h < rule.Threshold {
		t.Fatalf("混淆规则未达阈值: hits=%d threshold=%d", h, rule.Threshold)
	}
}

func TestSearchMemShellSigs(t *testing.T) {
	if len(shared.SearchMemShellSigs([]byte("....GodZilla....class...."))) == 0 {
		t.Fatal("未命中 Godzilla 内存马签名")
	}
	if len(shared.SearchMemShellSigs([]byte("xx class rebeyond.payload yy"))) == 0 {
		t.Fatal("未命中冰蝎(rebeyond)签名")
	}
	if hits := shared.SearchMemShellSigs([]byte("a normal java servlet app with filterchain and getRuntime")); len(hits) != 0 {
		t.Fatalf("正常 Web 内容误报: %v", hits)
	}
}

func TestFileEntropy(t *testing.T) {
	dir := t.TempDir()
	lowp := filepath.Join(dir, "low.bin")
	if err := os.WriteFile(lowp, make([]byte, 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	if e, ok := forensics.FileEntropy(lowp, 8192); !ok || e > 1.0 {
		t.Fatalf("全零文件应接近 0 熵, got=%v ok=%v", e, ok)
	}
	hi := make([]byte, 8192)
	for i := range hi {
		hi[i] = byte(i % 256) // 均匀分布 → 熵接近 8
	}
	hip := filepath.Join(dir, "hi.bin")
	if err := os.WriteFile(hip, hi, 0o644); err != nil {
		t.Fatal(err)
	}
	if e, ok := forensics.FileEntropy(hip, 8192); !ok || e < 7.9 {
		t.Fatalf("均匀分布文件应接近 8 熵, got=%v ok=%v", e, ok)
	}
}
