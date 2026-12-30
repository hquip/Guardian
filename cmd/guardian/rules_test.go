package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRulesPath(t *testing.T) {
	root := t.TempDir()
	sigma := filepath.Join(root, "sample.YAML")
	yara := filepath.Join(root, "sample.yar")
	legacy := filepath.Join(root, "legacy.txt")
	const legacyRule = "[test|fixture|1]\nstr:fixture"
	for path, data := range map[string]string{
		sigma:  "title: fixture\nlogsource: {category: webserver}\ndetection: {selection: {cs-uri: /fixture}, condition: selection}",
		yara:   "rule fixture { condition: true }",
		legacy: legacyRule,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		path, text  string
		sigma, yara int
	}{{root, "", 1, 1}, {sigma, "", 1, 0}, {yara, "", 0, 1}, {legacy, legacyRule, 0, 0}} {
		t.Run(filepath.Base(tc.path), func(t *testing.T) {
			data, imported, issues, err := loadRulesPath(tc.path)
			if err != nil || len(issues)+len(imported.SigmaIssues)+len(imported.YARAIssues) != 0 ||
				string(data) != tc.text || len(imported.Sigma) != tc.sigma || len(imported.YARA) != tc.yara {
				t.Fatalf("data=%q imported=%+v issues=%v err=%v", data, imported, issues, err)
			}
		})
	}
}

func TestLoadRulesPathSimplifiedStandardExtensions(t *testing.T) {
	root := t.TempDir()
	const simplified = "# fixture\n[legacy|fixture|1]\nstr:fixture\n"
	for _, ext := range []string{".yar", ".yml"} {
		path := filepath.Join(root, "simplified"+ext)
		if err := os.WriteFile(path, []byte(simplified), 0600); err != nil {
			t.Fatal(err)
		}
		data, imported, issues, err := loadRulesPath(path)
		if err != nil || string(data) != simplified || len(issues)+len(imported.SigmaIssues)+len(imported.YARAIssues) != 0 ||
			len(imported.Sigma)+len(imported.YARA) != 0 {
			t.Fatalf("%s: legacy=%q imported=%+v issues=%v err=%v", ext, data, imported, issues, err)
		}
	}
}

func TestLoadRulesPathRejectsBlankSimplifiedPatterns(t *testing.T) {
	for _, pattern := range []string{"str:", "hex:", "re:"} {
		t.Run(pattern, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "blank.yar")
			if err := os.WriteFile(path, []byte("[legacy|fixture|1]\n"+pattern+" \t\n"), 0600); err != nil {
				t.Fatal(err)
			}
			data, imported, issues, err := loadRulesPath(path)
			if err != nil || data != nil || len(issues) != 0 || len(imported.YARA) != 0 || len(imported.YARAIssues) == 0 {
				t.Fatalf("legacy=%q imported=%+v issues=%v err=%v", data, imported, issues, err)
			}
		})
	}
}
