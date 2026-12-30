package rules

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"guardian/model"
)

const MaxRuleFile = 4 << 20

type Issue struct {
	Source string
	Rule   string
	Reason string
}

type Imported struct {
	YARA        []*YARA
	Sigma       []*Sigma
	YARAIssues  []Issue
	SigmaIssues []Issue
}

func RecordIssues(scope model.SourceScope, issues []Issue) {
	for _, issue := range issues {
		source := issue.Source
		if issue.Rule != "" {
			source += " [" + issue.Rule + "]"
		}
		scope.Record(source, model.SourceUnsupported, 0, issue.Reason)
	}
}

func (i Issue) String() string {
	if i.Rule == "" {
		return fmt.Sprintf("%s: %s", i.Source, i.Reason)
	}
	return fmt.Sprintf("%s [%s]: %s", i.Source, i.Rule, i.Reason)
}

func StandardFormat(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yml", ".yaml":
		return "sigma"
	case ".yar", ".yara":
		return "yara"
	}
	return ""
}

func LoadStandard(path string) (out Imported, issues []Issue) {
	issues = Load(path, []string{".yml", ".yaml", ".yar", ".yara"}, func(source string, data []byte) []Issue {
		parsed := ParseStandard(source, data)
		out.Sigma = append(out.Sigma, parsed.Sigma...)
		out.SigmaIssues = append(out.SigmaIssues, parsed.SigmaIssues...)
		out.YARA = append(out.YARA, parsed.YARA...)
		out.YARAIssues = append(out.YARAIssues, parsed.YARAIssues...)
		return nil
	})
	return
}

func ParseStandard(source string, data []byte) (out Imported) {
	switch StandardFormat(source) {
	case "sigma":
		out.Sigma, out.SigmaIssues = ParseSigma(source, data)
	case "yara":
		out.YARA, out.YARAIssues = ParseYARA(source, data)
	}
	return
}

// Load reads a single rule file or walks a directory, visiting matching files.
func Load(path string, extensions []string, visit func(string, []byte) []Issue) (issues []Issue) {
	info, err := os.Stat(path)
	if err != nil {
		return []Issue{{Source: path, Reason: err.Error()}}
	}
	load := func(name string) {
		f, err := os.Open(name)
		if err == nil {
			defer f.Close()
			var data []byte
			data, err = io.ReadAll(io.LimitReader(f, MaxRuleFile+1))
			if err == nil {
				if len(data) > MaxRuleFile {
					err = fmt.Errorf("rule file exceeds %d bytes", MaxRuleFile)
				} else {
					issues = append(issues, visit(name, data)...)
					return
				}
			}
		}
		issues = append(issues, Issue{Source: name, Reason: err.Error()})
	}
	if info.Mode().IsRegular() {
		load(path)
		return
	}
	if !info.IsDir() {
		return []Issue{{Source: path, Reason: "not a regular file or directory"}}
	}
	var n int
	err = fs.WalkDir(os.DirFS(path), ".", func(name string, entry fs.DirEntry, err error) error {
		name = filepath.Join(path, filepath.FromSlash(name))
		if err != nil {
			issues = append(issues, Issue{Source: name, Reason: err.Error()})
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		for _, ext := range extensions {
			if strings.EqualFold(filepath.Ext(name), ext) {
				n++
				load(name)
				break
			}
		}
		return nil
	})
	if err != nil {
		issues = append(issues, Issue{Source: path, Reason: err.Error()})
	} else if n == 0 {
		issues = append(issues, Issue{Source: path, Reason: "no rule files found"})
	}
	return
}
