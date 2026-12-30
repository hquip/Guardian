package offline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"guardian/collector/shared"
	ioc "guardian/ioc/indicators"
	"guardian/model"
)

const evidencePart = "离线证据包"

// EvidenceIntegrity summarizes package contents against the embedded manifest.
// Verification detects inconsistencies; it does not authenticate the manifest.
type EvidenceIntegrity struct {
	ManifestVerified bool     `json:"manifestVerified"`
	Listed           int      `json:"listed"`
	Verified         int      `json:"verified"`
	Mismatched       []string `json:"mismatched"`
	Missing          []string `json:"missing"`
	Unexpected       []string `json:"unexpected"`
	Unreadable       []string `json:"unreadable"`
}

type EvidenceAnalysisResult struct {
	Integrity         EvidenceIntegrity       `json:"integrity"`
	CollectionSources []model.SourceStatus    `json:"collectionSources"`
	Accounts          []model.AccountItem     `json:"accounts"`
	Persistence       []model.PersistenceItem `json:"persistence"`
	CmdHistory        []model.CmdHistoryItem  `json:"cmdHistory"`
	EventLogs         []model.EventLogItem    `json:"eventLogs"`
	RuleHits          []model.RuleHit         `json:"ruleHits"`
	Findings          []model.Finding         `json:"findings"`
}

type evidenceAnalysis struct {
	path, prefix string
	archive      *evidenceArchive
	out          EvidenceAnalysisResult
	statuses     []model.SourceStatus
}

// AnalyzeEvidencePackage checks and analyzes Guardian archives or extracted directories.
func AnalyzeEvidencePackage(path string, days int, iocDB *ioc.DB) (EvidenceAnalysisResult, []model.SourceStatus) {
	archive, err := openEvidenceArchive(path)
	a := evidenceAnalysis{path: path, archive: archive}
	if archive == nil {
		a.status("", model.DimIntegrity, 0, model.SourceError, err)
		return a.out, a.statuses
	}
	defer archive.close()
	a.status("", model.DimIntegrity, len(archive.entries), diskSourceState(err, len(archive.entries)), err)
	if err != nil && len(archive.entries) == 0 {
		return a.out, a.statuses
	}
	if _, ok := archive.entries["evidence/MANIFEST.txt"]; ok {
		a.prefix = "evidence/"
	} else if _, rooted := archive.entries["MANIFEST.txt"]; !rooted {
		for name := range archive.entries {
			if strings.HasPrefix(name, "evidence/") {
				a.prefix = "evidence/"
				break
			}
		}
	}
	names := make([]string, 0, len(archive.entries))
	for name := range archive.entries {
		names = append(names, name)
	}
	sort.Strings(names)
	a.verify(names, err)
	a.readCollectionSources()
	a.analyzeArtifacts(names, days, iocDB)
	sort.SliceStable(a.out.Findings, func(i, j int) bool { return a.out.Findings[i].RiskScore > a.out.Findings[j].RiskScore })
	return a.out, a.statuses
}

func (a *evidenceAnalysis) status(name, dim string, n int, state model.SourceState, err error) {
	source := a.path
	if name != "" {
		source += ":" + name
	}
	item := model.SourceStatus{Source: source, Dimension: dim, Part: evidencePart, Status: state, Count: n}
	if err != nil {
		item.Detail = err.Error()
	}
	a.statuses = append(a.statuses, item)
}

func (a *evidenceAnalysis) finding(category, title, name string, score int, reason string) {
	a.out.Findings = append(a.out.Findings, model.Finding{
		Category: category, Title: title, Source: a.path + ":" + name,
		RiskLevel: shared.LevelFromScore(score), RiskScore: score, RiskReasons: []string{reason}, Standalone: true,
	})
}

func (e evidenceEntry) read(limit int64) ([]byte, error) {
	r, err := e.open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, min(limit, e.size)+1))
	if int64(len(b)) > limit {
		return b[:limit], fmt.Errorf("evidence entry exceeds %d-byte read limit", limit)
	}
	if err == nil && int64(len(b)) != e.size {
		err = errors.New("evidence entry size changed")
	}
	return b, err
}

func (e evidenceEntry) hash() ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	r, err := e.open()
	if err != nil {
		return sum, err
	}
	defer r.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, e.size+1))
	if err == nil && n != e.size {
		err = errors.New("evidence entry size changed")
	}
	h.Sum(sum[:0])
	return sum, err
}

func evidenceManifest(data []byte) (map[string][sha256.Size]byte, error) {
	rows := make(map[string][sha256.Size]byte)
	var p dumpProblems
	heading := false
	for lineNo, raw := range bytes.Split(data, []byte{'\n'}) {
		line := strings.TrimSuffix(string(raw), "\r")
		if !heading {
			if line == "SHA256  文件" || line == "SHA256（每个文件的完整性哈希）  路径" {
				heading = true
			}
			continue
		}
		if line == "未完整读取/缺失来源清单（完整状态见 evidence/SOURCES.json）" {
			break
		}
		if line == "" {
			continue
		}
		if len(line) < 67 || line[64:66] != "  " {
			p.add(fmt.Errorf("invalid manifest row %d", lineNo+1))
			continue
		}
		var hash [sha256.Size]byte
		_, err := hex.Decode(hash[:], []byte(line[:64]))
		name := strings.TrimPrefix(line[66:], "/")
		_, duplicate := rows[name]
		if err != nil || !validEvidencePath(name) || name == "MANIFEST.txt" || duplicate {
			p.add(fmt.Errorf("invalid or duplicate manifest row %d", lineNo+1))
			continue
		}
		rows[name] = hash
	}
	if !heading || len(rows) == 0 {
		p.add(errors.New("manifest lacks a SHA256 heading or evidence entries"))
	}
	return rows, p.err()
}

func (a *evidenceAnalysis) verify(names []string, archiveErr error) {
	const maxManifest = 16 << 20
	name := a.prefix + "MANIFEST.txt"
	manifest, present := a.archive.entries[name]
	var manifestErr error
	var listing map[string][sha256.Size]byte
	if present {
		b, err := manifest.read(maxManifest)
		if err == nil {
			listing, err = evidenceManifest(b)
		}
		manifestErr = err
	} else {
		manifestErr = errors.New("MANIFEST.txt missing; integrity cannot be verified")
	}
	summary := &a.out.Integrity
	summary.Listed = len(listing)
	for _, full := range names {
		if full == name {
			continue
		}
		short, within := strings.CutPrefix(full, a.prefix)
		want, listed := listing[short]
		listed = listed && within
		if !listed && manifestErr == nil {
			summary.Unexpected = append(summary.Unexpected, full)
			a.finding(model.DimIntegrity, "Unexpected evidence file", full, 70, "file is not listed in MANIFEST.txt")
		}
		got, err := a.archive.entries[full].hash()
		switch {
		case err != nil:
			summary.Unreadable = append(summary.Unreadable, full)
			a.status(full, model.DimIntegrity, 0, model.SourceError, err)
		case listed && want != got:
			summary.Mismatched = append(summary.Mismatched, full)
			a.finding(model.DimIntegrity, "Evidence SHA-256 mismatch", full, 90, "file contents do not match MANIFEST.txt")
		case listed:
			summary.Verified++
		}
	}
	for short := range listing {
		full := a.prefix + short
		if _, found := a.archive.entries[full]; !found {
			summary.Missing = append(summary.Missing, full)
		}
	}
	sort.Strings(summary.Missing)
	for _, full := range summary.Missing {
		a.finding(model.DimIntegrity, "Manifest-listed file missing", full, 80, "listed entry could not be found in the package")
		a.status(full, model.DimIntegrity, 0, model.SourceError, errors.New("manifest-listed file missing"))
	}
	switch {
	case manifestErr != nil:
		state := model.SourcePartial
		if present && len(listing) == 0 {
			state = model.SourceError
		}
		a.status(name, model.DimIntegrity, summary.Verified, state, manifestErr)
	case archiveErr != nil || summary.Verified != summary.Listed || len(summary.Unexpected) != 0:
		a.status(name, model.DimIntegrity, summary.Verified, model.SourcePartial, errors.New("package contents could not be fully verified against the manifest"))
	default:
		summary.ManifestVerified = true
		a.status(name, model.DimIntegrity, summary.Verified, model.SourceRead, nil)
	}
}

var sourceEscapeSequence = regexp.MustCompile("(?:\x1b\\[|\u009b)[0-?]*[ -/]*[@-~]|(?:\x1b\\]|\u009d)[^\x07\x1b\u009c]*(?:\x07|\x1b\\\\|\u009c)|(?:\x1b[P^_X]|[\u0090\u0098\u009e\u009f])[^\x1b\u009c]*(?:\x1b\\\\|\u009c)|\x1b[ -/]*[@-Z\\\\-_]")

func cleanCollectionSourceField(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, sourceEscapeSequence.ReplaceAllString(s, ""))
}

func (a *evidenceAnalysis) readCollectionSources() {
	name := a.prefix + "SOURCES.json"
	entry, exists := a.archive.entries[name]
	if !exists {
		return
	}
	b, err := entry.read(16 << 20)
	if err == nil {
		err = json.Unmarshal(b, &a.out.CollectionSources)
	}
	if err != nil {
		a.out.CollectionSources = nil
		a.status(name, model.DimIntegrity, 0, model.SourceError, err)
		return
	}
	var invalid int
	for i := range a.out.CollectionSources {
		s := &a.out.CollectionSources[i]
		s.Dimension = cleanCollectionSourceField(s.Dimension)
		s.Part = cleanCollectionSourceField(s.Part)
		s.Source = cleanCollectionSourceField(s.Source)
		s.Detail = cleanCollectionSourceField(s.Detail)
		if !s.Valid() || s.Source == "" {
			invalid++
			continue
		}
		if s.Status != model.SourceRead {
			a.statuses = append(a.statuses, *s)
		}
	}
	if invalid != 0 {
		a.status(name, model.DimIntegrity, len(a.out.CollectionSources)-invalid, model.SourcePartial, fmt.Errorf("%d invalid collection source records", invalid))
	}
}
