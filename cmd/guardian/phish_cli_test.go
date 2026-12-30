package main

import (
	"os"
	"path/filepath"
	"testing"

	"guardian/collector/email"
	"guardian/ioc"
	"guardian/model"
)

func TestPhishCLIRefusesOverwriteInputAndMatchesAttachmentURL(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "sample.eml")
	orig := []byte("From: a@corp.example\r\nSubject: Hi\r\n\r\nBody\r\n")
	if err := os.WriteFile(sample, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if runPhishScan(sample, "", true, sample) {
		t.Fatalf("expected runPhishScan to refuse overwriting input sample")
	}
	after, err := os.ReadFile(sample)
	if err != nil || string(after) != string(orig) {
		t.Fatalf("input sample was modified: err=%v content=%q", err, string(after))
	}

	// Attachment ExtractedURLs must be checked against IOC domains/IPs.
	analyses := []*email.EmailAnalysis{{
		SourcePath: sample,
		Format:     "document",
		Attachments: []email.AttachmentFinding{{
			Name:          "doc.docx",
			SHA256:        "0000000000000000000000000000000000000000000000000000000000000000",
			ExtractedURLs: []string{"http://evil-c2.example/stage.ps1"},
		}},
		RiskLevel: model.RiskInfo,
	}}
	set := ioc.Set{Domains: map[string]struct{}{"evil-c2.example": {}}}
	applyIOCToPhish(analyses, set)
	if analyses[0].RiskLevel != model.RiskHigh || analyses[0].Attachments[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected attachment URL IOC match to elevate risk to High, got %+v", analyses[0])
	}

	// Unrelated host or path-only mention must NOT match domain IOC.
	if hit := matchURLAgainstIOC("https://docs.corp.example/notes/evil-c2.example", set); hit != "" {
		t.Fatalf("path-only IOC mention should not match, got %q", hit)
	}
	if hit := matchURLAgainstIOC("https://not-evil-c2.example/page", set); hit != "" {
		t.Fatalf("unrelated hostname suffix should not match, got %q", hit)
	}
	if hit := matchURLAgainstIOC("https://sub.evil-c2.example/page", set); hit == "" {
		t.Fatalf("subdomain of IOC domain should match")
	}
	// UNC server host and uppercase IPv6 IOC must match.
	if hit := matchURLAgainstIOC(`\\evil-c2.example\share\payload.dll`, set); hit == "" {
		t.Fatalf("UNC target host should match domain IOC")
	}
	v6Set := ioc.Set{IPs: map[string]struct{}{"2001:DB8::1": {}}}
	if hit := matchURLAgainstIOC("http://[2001:db8::1]/stage", v6Set); hit == "" {
		t.Fatalf("uppercase IPv6 IOC should match lowercase IPv6 URL host")
	}
}
