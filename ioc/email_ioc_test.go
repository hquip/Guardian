package ioc

import (
	"testing"

	"guardian/model"
)

func TestAnnotateEventLogAttachmentSHA256(t *testing.T) {
	hash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	res := &model.ScanResult{
		EventLogs: []model.EventLogItem{
			{
				Channel:   "Email Phishing",
				Category:  "邮件钓鱼/伪造",
				Detail:    "file=sample.eml | attach=invoice.docm(sha256:" + hash + ")",
				RiskLevel: model.RiskLow,
				RiskScore: 15,
			},
		},
	}
	set := Parse(hash)
	hits := Annotate(res, set)
	if hits != 1 || res.EventLogs[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected IOC hash match on phishing EventLogItem, hits=%d item=%+v", hits, res.EventLogs[0])
	}

	// Sender-controlled EventLogItem.Detail text must NOT allow hash-based whitelist bypass.
	cleared := ApplyWhitelist(res, set)
	if cleared != 0 || res.EventLogs[0].RiskLevel != model.RiskHigh {
		t.Fatalf("ApplyWhitelist must not downgrade EventLogItem via Detail hash text, cleared=%d item=%+v", cleared, res.EventLogs[0])
	}
}
