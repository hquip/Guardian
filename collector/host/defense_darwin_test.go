package host

import (
	"testing"

	"guardian/model"
)

func TestParseDarwinDefenseStates(t *testing.T) {
	if _, ok := parseDarwinSIP("System Integrity Protection status: enabled.\n"); ok {
		t.Error("enabled SIP should not alert")
	}
	if it, ok := parseDarwinSIP("System Integrity Protection status: disabled.\n"); !ok || it.RiskLevel != model.RiskHigh {
		t.Fatalf("disabled SIP should be high: %+v", it)
	}
	if it, ok := parseDarwinSIP("System Integrity Protection status: unknown (Custom Configuration).\n"); !ok || it.RiskLevel != model.RiskMedium {
		t.Fatalf("custom SIP should be medium: %+v", it)
	}

	if _, ok := parseDarwinGatekeeper("assessments enabled\n"); ok {
		t.Error("enabled Gatekeeper should not alert")
	}
	if it, ok := parseDarwinGatekeeper("assessments disabled\n"); !ok || it.RiskLevel != model.RiskHigh {
		t.Fatalf("disabled Gatekeeper should be high: %+v", it)
	}

	if _, ok := parseDarwinALFState("1\n"); ok {
		t.Error("ALF=1 should not alert")
	}
	if it, ok := parseDarwinALFState("0\n"); !ok || it.RiskLevel != model.RiskMedium {
		t.Fatalf("ALF=0 should be medium: %+v", it)
	}

	if _, ok := parseDarwinFileVault("FileVault is On.\n"); ok {
		t.Error("FileVault On should not alert")
	}
	if it, ok := parseDarwinFileVault("FileVault is Off.\n"); !ok || it.RiskLevel != model.RiskLow {
		t.Fatalf("FileVault Off should be low: %+v", it)
	}
}
