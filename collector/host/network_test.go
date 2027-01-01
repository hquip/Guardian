package host

import (
	"testing"

	"guardian/model"
)

func TestScoreConnectionSuspiciousListener(t *testing.T) {
	loopbackBackdoor := model.Connection{
		Proto:     "tcp",
		LocalAddr: "127.0.0.1",
		LocalPort: 4444,
		Status:    "LISTEN",
	}
	scoreConnection(&loopbackBackdoor)
	if loopbackBackdoor.RiskLevel != model.RiskMedium || loopbackBackdoor.RiskScore < 30 {
		t.Errorf("127.0.0.1:4444 LISTEN 应报 Medium，得到 level=%s score=%d reasons=%v",
			loopbackBackdoor.RiskLevel, loopbackBackdoor.RiskScore, loopbackBackdoor.RiskReasons)
	}

	wildcardBackdoor := model.Connection{
		Proto:     "tcp",
		LocalAddr: "0.0.0.0",
		LocalPort: 4444,
		Status:    "LISTEN",
	}
	scoreConnection(&wildcardBackdoor)
	if wildcardBackdoor.RiskScore <= loopbackBackdoor.RiskScore {
		t.Errorf("0.0.0.0:4444(%d) 应高于 127.0.0.1:4444(%d)", wildcardBackdoor.RiskScore, loopbackBackdoor.RiskScore)
	}

	benignLoopback := model.Connection{
		Proto:     "tcp",
		LocalAddr: "127.0.0.1",
		LocalPort: 5432,
		Status:    "LISTEN",
	}
	scoreConnection(&benignLoopback)
	if benignLoopback.RiskScore != 0 || benignLoopback.RiskLevel != model.RiskInfo {
		t.Errorf("常规回环监听 127.0.0.1:5432 不应误报，得到 level=%s score=%d",
			benignLoopback.RiskLevel, benignLoopback.RiskScore)
	}
}
