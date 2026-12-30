package collector

import "guardian/collector/shared"

const (
	psRiskHighMin     = shared.RiskHighMin
	psRiskMediumMin   = shared.RiskMediumMin
	filetimeEpochDiff = shared.FiletimeEpochDiff
)

var (
	levelFromScore             = shared.LevelFromScore
	matchAny                   = shared.MatchAny
	matchDomain                = shared.MatchDomain
	inTempDir                  = shared.InTempDir
	isPublicIP                 = shared.IsPublicIP
	minerNames                 = shared.MinerNames
	suspiciousCmd              = shared.SuspiciousCmd
	miningPorts                = shared.MiningPorts
	winSystemProcs             = shared.WinSystemProcs
	disguisedExecutable        = shared.DisguisedExecutable
	disguiseExt                = shared.DisguiseExt
	isPEExt                    = shared.IsPEExt
	peUnsigned                 = shared.PeUnsigned
	cloudMetadataIndicator     = shared.CloudMetadataIndicator
	redactCloudMetadataCommand = shared.RedactCloudMetadataCommand
	hiddenCommandMatcher       = shared.HiddenCommandMatcher
	filetimeToStr              = shared.FiletimeToStr
	filetimeToTime             = shared.FiletimeToTime
	filetimeUint64ToTime       = shared.FiletimeUint64ToTime
	fmtLocalTime               = shared.FmtLocalTime
	itoa                       = shared.Itoa
	isPrivateOrLoopback        = shared.IsPrivateOrLoopback
	riskRank                   = shared.RiskRank
	dedupPaths                 = shared.DedupPaths
	pathKey                    = shared.PathKey
	sensitivePaths             = shared.SensitivePaths
)

type riskAccumulator struct {
	score   int
	reasons []string
}

func (r *riskAccumulator) add(score int, reason string) {
	acc := shared.RiskAccumulator{Score: r.score, Reasons: r.reasons}
	acc.Add(score, reason)
	r.score, r.reasons = acc.Score, acc.Reasons
}

func (r *riskAccumulator) merge(score int, reasons []string) {
	acc := shared.RiskAccumulator{Score: r.score, Reasons: r.reasons}
	acc.Merge(score, reasons)
	r.score, r.reasons = acc.Score, acc.Reasons
}

func (r *riskAccumulator) result() (RiskLevel, int, []string) {
	acc := shared.RiskAccumulator{Score: r.score, Reasons: r.reasons}
	return acc.Result()
}
