package collector

import (
	"guardian/collector/shared"
	"guardian/model"
)

type (
	RiskLevel          = model.RiskLevel
	ProcessInfo        = model.ProcessInfo
	Connection         = model.Connection
	PersistenceItem    = model.PersistenceItem
	AccountItem        = model.AccountItem
	EventLogItem       = model.EventLogItem
	FileTimelineItem   = model.FileTimelineItem
	WebLogItem         = model.WebLogItem
	TimelineEvent      = model.TimelineEvent
	CmdHistoryItem     = model.CmdHistoryItem
	IntegrityItem      = model.IntegrityItem
	RuleHitItem        = model.RuleHitItem
	Summary            = model.Summary
	HostInfo           = model.HostInfo
	MemShellItem       = model.MemShellItem
	ExecArtifactItem   = model.ExecArtifactItem
	NetReconItem       = model.NetReconItem
	ScanResult         = model.ScanResult
	CoverageItem       = model.CoverageItem
	RuntimeEnv         = model.RuntimeEnv
	TimedOutPart       = model.TimedOutPart
	UnsupportedPart    = model.UnsupportedPart
	SourceState        = model.SourceState
	SourceStatus       = model.SourceStatus
	SourceTracker      = model.SourceTracker
	SourceScope        = model.SourceScope
	loginIdentity      = model.LoginIdentity
	correlationFailure = model.LoginFailure
)

const (
	RiskInfo   = model.RiskInfo
	RiskLow    = model.RiskLow
	RiskMedium = model.RiskMedium
	RiskHigh   = model.RiskHigh

	DimProcess       = model.DimProcess
	DimMemShell      = model.DimMemShell
	DimNetwork       = model.DimNetwork
	DimPersistence   = model.DimPersistence
	DimAccounts      = model.DimAccounts
	DimLogAudit      = model.DimLogAudit
	DimFileTimeline  = model.DimFileTimeline
	DimWebLog        = model.DimWebLog
	DimCmdHistory    = model.DimCmdHistory
	DimIntegrity     = model.DimIntegrity
	DimRules         = model.DimRules
	DimExecArtifacts = model.DimExecArtifacts
	DimNetRecon      = model.DimNetRecon
	DimTimeline      = model.DimTimeline

	SourceRead         = model.SourceRead
	SourceNotFound     = model.SourceNotFound
	SourceNoPermission = model.SourceNoPermission
	SourceMissingDep   = model.SourceMissingDep
	SourceHitLimit     = model.SourceHitLimit
	SourceUnsupported  = model.SourceUnsupported
	SourceUnavailable  = model.SourceUnavailable

	coverageDone    = model.CoverageDone
	coverageSkipped = model.CoverageSkipped
	coverageNoPlat  = model.CoverageUnsupported
	coverageTimeout = model.CoverageTimeout

	envPhysical  = model.EnvPhysical
	envVirtual   = model.EnvVirtual
	envContainer = model.EnvContainer
	envWSL       = model.EnvWSL
	envUnknown   = model.EnvUnknown
)

func NewSourceTracker() *SourceTracker { return model.NewSourceTracker() }

func ClassifyFileErr(err error) (SourceState, bool) { return model.ClassifyFileErr(err) }

func SourceFor(dim, part string) SourceScope { return shared.SourceFor(dim, part) }

func RecordSource(s SourceStatus) { shared.RecordSource(s) }

func WithSourceTracker(t *SourceTracker, fn func()) { shared.WithSourceTracker(t, fn) }

func ContainsIP(text, ip string) bool { return shared.ContainsIP(text, ip) }
