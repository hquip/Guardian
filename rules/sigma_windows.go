package rules

import "slices"

func SigmaTaskSchedulerEventIDs() []int { return []int{106, 129, 140, 141, 142, 200} }

const (
	SigmaWindowsPowerShell        = "Microsoft-Windows-PowerShell/Operational"
	SigmaWindowsPowerShellCore    = "PowerShellCore/Operational"
	SigmaWindowsPowerShellClassic = "Windows PowerShell"
	SigmaPowerShellModuleID       = 4103
	SigmaPowerShellScriptID       = 4104
)

func SigmaPowerShellClassicIDs() []int { return []int{400, 403, 600, 800} }

var sigmaWindowsEvents = map[string][]int{
	"Security": {
		1102, 4624, 4625, 4648, 4656, 4662, 4663, 4672, 4688, 4698, 4699, 4702, 4719,
		4720, 4722, 4723, 4724, 4725, 4726, 4728, 4732, 4738, 4742, 4756, 4765, 4766,
		4768, 4769, 4771, 4776, 5136, 5140, 5145,
	},
	"System":                                         {104, 7045},
	"Application":                                    {1000, 1001, 1002, 1033, 1034, 1040, 1042},
	SigmaWindowsPowerShell:                           {SigmaPowerShellModuleID, SigmaPowerShellScriptID},
	SigmaWindowsPowerShellCore:                       {SigmaPowerShellModuleID, SigmaPowerShellScriptID},
	SigmaWindowsPowerShellClassic:                    SigmaPowerShellClassicIDs(),
	"Microsoft-Windows-Sysmon/Operational":           {1, 3, 7, 8, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22},
	"Microsoft-Windows-Windows Defender/Operational": {1116, 1117, 5001, 5007},
	"Microsoft-Windows-TaskScheduler/Operational":    SigmaTaskSchedulerEventIDs(),
	"Microsoft-Windows-WMI-Activity/Operational":     {5857, 5858, 5859, 5860, 5861},
}

func sigmaWindowsCollects(stream string, predicate sigmaPredicate) bool {
	for channel, ids := range sigmaWindowsEvents {
		for _, id := range ids {
			event := SigmaEvent{Channel: channel, EventID: id, schemaOnly: true}
			if slices.Contains(sigmaEventStreams(event), stream) && predicate(event)&sigmaTrue != 0 {
				return true
			}
		}
	}
	return false
}
