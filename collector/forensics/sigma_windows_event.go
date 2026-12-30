package forensics

import (
	"strconv"
	"strings"

	"guardian/rules"
)

func sigmaWindowsEvent(channel, time, msg, provider string, id int, recordID uint64, data map[string]string) rules.SigmaEvent {
	fields := make(map[string]string, len(data)+5)
	for name, value := range data {
		if value != "" && value != "-" {
			fields[strings.ToLower(name)] = value
		}
	}
	if provider != "" {
		fields["provider_name"] = provider
	}
	if strings.EqualFold(channel, rules.SigmaWindowsPowerShellClassic) {
		for line := range strings.SplitSeq(fields["data"], "\n") {
			name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			switch name = strings.ToLower(name); name {
			case "hostname", "hostapplication", "hostversion", "engineversion", "providername":
				if ok && value != "" && fields[name] == "" {
					fields[name] = value
				}
			}
		}
	}
	if id == 4688 && strings.EqualFold(channel, "Security") {
		for name, mapped := range map[string]string{
			"image": "newprocessname", "parentimage": "parentprocessname", "processid": "newprocessid",
		} {
			if value := fields[mapped]; value != "" {
				fields[name] = value
			}
		}
		if user := fields["subjectusername"]; user != "" {
			if domain := fields["subjectdomainname"]; domain != "" {
				user = domain + "\\" + user
			}
			fields["user"] = user
		}
	}
	var recordKey string
	if recordID != 0 {
		recordKey = strconv.FormatUint(recordID, 10)
	}
	return rules.SigmaEvent{Channel: channel, Time: time, Message: msg, EventID: id, RecordKey: recordKey, Fields: fields}
}
