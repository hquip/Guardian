package forensics

import (
	"strings"

	"guardian/rules"
)

func sigmaWindowsEvent(channel, time, msg, provider string, id int, data map[string]string) rules.SigmaEvent {
	fields := make(map[string]string, len(data)+5)
	for name, value := range data {
		if value != "" && value != "-" {
			fields[strings.ToLower(name)] = value
		}
	}
	if provider != "" {
		fields["provider_name"] = provider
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
	return rules.SigmaEvent{Channel: channel, Time: time, Message: msg, EventID: id, Fields: fields}
}
