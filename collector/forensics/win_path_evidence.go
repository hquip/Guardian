package forensics

import (
	"encoding/xml"
	"io"
	"strconv"
	"strings"

	"guardian/model"
)

func windowsPathEvidence(channel string, id int, data map[string]string) *model.WindowsEventEvidence {
	field := func(key string) string {
		value := strings.TrimSpace(data[key])
		if value == "-" {
			return ""
		}
		return value
	}
	pid := func(key string) int32 {
		value := field(key)
		base := 10
		if strings.HasPrefix(strings.ToLower(value), "0x") {
			base, value = 16, value[2:]
		}
		n, _ := strconv.ParseUint(value, base, 31)
		return int32(n)
	}
	w := &model.WindowsEventEvidence{}
	switch channel {
	case "Security":
		switch id {
		case 4688:
			w.PID, w.ParentPID = pid("NewProcessId"), pid("ProcessId")
			if w.ParentPID == 0 {
				w.ParentPID = pid("ParentProcessId")
			}
			w.Image, w.Command = field("NewProcessName"), field("CommandLine")
			w.ParentImage = field("ParentProcessName")
			w.User, w.Domain, w.SID = field("TargetUserName"), field("TargetDomainName"), field("TargetUserSid")
			w.LogonID = field("TargetLogonId")
			if w.User == "" || w.SID == "S-1-0-0" {
				w.User, w.Domain, w.SID = field("SubjectUserName"), field("SubjectDomainName"), field("SubjectUserSid")
				w.LogonID = field("SubjectLogonId")
			}
		case 4624, 4625:
			w.User, w.Domain, w.SID = field("TargetUserName"), field("TargetDomainName"), field("TargetUserSid")
			w.LogonID = field("TargetLogonId")
		case 4720:
			w.User, w.Domain, w.SID = field("TargetUserName"), field("TargetDomainName"), field("TargetSid")
		case 4732:
			w.User, w.SID = field("MemberName"), field("MemberSid")
		case 4698, 4702:
			w.Object = field("TaskName")
			body := field("TaskContentNew")
			if body == "" {
				body = field("TaskContent")
			}
			var task struct {
				Actions []struct {
					Command   string
					Arguments string
				} `xml:"Actions>Exec"`
			}
			decoder := xml.NewDecoder(strings.NewReader(body))
			decoder.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
				// EventData is already decoded to Unicode; the task XML can still declare UTF-16.
				if strings.EqualFold(charset, "UTF-16") {
					return input, nil
				}
				return nil, xml.UnmarshalError("unsupported task XML encoding: " + charset)
			}
			if decoder.Decode(&task) == nil {
				for _, action := range task.Actions {
					w.Command += ` "` + strings.Trim(action.Command, `"`) + `" ` + action.Arguments
				}
			}
		default:
			return nil
		}
	case "System":
		if id != 7045 {
			return nil
		}
		w.Object, w.Command = field("ServiceName"), field("ImagePath")
	case winExtSysmon:
		switch id {
		case 1:
			w.PID, w.ParentPID = pid("ProcessId"), pid("ParentProcessId")
			w.ProcessGUID, w.ParentGUID = field("ProcessGuid"), field("ParentProcessGuid")
			w.ParentImage = field("ParentImage")
			w.Image, w.Command, w.User = field("Image"), field("CommandLine"), field("User")
		case 3:
			w.PID, w.Image, w.ProcessGUID = pid("ProcessId"), field("Image"), field("ProcessGuid")
			w.Endpoint = field("DestinationIp")
			port, _ := strconv.ParseUint(field("DestinationPort"), 10, 16)
			w.Port = uint16(port)
		case 13:
			object := field("TargetObject")
			key, tail, ok := strings.Cut(strings.ToLower(object), `\currentversion\`)
			if !ok || !(strings.HasSuffix(key, `\software\microsoft\windows`) || strings.HasSuffix(key, `\software\wow6432node\microsoft\windows`)) {
				return nil
			}
			runKey, name, ok := strings.Cut(tail, `\`)
			if !ok || name == "" || (runKey != "run" && runKey != "runonce") {
				return nil
			}
			w.Object, w.Command = object, field("Details")
		default:
			return nil
		}
	default:
		return nil
	}
	if *w == (model.WindowsEventEvidence{}) {
		return nil
	}
	return w
}
