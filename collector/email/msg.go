package email

import (
	"bytes"
	"fmt"
	"net/mail"
	"strings"

	"guardian/collector/shared"
)

// AnalyzeMSG parses a Microsoft Outlook .msg (OLE2/MAPI) file without external dependencies.
func AnalyzeMSG(sourcePath string, raw []byte) (*EmailAnalysis, error) {
	ole, err := OpenOLE2(raw)
	if err != nil {
		return nil, err
	}
	// Verify this OLE2 container actually looks like an Outlook MAPI message.
	var hasMAPI bool
	for _, e := range ole.Entries() {
		if strings.HasPrefix(e.Name, "__substg1.0_") || strings.HasPrefix(e.Name, "__properties_version1.0") {
			hasMAPI = true
			break
		}
	}
	if !hasMAPI {
		return nil, fmt.Errorf("OLE2 file is not an Outlook .msg container")
	}

	out := &EmailAnalysis{
		SourcePath: sourcePath,
		Format:     "msg",
	}

	// 1. Read transport headers (0x007D) if present — gives full SPF/DKIM/DMARC/Received chain!
	transportHeaders := readMAPIString(ole, "", "007D")
	if transportHeaders != "" {
		if msg, err := mail.ReadMessage(bytes.NewReader([]byte(transportHeaders + "\r\n\r\n"))); err == nil && len(msg.Header) > 0 {
			out.Headers = ParseHeaders(msg.Header)
		}
	}

	// 2. Fill any missing header fields from MAPI property streams.
	if out.Headers.Subject == "" {
		out.Headers.Subject = readMAPIString(ole, "", "0037")
	}
	if out.Headers.FromAddr == "" {
		senderEmail := readMAPIString(ole, "", "0C1F")
		if senderEmail == "" {
			senderEmail = readMAPIString(ole, "", "5D01")
		}
		senderName := readMAPIString(ole, "", "0C1A")
		if senderName != "" && senderEmail != "" {
			out.Headers.From = fmt.Sprintf("%s <%s>", senderName, senderEmail)
		} else if senderEmail != "" {
			out.Headers.From = senderEmail
		} else {
			out.Headers.From = senderName
		}
		out.Headers.FromDisplay, out.Headers.FromAddr = parseSingleAddress(out.Headers.From)
		out.Headers.FromDomain = emailDomain(out.Headers.FromAddr)
	}
	if out.Headers.To == "" {
		out.Headers.To = readMAPIString(ole, "", "0E04")
	}
	if out.Headers.MessageID == "" {
		out.Headers.MessageID = readMAPIString(ole, "", "1035")
	}

	var acc shared.RiskAccumulator
	ScoreHeaders(out.Headers, &acc)

	// 3. Extract plain text (0x1000) and HTML body (0x1013).
	plainBody := readMAPIString(ole, "", "1000")
	htmlBody := readMAPIString(ole, "", "1013")
	if htmlBody == "" {
		if b := readMAPIBinary(ole, "", "1013"); len(b) > 0 {
			htmlBody = string(b)
		}
	}
	out.Body = AnalyzeBody(plainBody, htmlBody, &acc)

	// 4. Extract attachments from __attach_version1.0_#XXXXXXXX storages.
	attachStorages := make(map[string]bool)
	for _, e := range ole.Entries() {
		if e.Type == ole2ObjStorage && strings.HasPrefix(strings.ToLower(e.Name), "__attach_version1.0_#") {
			attachStorages[e.Path] = true
		}
	}
	for storage := range attachStorages {
		name := readMAPIString(ole, storage, "3707") // PR_ATTACH_LONG_FILENAME
		if name == "" {
			name = readMAPIString(ole, storage, "3704") // PR_ATTACH_FILENAME
		}
		if name == "" {
			name = readMAPIString(ole, storage, "3001") // PR_DISPLAY_NAME
		}
		if name == "" {
			name = "msg-attachment"
		}
		mimeType := readMAPIString(ole, storage, "370E") // PR_ATTACH_MIME_TAG
		data := readMAPIBinary(ole, storage, "3701")     // PR_ATTACH_DATA_BIN
		if len(data) == 0 {
			continue
		}
		att := AnalyzeAttachment(name, mimeType, data, 1, "")
		out.Attachments = append(out.Attachments, att)
		if att.Truncated {
			out.Truncated = true
		}
		if att.RiskScore > 0 {
			acc.Merge(att.RiskScore, att.RiskReasons)
		}
	}

	out.RiskLevel, out.RiskScore, out.RiskReasons = acc.Result()
	return out, nil
}

// readMAPIString reads a MAPI property stream: prefers Unicode (001F), falls back to ASCII (001E).
func readMAPIString(ole *OLE2, storage, propTag string) string {
	prefix := "__substg1.0_" + strings.ToUpper(propTag)
	if storage != "" {
		prefix = storage + "/" + prefix
	}
	if e, ok := ole.FindStream(prefix + "001F"); ok {
		if b, err := ole.ReadStream(e); err == nil && len(b) > 0 {
			return strings.TrimSpace(decodeUTF16LE(b))
		}
	}
	if e, ok := ole.FindStream(prefix + "001E"); ok {
		if b, err := ole.ReadStream(e); err == nil && len(b) > 0 {
			return strings.TrimSpace(string(bytes.TrimRight(b, "\x00")))
		}
	}
	return ""
}

// readMAPIBinary reads a MAPI binary property stream (type 0102).
func readMAPIBinary(ole *OLE2, storage, propTag string) []byte {
	prefix := "__substg1.0_" + strings.ToUpper(propTag)
	if storage != "" {
		prefix = storage + "/" + prefix
	}
	if e, ok := ole.FindStream(prefix + "0102"); ok {
		if b, err := ole.ReadStream(e); err == nil {
			return b
		}
	}
	return nil
}
