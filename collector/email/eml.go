package email

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	maxMIMEDepth       = 4
	maxAttachmentBytes = 16 << 20
	maxBodyBytes       = 2 << 20
	maxMboxMessages    = 256
)

// EmailAnalysis holds the complete forensic analysis of a single email or standalone document.
type EmailAnalysis struct {
	SourcePath  string              `json:"sourcePath"`
	Format      string              `json:"format"`
	Headers     HeaderSummary       `json:"headers,omitempty"`
	Body        BodyAnalysis        `json:"body,omitempty"`
	Attachments []AttachmentFinding `json:"attachments,omitempty"`
	Truncated   bool                `json:"truncated,omitempty"`
	RiskLevel   model.RiskLevel     `json:"riskLevel"`
	RiskScore   int                 `json:"riskScore"`
	RiskReasons []string            `json:"riskReasons"`
}

// AttachmentFinding holds forensic findings for a single attachment or standalone document.
type AttachmentFinding struct {
	Name          string          `json:"name"`
	ContentType   string          `json:"contentType,omitempty"`
	Size          int             `json:"size"`
	SHA256        string          `json:"sha256"`
	NestedIn      string          `json:"nestedIn,omitempty"`
	Truncated     bool            `json:"truncated,omitempty"`
	RiskLevel     model.RiskLevel `json:"riskLevel"`
	RiskScore     int             `json:"riskScore"`
	RiskReasons   []string        `json:"riskReasons"`
	ExtractedURLs []string        `json:"extractedUrls,omitempty"`
}

// AnalyzeEML parses and scores a single RFC 5322 / MIME .eml message.
func AnalyzeEML(sourcePath string, raw []byte) (*EmailAnalysis, error) {
	return analyzeEMLDepth(sourcePath, raw, 0, "")
}

func analyzeEMLDepth(sourcePath string, raw []byte, depth int, nestedIn string) (*EmailAnalysis, error) {
	// Strip UTF-8 BOM if present.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if len(msg.Header) == 0 {
		return nil, fmt.Errorf("empty mail headers")
	}

	out := &EmailAnalysis{
		SourcePath: sourcePath,
		Format:     "eml",
		Headers:    ParseHeaders(msg.Header),
	}

	var acc shared.RiskAccumulator
	ScoreHeaders(out.Headers, &acc)

	var plainBuf, htmlBuf strings.Builder
	ct := msg.Header.Get("Content-Type")
	cte := msg.Header.Get("Content-Transfer-Encoding")
	cd := msg.Header.Get("Content-Disposition")
	bodyBytes, bodyTrunc := readAllLimited(msg.Body, phishMaxFileBytes)
	truncated := bodyTrunc

	walkMIMEPart(ct, cte, cd, bodyBytes, depth, nestedIn, &plainBuf, &htmlBuf, &out.Attachments, &truncated)

	out.Body = AnalyzeBody(plainBuf.String(), htmlBuf.String(), &acc)

	// Roll up attachment risks and truncation flags into the parent email.
	for _, att := range out.Attachments {
		if att.Truncated {
			truncated = true
		}
		if att.RiskScore > 0 {
			acc.Merge(att.RiskScore, att.RiskReasons)
		}
	}
	out.Truncated = truncated

	out.RiskLevel, out.RiskScore, out.RiskReasons = acc.Result()
	return out, nil
}

// AnalyzeMbox splits an mbox file on "From " envelope lines and analyzes each message.
// incompleteReason is non-empty when messages were capped, failed to parse, or scanner errored.
func AnalyzeMbox(sourcePath string, raw []byte) (results []*EmailAnalysis, incompleteReason string, err error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var cur bytes.Buffer
	var msgIdx, parseErrs int
	var capped bool
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		if len(results) >= maxMboxMessages {
			capped = true
			cur.Reset()
			return
		}
		msgIdx++
		label := fmt.Sprintf("%s#%d", sourcePath, msgIdx)
		res, perr := AnalyzeEML(label, cur.Bytes())
		if perr != nil {
			parseErrs++
		} else {
			res.Format = "mbox"
			results = append(results, res)
		}
		cur.Reset()
	}

	for scanner.Scan() {
		line := scanner.Bytes()
		if bytes.HasPrefix(line, []byte("From ")) && cur.Len() > 0 {
			flush()
			continue
		}
		if bytes.HasPrefix(line, []byte("From ")) && cur.Len() == 0 {
			continue
		}
		cur.Write(line)
		cur.WriteByte('\n')
	}
	flush()
	scanErr := scanner.Err()
	if len(results) == 0 {
		if scanErr != nil {
			return nil, "", scanErr
		}
		return nil, "", fmt.Errorf("no valid messages found in mbox")
	}
	var notes []string
	if capped {
		notes = append(notes, fmt.Sprintf("邮件数超过 %d 封上限", maxMboxMessages))
	}
	if parseErrs > 0 {
		notes = append(notes, fmt.Sprintf("%d 封邮件解析失败", parseErrs))
	}
	if scanErr != nil {
		notes = append(notes, "读取中断: "+scanErr.Error())
	}
	return results, strings.Join(notes, "；"), nil
}

func readAllLimited(r io.Reader, limit int64) ([]byte, bool) {
	b, _ := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return b[:limit], true
	}
	return b, false
}

func walkMIMEPart(contentType, transferEnc, contentDisp string, body []byte, depth int, nestedIn string, plainBuf, htmlBuf *strings.Builder, attachments *[]AttachmentFinding, truncated *bool) {
	if depth > maxMIMEDepth {
		*truncated = true
		return
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
		params = map[string]string{}
	}
	mediaType = strings.ToLower(mediaType)

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return
		}
		mr := multipart.NewReader(bytes.NewReader(body), boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			pBody, pTrunc := readAllLimited(part, maxAttachmentBytes)
			if pTrunc {
				*truncated = true
			}
			walkMIMEPart(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				pBody,
				depth+1,
				nestedIn,
				plainBuf,
				htmlBuf,
				attachments,
				truncated,
			)
			part.Close()
		}
		return
	}

	decoded := decodeTransferEncoding(transferEnc, body)
	filename := extractPartFilename(contentDisp, params)
	dispType, _, _ := mime.ParseMediaType(contentDisp)
	dispType = strings.ToLower(dispType)

	// Nested RFC 822 email attachment: inspect recursively!
	if mediaType == "message/rfc822" || strings.HasSuffix(strings.ToLower(filename), ".eml") {
		if depth < maxMIMEDepth {
			subLabel := filename
			if subLabel == "" {
				subLabel = "embedded.eml"
			}
			if sub, err := analyzeEMLDepth(subLabel, decoded, depth+1, joinNest(nestedIn, subLabel)); err == nil {
				if sub.Truncated {
					*truncated = true
				}
				if sub.RiskScore > 0 {
					*attachments = append(*attachments, AttachmentFinding{
						Name:        subLabel,
						ContentType: mediaType,
						Size:        len(decoded),
						SHA256:      sha256Hex(decoded),
						NestedIn:    nestedIn,
						Truncated:   sub.Truncated,
						RiskLevel:   sub.RiskLevel,
						RiskScore:   sub.RiskScore,
						RiskReasons: prefixReasons("内嵌邮件("+subLabel+")", sub.RiskReasons),
					})
				}
				return
			}
		}
	}

	isAttachment := dispType == "attachment" || filename != ""
	if !isAttachment && (mediaType == "text/plain" || mediaType == "text/html") {
		if mediaType == "text/plain" && plainBuf.Len() < maxBodyBytes {
			plainBuf.Write(decoded)
			plainBuf.WriteByte('\n')
		} else if mediaType == "text/html" && htmlBuf.Len() < maxBodyBytes {
			htmlBuf.Write(decoded)
			htmlBuf.WriteByte('\n')
		}
		return
	}

	if isAttachment || (mediaType != "text/plain" && mediaType != "text/html" && !strings.HasPrefix(mediaType, "image/")) {
		if filename == "" {
			filename = "unnamed-attachment"
		}
		att := AnalyzeAttachment(filename, mediaType, decoded, depth, nestedIn)
		*attachments = append(*attachments, att)
	}
}

func decodeTransferEncoding(enc string, raw []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		cleaned := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, raw)
		if out, err := base64.StdEncoding.DecodeString(string(cleaned)); err == nil {
			return out
		}
		if out, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(string(cleaned), "=")); err == nil {
			return out
		}
		return raw
	case "quoted-printable":
		if out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw))); err == nil {
			return out
		}
		return raw
	default:
		return raw
	}
}

func extractPartFilename(contentDisp string, ctParams map[string]string) string {
	if contentDisp != "" {
		if _, dp, err := mime.ParseMediaType(contentDisp); err == nil {
			if fn := DecodeHeaderValue(dp["filename"]); fn != "" {
				return fn
			}
		}
	}
	if fn := DecodeHeaderValue(ctParams["name"]); fn != "" {
		return fn
	}
	return ""
}

func joinNest(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + " -> " + child
}

func prefixReasons(prefix string, reasons []string) []string {
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		out = append(out, prefix+": "+r)
	}
	return out
}
