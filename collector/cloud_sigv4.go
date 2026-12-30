package collector

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type cloudCredentials struct{ key, secret, token string }

func cloudAWSQuery(q url.Values) string {
	return strings.ReplaceAll(q.Encode(), "+", "%20")
}

func cloudAWSPath(path string) string {
	const digits = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/-._~", rune(c)) {
			out.WriteByte(c)
		} else {
			out.WriteByte('%')
			out.WriteByte(digits[c>>4])
			out.WriteByte(digits[c&15])
		}
	}
	return out.String()
}

func cloudSHA256(data string) string {
	digest := sha256.Sum256([]byte(data))
	return hex.EncodeToString(digest[:])
}

func cloudMAC(algorithm func() hash.Hash, key []byte, value string) []byte {
	m := hmac.New(algorithm, key)
	m.Write([]byte(value))
	return m.Sum(nil)
}

func cloudAWSSign(r *http.Request, cred cloudCredentials, region, service string, now time.Time) {
	ts := now.UTC().Format("20060102T150405Z")
	payload := cloudSHA256("")
	r.Header.Set("X-Amz-Date", ts)
	r.Header.Set("X-Amz-Content-Sha256", payload)
	signed := "host;x-amz-content-sha256;x-amz-date"
	headers := "host:" + r.URL.Host + "\nx-amz-content-sha256:" + payload + "\nx-amz-date:" + ts + "\n"
	if account := r.Header.Get("X-Amz-Account-Id"); account != "" {
		signed = "host;x-amz-account-id;x-amz-content-sha256;x-amz-date"
		headers = "host:" + r.URL.Host + "\nx-amz-account-id:" + account + "\nx-amz-content-sha256:" + payload + "\nx-amz-date:" + ts + "\n"
	}
	if cred.token != "" {
		r.Header.Set("X-Amz-Security-Token", cred.token)
		signed += ";x-amz-security-token"
		headers += "x-amz-security-token:" + cred.token + "\n"
	}
	path := r.URL.EscapedPath()
	if service != "s3" {
		path = cloudAWSPath(path)
	}
	canonical := strings.Join([]string{r.Method, path, r.URL.RawQuery, headers, signed, payload}, "\n")
	scope := ts[:8] + "/" + region + "/" + service + "/aws4_request"
	msg := "AWS4-HMAC-SHA256\n" + ts + "\n" + scope + "\n" + cloudSHA256(canonical)
	key := cloudMAC(sha256.New, []byte("AWS4"+cred.secret), ts[:8])
	key = cloudMAC(sha256.New, key, region)
	key = cloudMAC(sha256.New, key, service)
	key = cloudMAC(sha256.New, key, "aws4_request")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+cred.key+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(cloudMAC(sha256.New, key, msg)))
}
