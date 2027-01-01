package web

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
	"guardian/scan"
)

func TestTLSConfigValidation(t *testing.T) {
	if (TLSConfig{}).Enabled() {
		t.Fatal("empty TLSConfig should not be enabled")
	}
	cfg, fp, err := (TLSConfig{}).Build("127.0.0.1:8088")
	if err != nil || cfg != nil || fp != "" {
		t.Fatalf("empty Build = (%v, %q, %v), want nil", cfg, fp, err)
	}

	cases := []struct {
		name string
		cfg  TLSConfig
	}{
		{"only cert", TLSConfig{CertFile: "a.pem"}},
		{"only key", TLSConfig{KeyFile: "a.key"}},
		{"selfsigned with cert", TLSConfig{SelfSigned: true, CertFile: "a.pem", KeyFile: "a.key"}},
		{"missing files", TLSConfig{CertFile: filepath.Join(t.TempDir(), "none.pem"), KeyFile: filepath.Join(t.TempDir(), "none.key")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := tc.cfg.Build("127.0.0.1:8088"); err == nil {
				t.Fatalf("expected error for %+v", tc.cfg)
			}
		})
	}
}

func TestTLSConfigSelfSignedAndHTTPSServe(t *testing.T) {
	tlsCfg, fp, err := (TLSConfig{SelfSigned: true}).Build("127.0.0.1:8088")
	if err != nil {
		t.Fatalf("Build self-signed failed: %v", err)
	}
	if tlsCfg == nil || tlsCfg.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected MinVersion >= TLS 1.2, got %+v", tlsCfg)
	}
	// SHA-256 指纹格式：32 字节十六进制以冒号分隔（32*2 + 31 = 95 字符）。
	if len(fp) != 95 || strings.Count(fp, ":") != 31 {
		t.Fatalf("unexpected fingerprint format: %q", fp)
	}

	leaf, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse generated cert: %v", err)
	}
	hasLoopback := false
	for _, ip := range leaf.IPAddresses {
		if ip.String() == "127.0.0.1" {
			hasLoopback = true
		}
	}
	if !hasLoopback {
		t.Fatalf("generated cert missing 127.0.0.1 SAN: %v", leaf.IPAddresses)
	}

	// 验证真实 HTTPS 端到端请求与 Secure Cookie。
	s := NewServer()
	s.scanAll = func(scan.ScanOptions) model.ScanResult {
		return model.ScanResult{Host: model.HostInfo{Hostname: "tls-host"}}
	}
	s.SetAuthToken("secret-tok")

	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	defer ts.Close()

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	resp, err := client.Get(ts.URL + "/api/status?token=secret-tok")
	if err != nil {
		t.Fatalf("HTTPS GET failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	var tokenCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "guardian_token" {
			tokenCookie = c
		}
	}
	if tokenCookie == nil {
		t.Fatal("expected guardian_token cookie on query-token HTTPS auth")
	}
	if !tokenCookie.Secure || !tokenCookie.HttpOnly {
		t.Fatalf("HTTPS cookie must be Secure and HttpOnly: %+v", tokenCookie)
	}
}

func TestTLSConfigExternalKeyPair(t *testing.T) {
	generated, err := generateSelfSignedCert("guardian.local:8443")
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: generated.Certificate[0]})
	keyDER, err := x509.MarshalECPrivateKey(generated.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	tlsCfg, fp, err := (TLSConfig{CertFile: certPath, KeyFile: keyPath}).Build("guardian.local:8443")
	if err != nil {
		t.Fatalf("Build external pair failed: %v", err)
	}
	wantFP, err := certSHA256Fingerprint(generated)
	if err != nil {
		t.Fatal(err)
	}
	if fp != wantFP {
		t.Fatalf("fingerprint = %q, want %q", fp, wantFP)
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		t.Fatalf("MinVersion = %d, want >= TLS 1.2", tlsCfg.MinVersion)
	}
}
