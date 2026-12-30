package collector

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditRootCertificatesByFingerprint(t *testing.T) {
	makeCert := func(serial int64) (string, string) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Example stock name"}, IsCA: true}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), fmt.Sprintf("%x", sha256.Sum256(der))
	}
	root := t.TempDir()
	stock, _ := makeCert(1)
	untrusted, fingerprint := makeCert(2)
	writeLinuxGapFixture(t, root, "refs/stock.crt", stock)
	writeLinuxGapFixture(t, root, "refs/added.crt", untrusted)
	writeLinuxGapFixture(t, root, "local/duplicate.pem", stock)
	writeLinuxGapFixture(t, root, "local/untrusted.crt", untrusted)
	writeLinuxGapFixture(t, root, "local/invalid.crt", "-----BEGIN CERTIFICATE-----\neA==\n-----END CERTIFICATE-----\n")
	writeLinuxGapFixture(t, root, "bundle.pem", stock+untrusted+untrusted)
	writeLinuxGapFixture(t, root, "stock.pem", stock)
	writeLinuxGapFixture(t, root, "hashed/abcdef01.1", untrusted)
	writeLinuxGapFixture(t, root, "hashed/abcdef02.2", untrusted)
	writeLinuxGapFixture(t, root, "hashed/ignored.pem", "invalid")
	writeLinuxGapFixture(t, root, "hashed/ignored.0", "invalid")
	writeLinuxGapFixture(t, root, "hashed/abcdef05.r0", "invalid")
	if err := os.Symlink("../refs/stock.crt", filepath.Join(root, "hashed", "abcdef03.0")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../refs/missing.crt", filepath.Join(root, "hashed", "abcdef04.0")); err != nil {
		t.Fatal(err)
	}
	paths := rootCertSources{
		referenceDirs: []string{filepath.Join(root, "refs")},
		bundles:       []string{filepath.Join(root, "bundle.pem"), filepath.Join(root, "stock.pem")},
		localDirs:     []string{filepath.Join(root, "local"), filepath.Join(root, "missing")},
		hashedDirs:    []string{filepath.Join(root, "hashed")},
	}
	tracker := NewSourceTracker()
	src := tracker.Scope(DimPersistence, rootCertCategory)
	verify := func(path string, _ SourceScope) pkgFileStatus {
		if filepath.Base(path) == "stock.crt" {
			return pkgVerified
		}
		return pkgUnowned
	}
	items := auditRootCertificates(paths, src, verify)
	if len(items) != 3 {
		t.Fatalf("audit must flag the untrusted fingerprint only once per source: %+v", items)
	}
	for _, item := range items {
		if item.Category != rootCertCategory || item.RiskScore < 65 || !strings.Contains(item.Command, fingerprint) ||
			!strings.Contains(item.Command, "Subject=") || !strings.Contains(item.Command, "Issuer=") {
			t.Errorf("missing fingerprint evidence: %+v", item)
		}
	}
	dbAssertState(t, tracker.List(), filepath.Join(root, "local/invalid.crt"), SourceNoPermission)
	dbAssertState(t, tracker.List(), filepath.Join(root, "missing"), SourceNotFound)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef03.0"), SourceRead)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef04.0"), SourceNotFound)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef01.1"), SourceRead)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef02.2"), SourceRead)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed"), SourceRead)
	paths.localDirs = nil
	tracker = NewSourceTracker()
	src = tracker.Scope(DimPersistence, rootCertCategory)
	if got := auditRootCertificates(paths, src, unknownFixturePackage); len(got) != 0 {
		t.Fatalf("unreadable reference must not classify the entire stock store as untrusted: %+v", got)
	}
	dbAssertState(t, tracker.List(), "根证书软件包指纹参考", SourceMissingDep)

	const header = "[p11-kit-object-v1]\n"
	p11 := filepath.Join(root, "bundle.p11-kit")
	verifyP11 := func(path string, _ SourceScope) pkgFileStatus {
		if path != p11 {
			t.Fatalf("unexpected reference %s", path)
		}
		return pkgVerified
	}
	paths = rootCertSources{referenceFiles: []string{p11}, bundles: []string{filepath.Join(root, "bundle.pem")}}
	for _, tt := range []struct {
		name, body string
		state      SourceState
		findings   int
	}{
		{"trusted only", header + "trusted: true\n" + stock + header + "x-distrusted: true\n" + untrusted, SourceRead, 1},
		{"no trusted objects", header + untrusted, SourceNoPermission, 0},
		{"malformed trusted object", header + "trusted: true\n" + stock + header + "trusted: true\ninvalid\n", SourceNoPermission, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			writeLinuxGapFixture(t, root, "bundle.p11-kit", tt.body)
			tr := NewSourceTracker()
			got := auditRootCertificates(paths, tr.Scope(DimPersistence, rootCertCategory), verifyP11)
			if len(got) != tt.findings {
				t.Fatalf("got %+v; want %d findings", got, tt.findings)
			}
			dbAssertState(t, tr.List(), "根证书参考: "+p11, tt.state)
		})
	}
}
