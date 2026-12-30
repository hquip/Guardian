package host

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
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
	tracker := model.NewSourceTracker()
	src := tracker.Scope(model.DimPersistence, RootCertCategory)
	verify := func(path string, _ model.SourceScope) shared.PkgFileStatus {
		if filepath.Base(path) == "stock.crt" {
			return shared.PkgVerified
		}
		return shared.PkgUnowned
	}
	items := auditRootCertificates(paths, src, verify)
	if len(items) != 3 {
		t.Fatalf("audit must flag the untrusted fingerprint only once per source: %+v", items)
	}
	for _, item := range items {
		if item.Category != RootCertCategory || item.RiskScore < 65 || !strings.Contains(item.Command, fingerprint) ||
			!strings.Contains(item.Command, "Subject=") || !strings.Contains(item.Command, "Issuer=") {
			t.Errorf("missing fingerprint evidence: %+v", item)
		}
	}
	dbAssertState(t, tracker.List(), filepath.Join(root, "local/invalid.crt"), model.SourceNoPermission)
	dbAssertState(t, tracker.List(), filepath.Join(root, "missing"), model.SourceNotFound)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef03.0"), model.SourceRead)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef04.0"), model.SourceNotFound)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef01.1"), model.SourceRead)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed", "abcdef02.2"), model.SourceRead)
	dbAssertState(t, tracker.List(), filepath.Join(root, "hashed"), model.SourceRead)
	paths.localDirs = nil
	tracker = model.NewSourceTracker()
	src = tracker.Scope(model.DimPersistence, RootCertCategory)
	if got := auditRootCertificates(paths, src, unknownFixturePackage); len(got) != 0 {
		t.Fatalf("unreadable reference must not classify the entire stock store as untrusted: %+v", got)
	}
	dbAssertState(t, tracker.List(), "根证书软件包指纹参考", model.SourceMissingDep)

	const header = "[p11-kit-object-v1]\n"
	p11 := filepath.Join(root, "bundle.p11-kit")
	verifyP11 := func(path string, _ model.SourceScope) shared.PkgFileStatus {
		if path != p11 {
			t.Fatalf("unexpected reference %s", path)
		}
		return shared.PkgVerified
	}
	paths = rootCertSources{referenceFiles: []string{p11}, bundles: []string{filepath.Join(root, "bundle.pem")}}
	for _, tt := range []struct {
		name, body string
		state      model.SourceState
		findings   int
	}{
		{"trusted only", header + "trusted: true\n" + stock + header + "x-distrusted: true\n" + untrusted, model.SourceRead, 1},
		{"no trusted objects", header + untrusted, model.SourceNoPermission, 0},
		{"malformed trusted object", header + "trusted: true\n" + stock + header + "trusted: true\ninvalid\n", model.SourceNoPermission, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			writeLinuxGapFixture(t, root, "bundle.p11-kit", tt.body)
			tr := model.NewSourceTracker()
			got := auditRootCertificates(paths, tr.Scope(model.DimPersistence, RootCertCategory), verifyP11)
			if len(got) != tt.findings {
				t.Fatalf("got %+v; want %d findings", got, tt.findings)
			}
			dbAssertState(t, tr.List(), "根证书参考: "+p11, tt.state)
		})
	}
}

func TestP11RootServerPurposes(t *testing.T) {
	server := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	email := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
	code := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	for _, tt := range []struct {
		name     string
		embedded []x509.ExtKeyUsage
		attached []asn1.ObjectIdentifier
		want     int
	}{
		{"unrestricted", nil, nil, 1},
		{"embedded server", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil, 1},
		{"embedded email", []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, nil, 0},
		{"attached email", nil, []asn1.ObjectIdentifier{email}, 0},
		{"attached code signing", nil, []asn1.ObjectIdentifier{code}, 0},
		{"attached mixed", nil, []asn1.ObjectIdentifier{email, server}, 1},
		{"attached restriction overrides embedded server", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []asn1.ObjectIdentifier{code}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), ExtKeyUsage: tt.embedded}
			der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
			if err != nil {
				t.Fatal(err)
			}
			const header = "[p11-kit-object-v1]\n"
			body := header + "trusted: true\n" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			if tt.attached != nil {
				keyDER, err := x509.MarshalPKIXPublicKey(pub)
				if err != nil {
					t.Fatal(err)
				}
				eku, err := asn1.Marshal(tt.attached)
				if err != nil {
					t.Fatal(err)
				}
				extension, err := asn1.Marshal(pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku})
				if err != nil {
					t.Fatal(err)
				}
				var escaped strings.Builder
				for _, b := range extension {
					fmt.Fprintf(&escaped, "%%%02x", b)
				}
				body += header + "class: x-certificate-extension\nobject-id: 2.5.29.37\nvalue: \"" + escaped.String() + "\"\n" +
					string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: keyDER}))
			}
			got, invalid := parseP11RootCerts(body)
			if invalid || len(got) != tt.want {
				t.Fatalf("got %d roots, invalid=%t; want %d valid roots", len(got), invalid, tt.want)
			}
			if len(got) > 0 && got[0].fingerprint != sha256.Sum256(der) {
				t.Fatal("fingerprint does not match certificate DER")
			}
			if tt.attached != nil {
				_, invalid := parseP11RootCerts(strings.Replace(body, "value: \"%30", "value: \"%zz", 1))
				if !invalid {
					t.Fatal("malformed attached EKU must mark reference incomplete")
				}
			}
		})
	}
}
