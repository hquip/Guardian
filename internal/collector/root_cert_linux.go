package collector

import (
	"crypto/sha256"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const rootCertCategory = "根证书"

type rootCertSources struct {
	referenceDirs, referenceFiles, bundles, localDirs, hashedDirs []string
}

const rpmRootBundle = "/etc/pki/tls/certs/ca-bundle.crt"
const p11RootReference = "/usr/share/pki/ca-trust-source/ca-bundle.trust.p11-kit"

func collectRootCertificates() []PersistenceItem {
	referenceFiles := []string{"/usr/share/pki/ca-trust-source/ca-bundle.trust.crt", rpmRootBundle}
	if _, err := os.Stat(p11RootReference); !os.IsNotExist(err) {
		referenceFiles = []string{p11RootReference}
	}
	return auditRootCertificates(rootCertSources{
		referenceDirs:  []string{"/usr/share/ca-certificates", "/usr/share/pki/ca-trust-source/anchors"},
		referenceFiles: referenceFiles,
		bundles:        []string{"/etc/ssl/certs/ca-certificates.crt", rpmRootBundle},
		localDirs:      []string{"/usr/local/share/ca-certificates", "/etc/ca-certificates/trust-source/anchors", "/etc/pki/ca-trust/source/anchors"},
		hashedDirs:     []string{"/etc/ssl/certs"},
	}, SourceFor(DimPersistence, rootCertCategory), newPackageVerifier())
}

func auditRootCertificates(paths rootCertSources, src SourceScope, verify pkgFileVerifier) []PersistenceItem {
	trusted := make(map[[sha256.Size]byte]bool)
	incomplete := false
	addReference := func(path string) {
		switch verify(path, src) {
		case pkgVerified:
			certs, ok := readRootCerts(path, src, true)
			incomplete = incomplete || !ok
			for _, cert := range certs {
				trusted[cert.fingerprint] = true
			}
		case pkgUnknown:
			incomplete = true
		}
	}
	for _, dir := range paths.referenceDirs {
		if !walkRootCerts(dir, src, false, addReference) {
			incomplete = true
		}
	}
	for _, path := range paths.referenceFiles {
		_, state, detail := readLinuxSnapshot(path, 4<<20)
		if state != SourceRead {
			src.Record("根证书参考: "+path, state, 0, detail)
			incomplete = incomplete || state != SourceNotFound
			continue
		}
		addReference(path)
	}
	const reference = "根证书软件包指纹参考"
	switch {
	case len(trusted) == 0:
		src.MissingDep(reference, "未取得经软件包完整性校验的根证书指纹，无法完成系统信任库比较")
	case incomplete:
		src.Record(reference, SourceNoPermission, len(trusted), "部分参考来源无法核实")
	default:
		src.Read(reference, len(trusted), "")
	}
	var out []PersistenceItem
	check := func(path string, local bool, seen map[[sha256.Size]byte]bool) {
		certs, _ := readRootCerts(path, src, false)
		for _, cert := range certs {
			if seen[cert.fingerprint] {
				continue
			}
			seen[cert.fingerprint] = true
			var risk riskAccumulator
			if !trusted[cert.fingerprint] && (local || (len(trusted) != 0 && !incomplete)) {
				risk.add(65, "证书 SHA-256 指纹未匹配经软件包校验的信任参考")
			}
			if hit := winInterceptionRoot(cert.subject, cert.issuer); hit != "" {
				risk.add(max(0, 65-risk.score), "命中已知流量拦截根证书特征："+hit)
			}
			if risk.score != 0 {
				detail := fmt.Sprintf("Subject=%q；Issuer=%q；SHA-256=%x", cert.subject, cert.issuer, cert.fingerprint)
				out = append(out, newPersist(rootCertCategory, cert.subject, detail, path, risk))
			}
		}
	}
	for _, path := range paths.bundles {
		check(path, false, make(map[[sha256.Size]byte]bool))
	}
	for _, dir := range paths.localDirs {
		walkRootCerts(dir, src, false, func(path string) { check(path, true, make(map[[sha256.Size]byte]bool)) })
	}
	for _, dir := range paths.hashedDirs {
		seen := make(map[[sha256.Size]byte]bool)
		walkRootCerts(dir, src, true, func(path string) { check(path, false, seen) })
	}
	return out
}

func readRootCerts(path string, src SourceScope, reference bool) ([]rootCert, bool) {
	source := path
	if reference {
		source = "根证书参考: " + path
	}
	body, state, detail := readLinuxSnapshot(path, 4<<20)
	if state != SourceRead {
		src.Record(source, state, 0, detail)
		return nil, false
	}
	var certs []rootCert
	var invalid bool
	if reference && filepath.Ext(path) == ".p11-kit" {
		certs, invalid = parseP11RootCerts(body)
	} else {
		certs, invalid = parseRootCerts([]byte(body), reference)
	}
	if invalid || len(certs) == 0 {
		src.Record(source, SourceNoPermission, len(certs), "未能完整解析 PEM X.509 证书")
		return certs, false
	}
	src.Read(source, len(certs), "")
	return certs, true
}

func parseP11RootCerts(body string) ([]rootCert, bool) {
	var certs []rootCert
	invalid := false
	for object := range strings.SplitSeq(body, "[p11-kit-object-v1]") {
		trusted, distrusted := false, false
		for line := range strings.SplitSeq(object, "\n") {
			switch strings.TrimSpace(line) {
			case "trusted: true":
				trusted = true
			case "x-distrusted: true":
				distrusted = true
			}
		}
		if !trusted || distrusted {
			continue
		}
		block, _ := pem.Decode([]byte(object))
		if block == nil || block.Type != "CERTIFICATE" {
			invalid = true
			continue
		}
		var envelope struct {
			TBS       asn1.RawValue
			Algorithm asn1.RawValue
			Signature asn1.BitString
		}
		if rest, err := asn1.Unmarshal(block.Bytes, &envelope); err != nil || len(rest) != 0 ||
			envelope.TBS.Tag != asn1.TagSequence || envelope.Algorithm.Tag != asn1.TagSequence {
			invalid = true
			continue
		}
		certs = append(certs, rootCert{fingerprint: sha256.Sum256(block.Bytes)})
	}
	return certs, invalid
}

func isOpenSSLHashedCert(name string) bool {
	hash, index, ok := strings.Cut(name, ".")
	return ok && len(hash) == 8 && hexString(hash) && index != "" && strings.Trim(index, "0123456789") == ""
}

func walkRootCerts(dir string, src SourceScope, hashed bool, visit func(string)) bool {
	visited, count := 0, 0
	missing, denied, limited := false, false, false
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			recordIntegrityError(src, path, err)
			if path == dir {
				missing = os.IsNotExist(err)
			}
			denied = denied || !missing
			return nil
		}
		visited++
		if visited > 4096 {
			limited = true
			return filepath.SkipAll
		}
		if d.IsDir() && path != dir && hashed {
			return filepath.SkipDir
		}
		ext := strings.ToLower(filepath.Ext(path))
		if !d.IsDir() && (hashed && isOpenSSLHashedCert(d.Name()) || !hashed && (ext == ".crt" || ext == ".pem")) {
			count++
			visit(path)
		}
		return nil
	})
	if !missing {
		recordLinuxSnapshot(src, dir, count, limited, denied)
	}
	return !limited && !denied
}
