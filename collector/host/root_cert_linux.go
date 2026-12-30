package host

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const RootCertCategory = "根证书"

type rootCertSources struct {
	referenceDirs, referenceFiles, bundles, localDirs, hashedDirs []string
}

const rpmRootBundle = "/etc/pki/tls/certs/ca-bundle.crt"
const p11RootReference = "/usr/share/pki/ca-trust-source/ca-bundle.trust.p11-kit"

func CollectRootCertificates() []model.PersistenceItem {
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
	}, shared.SourceFor(model.DimPersistence, RootCertCategory), shared.NewPackageVerifier())
}

func auditRootCertificates(paths rootCertSources, src model.SourceScope, verify shared.PkgFileVerifier) []model.PersistenceItem {
	trusted := make(map[[sha256.Size]byte]bool)
	incomplete := false
	addReference := func(path string) {
		switch verify(path, src) {
		case shared.PkgVerified:
			certs, ok := readRootCerts(path, src, true)
			incomplete = incomplete || !ok
			for _, cert := range certs {
				trusted[cert.fingerprint] = true
			}
		case shared.PkgUnknown:
			incomplete = true
		}
	}
	for _, dir := range paths.referenceDirs {
		if !walkRootCerts(dir, src, false, addReference) {
			incomplete = true
		}
	}
	for _, path := range paths.referenceFiles {
		_, state, detail := shared.ReadLinuxSnapshot(path, 4<<20)
		if state != model.SourceRead {
			src.Record("根证书参考: "+path, state, 0, detail)
			incomplete = incomplete || state != model.SourceNotFound
			continue
		}
		addReference(path)
	}
	const reference = "根证书软件包指纹参考"
	switch {
	case len(trusted) == 0:
		src.MissingDep(reference, "未取得经软件包完整性校验的根证书指纹，无法完成系统信任库比较")
	case incomplete:
		src.Record(reference, model.SourceNoPermission, len(trusted), "部分参考来源无法核实")
	default:
		src.Read(reference, len(trusted), "")
	}
	var out []model.PersistenceItem
	check := func(path string, local bool, seen map[[sha256.Size]byte]bool) {
		certs, _ := readRootCerts(path, src, false)
		for _, cert := range certs {
			if seen[cert.fingerprint] {
				continue
			}
			seen[cert.fingerprint] = true
			var risk shared.RiskAccumulator
			if !trusted[cert.fingerprint] && (local || (len(trusted) != 0 && !incomplete)) {
				risk.Add(65, "证书 SHA-256 指纹未匹配经软件包校验的信任参考")
			}
			if hit := shared.InterceptionRoot(cert.subject, cert.issuer); hit != "" {
				risk.Add(max(0, 65-risk.Score), "命中已知流量拦截根证书特征："+hit)
			}
			if risk.Score != 0 {
				detail := fmt.Sprintf("Subject=%q；Issuer=%q；SHA-256=%x", cert.subject, cert.issuer, cert.fingerprint)
				out = append(out, shared.ScoredPersistence(RootCertCategory, cert.subject, detail, path, risk))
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

func readRootCerts(path string, src model.SourceScope, reference bool) ([]rootCert, bool) {
	source := path
	if reference {
		source = "根证书参考: " + path
	}
	body, state, detail := shared.ReadLinuxSnapshot(path, 4<<20)
	if state != model.SourceRead {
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
		src.Record(source, model.SourceNoPermission, len(certs), "未能完整解析 PEM X.509 证书")
		return certs, false
	}
	src.Read(source, len(certs), "")
	return certs, true
}

func parseP11RootCerts(body string) ([]rootCert, bool) {
	const header = "[p11-kit-object-v1]"
	const ekuID = "2.5.29.37"
	type candidate struct {
		der, key []byte
		server   bool
	}
	var candidates []candidate
	purposes := make(map[string]bool)
	var certs []rootCert
	invalid := false
	for object := range strings.SplitSeq(body, header) {
		trusted, distrusted := false, false
		var class, oid, value string
		for line := range strings.SplitSeq(object, "\n") {
			key, v, _ := strings.Cut(line, ":")
			switch strings.TrimSpace(key) {
			case "class":
				class = strings.TrimSpace(v)
			case "object-id":
				oid = strings.TrimSpace(v)
			case "value":
				value = strings.TrimSpace(v)
			}
			switch strings.TrimSpace(line) {
			case "trusted: true":
				trusted = true
			case "x-distrusted: true":
				distrusted = true
			}
		}
		if class == "x-certificate-extension" && oid == ekuID {
			block, _ := pem.Decode([]byte(object))
			encoded := strings.TrimPrefix(strings.TrimSuffix(value, `"`), `"`)
			der, err := url.PathUnescape(encoded)
			var ext pkix.Extension
			rest, extErr := asn1.Unmarshal([]byte(der), &ext)
			server, valid := p11ServerEKU(ext.Value)
			if block == nil || block.Type != "PUBLIC KEY" || err != nil || extErr != nil ||
				len(rest) != 0 || ext.Id.String() != ekuID || !valid {
				invalid = true
				continue
			}
			if previous, found := purposes[string(block.Bytes)]; found {
				server = server && previous
			}
			purposes[string(block.Bytes)] = server
			continue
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
			TBS struct {
				Version         int `asn1:"optional,explicit,tag:0"`
				Serial          asn1.RawValue
				Algorithm       asn1.RawValue
				Issuer          asn1.RawValue
				Validity        asn1.RawValue
				Subject         asn1.RawValue
				Key             asn1.RawValue
				IssuerUniqueID  asn1.BitString   `asn1:"optional,tag:1"`
				SubjectUniqueID asn1.BitString   `asn1:"optional,tag:2"`
				Extensions      []pkix.Extension `asn1:"optional,explicit,tag:3"`
			}
			Algorithm asn1.RawValue
			Signature asn1.BitString
		}
		if rest, err := asn1.Unmarshal(block.Bytes, &envelope); err != nil || len(rest) != 0 ||
			envelope.TBS.Key.Tag != asn1.TagSequence || envelope.Algorithm.Tag != asn1.TagSequence {
			invalid = true
			continue
		}
		server := true
		for _, ext := range envelope.TBS.Extensions {
			if ext.Id.String() == ekuID {
				allowed, valid := p11ServerEKU(ext.Value)
				server = server && allowed
				invalid = invalid || !valid
			}
		}
		candidates = append(candidates, candidate{block.Bytes, envelope.TBS.Key.FullBytes, server})
	}
	for _, cert := range candidates {
		// p11-kit 附加的 EKU 扩展按公钥匹配，并优先于证书内的 EKU。
		if server, found := purposes[string(cert.key)]; found {
			cert.server = server
		}
		if cert.server {
			certs = append(certs, rootCert{fingerprint: sha256.Sum256(cert.der)})
		}
	}
	return certs, invalid
}

func p11ServerEKU(der []byte) (server, valid bool) {
	var oids []asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(der, &oids); err != nil || len(rest) != 0 || len(oids) == 0 {
		return false, false
	}
	for _, oid := range oids {
		switch oid.String() {
		case "1.3.6.1.5.5.7.3.1", "2.5.29.37.0":
			return true, true
		}
	}
	return false, true
}

func isOpenSSLHashedCert(name string) bool {
	hash, index, ok := strings.Cut(name, ".")
	return ok && len(hash) == 8 && shared.IsHexString(hash) && index != "" && strings.Trim(index, "0123456789") == ""
}

func walkRootCerts(dir string, src model.SourceScope, hashed bool, visit func(string)) bool {
	visited, count := 0, 0
	missing, denied, limited := false, false, false
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			shared.RecordIntegrityError(src, path, err)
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
		shared.RecordLinuxSnapshot(src, dir, count, limited, denied)
	}
	return !limited && !denied
}
