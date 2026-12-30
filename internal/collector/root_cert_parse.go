package collector

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
)

type rootCert struct {
	subject, issuer string
	fingerprint     [sha256.Size]byte
}

func parseRootCerts(data []byte, reference bool) (certs []rootCert, invalid bool) {
	for len(data) != 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		der := block.Bytes
		switch block.Type {
		case "CERTIFICATE":
		case "TRUSTED CERTIFICATE":
			var value asn1.RawValue
			aux, err := asn1.Unmarshal(der, &value)
			if err != nil {
				invalid = true
				continue
			}
			der = value.FullBytes
			if reference && !trustedServerCertAux(aux) {
				continue
			}
		default:
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			invalid = true
			continue
		}
		certs = append(certs, rootCert{cert.Subject.String(), cert.Issuer.String(), sha256.Sum256(cert.Raw)})
	}
	return certs, invalid
}

func trustedServerCertAux(data []byte) bool {
	var aux asn1.RawValue
	if rest, err := asn1.Unmarshal(data, &aux); err != nil || len(rest) != 0 ||
		aux.Class != asn1.ClassUniversal || aux.Tag != asn1.TagSequence {
		return false
	}
	var trust []asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(aux.Bytes, &trust)
	if err != nil {
		return false
	}
	server := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	anyUsage := asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	serverTrusted := func(oids []asn1.ObjectIdentifier) bool {
		for _, oid := range oids {
			if oid.Equal(server) || oid.Equal(anyUsage) {
				return true
			}
		}
		return false
	}
	if len(rest) != 0 && rest[0] == 0xa0 {
		var reject []asn1.ObjectIdentifier
		if _, err := asn1.UnmarshalWithParams(rest, &reject, "tag:0"); err != nil || serverTrusted(reject) {
			return false
		}
	}
	return serverTrusted(trust)
}
