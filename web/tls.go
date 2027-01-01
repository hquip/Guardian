package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// TLSConfig 控制 Web 控制台的 HTTPS/TLS 启动方式。
//
// 两种启用路径互斥：
//   - 指定外部证书与私钥（CertFile + KeyFile），用于组织内部 CA 签发或正式证书；
//   - SelfSigned=true，在内存中生成一次性 ECDSA P-256 自签证书（不落盘），
//     用于非回环监听或应急现场快速加密传输，并在终端打印 SHA-256 指纹供人工核对。
type TLSConfig struct {
	CertFile   string
	KeyFile    string
	SelfSigned bool
}

// Enabled 报告是否配置了任何 TLS 选项。
func (c TLSConfig) Enabled() bool {
	return c.SelfSigned || strings.TrimSpace(c.CertFile) != "" || strings.TrimSpace(c.KeyFile) != ""
}

// Build 校验配置并构造 *tls.Config（最低 TLS 1.2），同时返回叶证书的 SHA-256 指纹。
func (c TLSConfig) Build(addr string) (*tls.Config, string, error) {
	certFile := strings.TrimSpace(c.CertFile)
	keyFile := strings.TrimSpace(c.KeyFile)
	hasCert := certFile != ""
	hasKey := keyFile != ""

	if c.SelfSigned && (hasCert || hasKey) {
		return nil, "", errors.New("-tls-selfsigned 不能与 -tls-cert / -tls-key 同时使用")
	}
	if hasCert != hasKey {
		return nil, "", errors.New("-tls-cert 与 -tls-key 必须成对指定")
	}
	if !c.SelfSigned && !hasCert {
		return nil, "", nil
	}

	var cert tls.Certificate
	var err error
	if c.SelfSigned {
		cert, err = generateSelfSignedCert(addr)
		if err != nil {
			return nil, "", fmt.Errorf("生成自签 TLS 证书失败: %w", err)
		}
	} else {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, "", fmt.Errorf("加载 TLS 证书/私钥失败: %w", err)
		}
	}

	fp, err := certSHA256Fingerprint(cert)
	if err != nil {
		return nil, "", fmt.Errorf("解析 TLS 叶证书失败: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}, fp, nil
}

func generateSelfSignedCert(addr string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	dnsNames, ips := tlsSANsForAddr(addr)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Guardian Emergency Console",
			Organization: []string{"Guardian DFIR"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

// tlsSANsForAddr 根据监听地址收集合理的 SAN（总是包含 localhost/127.0.0.1/::1；
// 监听通配地址时额外加入本机非回环 IP，便于远程浏览器校验）。
func tlsSANsForAddr(addr string) ([]string, []net.IP) {
	dnsSeen := map[string]bool{"localhost": true}
	dnsNames := []string{"localhost"}
	ipSeen := map[string]bool{}
	var ips []net.IP
	addIP := func(ip net.IP) {
		if ip == nil || ip.IsUnspecified() {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		k := ip.String()
		if !ipSeen[k] {
			ipSeen[k] = true
			ips = append(ips, ip)
		}
	}
	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))

	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")

	wildcard := host == "" || host == "0.0.0.0" || host == "::"
	if !wildcard {
		if ip := net.ParseIP(host); ip != nil {
			addIP(ip)
		} else if !dnsSeen[strings.ToLower(host)] {
			dnsSeen[strings.ToLower(host)] = true
			dnsNames = append(dnsNames, host)
		}
		return dnsNames, ips
	}

	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				addIP(ipNet.IP)
			}
		}
	}
	return dnsNames, ips
}

func certSHA256Fingerprint(cert tls.Certificate) (string, error) {
	if len(cert.Certificate) == 0 {
		return "", errors.New("证书链为空")
	}
	sum := sha256.Sum256(cert.Certificate[0])
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}
