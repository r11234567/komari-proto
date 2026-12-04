// Package agenttransport configures the end-to-end Agent TLS profile.
package agenttransport

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const RootFileEnv = "KOMARI_AGENT_PQ_CA"

func config() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"h2"},
		SessionTicketsDisabled: true,
	}
}

func checkConnection(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 ||
		cs.NegotiatedProtocol != "h2" || cs.DidResume {
		return errors.New("Agent TLS requires TLS 1.3, X25519MLKEM768 and HTTP/2")
	}
	return nil
}

func isPQCertificate(cert *x509.Certificate) bool {
	key, ok := cert.PublicKey.(*mldsa.PublicKey)
	return ok && key.Parameters() == mldsa.MLDSA65() && cert.SignatureAlgorithm == x509.MLDSA65
}

func LoadServerConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	for _, raw := range cert.Certificate {
		parsed, err := x509.ParseCertificate(raw)
		if err != nil || !isPQCertificate(parsed) {
			return nil, errors.New("Agent TLS certificate chain must use ML-DSA-65")
		}
	}
	cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.MLDSA65}
	cfg := config()
	cfg.Certificates = []tls.Certificate{cert}
	cfg.VerifyConnection = checkConnection
	return cfg, nil
}

func NewClient(base *http.Client, endpoint, caFile string) (*http.Client, error) {
	origin, err := url.Parse(endpoint)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawPath != "" || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" {
		return nil, errors.New("Agent TLS endpoint must be an HTTPS origin")
	}
	if caFile == "" {
		return nil, fmt.Errorf("%s is required for post-quantum Agent credentials", RootFileEnv)
	}
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read Agent TLS CA: %w", err)
	}
	roots := x509.NewCertPool()
	count := 0
	for len(strings.TrimSpace(string(data))) != 0 {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid Agent TLS CA PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !isPQCertificate(cert) {
			return nil, errors.New("Agent TLS trust anchors must be ML-DSA-65 CAs")
		}
		roots.AddCert(cert)
		count++
		data = rest
	}
	if count == 0 {
		return nil, errors.New("Agent TLS requires at least one trust anchor")
	}
	cfg := config()
	cfg.RootCAs = roots
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := checkConnection(cs); err != nil {
			return err
		}
		for _, chain := range cs.VerifiedChains {
			valid := len(chain) != 0
			for _, cert := range chain {
				valid = valid && isPQCertificate(cert)
			}
			if valid {
				return nil
			}
		}
		return errors.New("Agent TLS peer certificate chain must use ML-DSA-65")
	}

	client := http.Client{}
	if base != nil {
		client = *base
	}
	transport := &http.Transport{
		TLSClientConfig:     cfg,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	transport.Protocols = protocols
	client.Transport = restrictedTransport{origin: origin.Host, base: transport}
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("Agent TLS redirects are forbidden")
	}
	return &client, nil
}

type restrictedTransport struct {
	origin string
	base   *http.Transport
}

func (t restrictedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, t.origin) || req.URL.User != nil ||
		(req.Host != "" && !strings.EqualFold(req.Host, t.origin)) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("Agent TLS request is outside the configured origin")
	}
	return t.base.RoundTrip(req)
}

func (t restrictedTransport) CloseIdleConnections() { t.base.CloseIdleConnections() }
