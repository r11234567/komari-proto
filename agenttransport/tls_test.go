package agenttransport

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentTLSKeepsCustomDialerAndCanonicalOrigin(t *testing.T) {
	certFile, keyFile, caFile := makeChain(t, true)
	cfg, err := LoadServerConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := startTLS(t, cfg)
	called := make(chan string, 1)
	const endpoint = "https://127.0.0.1:443"
	base := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			called <- addr
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: time.Second,
	}
	client, err := NewClient(&http.Client{Transport: base}, endpoint, caFile)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	res, err := client.Get("https://127.0.0.1/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if <-called != "127.0.0.1:443" || res.TLS.CurveID != tls.X25519MLKEM768 ||
		client.Transport.(restrictedTransport).base.ResponseHeaderTimeout != time.Second ||
		base.TLSClientConfig.MaxVersion != tls.VersionTLS12 {
		t.Fatal("Agent TLS did not retain the dialer and response timeout while enforcing its own TLS profile")
	}
	if _, err := NewClient(nil, "https://:443", caFile); err == nil {
		t.Fatal("accepted missing hostname")
	}
	if _, err := client.Transport.RoundTrip(&http.Request{}); err == nil {
		t.Fatal("accepted request without URL")
	}
}

func TestAgentTLSNegotiationAndDowngrade(t *testing.T) {
	certFile, keyFile, caFile := makeChain(t, true)
	cfg, err := LoadServerConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := startTLS(t, cfg)
	client, err := NewClient(nil, server.URL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || string(body) != "X25519MLKEM768" || res.ProtoMajor != 2 ||
		res.TLS.CurveID != tls.X25519MLKEM768 || res.TLS.PeerCertificates[0].SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("unexpected TLS state: protocol=%s group=%v response=%q error=%v", res.Proto, res.TLS.CurveID, body, err)
	}
	if _, err := client.Get("http://" + server.Listener.Addr().String()); err == nil {
		t.Fatal("post-quantum client accepted plaintext")
	}
	if _, err := client.Get("https://other.example"); err == nil {
		t.Fatal("post-quantum client accepted a different origin")
	}
	for _, tc := range []struct {
		name   string
		change func(*tls.Config)
	}{
		{"traditional key exchange", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }},
		{"TLS 1.2", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }},
		{"no HTTP/2", func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			downgraded := cfg.Clone()
			downgraded.VerifyConnection = nil
			tc.change(downgraded)
			s := startTLS(t, downgraded)
			c, err := NewClient(nil, s.URL, caFile)
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := c.Get(s.URL); err == nil {
				resp.Body.Close()
				t.Fatal("client accepted a downgraded server")
			}
		})
	}
	classicClient, err := NewClient(nil, server.URL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	classicClient.Transport.(restrictedTransport).base.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
	if resp, err := classicClient.Get(server.URL); err == nil {
		resp.Body.Close()
		t.Fatal("server accepted a conventional-only client")
	}
	_, _, otherCA := makeChain(t, true)
	untrusted, err := NewClient(nil, server.URL, otherCA)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := untrusted.Get(server.URL); err == nil {
		resp.Body.Close()
		t.Fatal("client accepted an untrusted ML-DSA certificate")
	}
	classicCert, classicKey, classicCA := makeChain(t, false)
	if _, err := LoadServerConfig(classicCert, classicKey); err == nil {
		t.Fatal("server enabled conventional certificates")
	}
	if _, err := NewClient(nil, server.URL, classicCA); err == nil {
		t.Fatal("client enabled a conventional trust anchor")
	}
}

func startTLS(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.CurveID.String())
	}))
	s.TLS = cfg
	s.EnableHTTP2 = cfg.NextProtos[0] == "h2"
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func makeChain(t *testing.T, pq bool) (certFile, keyFile, caFile string) {
	t.Helper()
	newKey := func() crypto.Signer {
		t.Helper()
		if pq {
			key, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				t.Fatal(err)
			}
			return key
		}
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	ca, leaf := newKey(), newKey()
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	host := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	create := func(template, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) []byte {
		t.Helper()
		data, err := x509.CreateCertificate(nil, template, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	rootDER := create(root, root, ca.Public(), ca)
	certDER := create(host, root, leaf.Public(), ca)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("leaf.pem", "CERTIFICATE", certDER), write("leaf-key.pem", "PRIVATE KEY", keyDER),
		write("ca.pem", "CERTIFICATE", rootDER)
}
