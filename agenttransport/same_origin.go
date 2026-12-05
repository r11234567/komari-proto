package agenttransport

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/r11234567/komari-proto/signatures"
)

const PinFileEnv = "KOMARI_AGENT_PQ_PIN_FILE"

type requestMetadata struct {
	Header        http.Header
	ContentLength int64
	HasBody       bool
}

type responseMetadata struct {
	Header http.Header
	Status int
}

func infoForRequest(transcript []byte, req *http.Request) []byte {
	route, _ := json.Marshal([]string{req.Method, req.URL.RequestURI(), req.Header.Get("Content-Type")})
	return append(append(bytes.Clone(transcript), 0), route...)
}

type protectedTransport struct {
	base   http.RoundTripper
	origin string
	pin    []byte
	access http.Header
}

// NewSameOriginClient keeps the existing HTTPS transport and protects the RPC
// or transfer inside its original HTTP method, path and streaming carrier.
func NewSameOriginClient(base *http.Client, endpoint, pinFile string, access http.Header) (*http.Client, error) {
	endpointURL, err := url.Parse(endpoint)
	if err != nil || endpointURL.Scheme != "https" || endpointURL.Hostname() == "" || endpointURL.User != nil ||
		(endpointURL.Path != "" && endpointURL.Path != "/") || endpointURL.RawQuery != "" || endpointURL.Fragment != "" || endpointURL.ForceQuery {
		return nil, errors.New("post-quantum application transport requires an HTTPS origin")
	}
	if pinFile == "" {
		return nil, errors.New("an independently verified ML-DSA-65 panel pin file is required")
	}
	encoded, err := os.ReadFile(pinFile)
	if err != nil {
		return nil, err
	}
	pin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || signatures.PublicAlgorithm(pin) != signatures.MLDSA65 {
		return nil, errors.New("invalid ML-DSA-65 transport public key")
	}
	client := http.Client{}
	if base != nil {
		client = *base
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if supplied, ok := client.Transport.(*http.Transport); ok && supplied != nil {
		transport = supplied.Clone()
	} else if client.Transport != nil {
		return nil, errors.New("post-quantum application transport requires a standard HTTP transport")
	}
	if transport.TLSClientConfig != nil && transport.TLSClientConfig.InsecureSkipVerify {
		return nil, errors.New("post-quantum application transport requires HTTPS certificate verification")
	}
	if transport.DialTLS != nil || transport.DialTLSContext != nil {
		return nil, errors.New("custom TLS dialing is not supported on this transport")
	}
	if transport.TLSClientConfig != nil {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		transport.TLSClientConfig.ServerName = ""
	}
	transport.DisableCompression = true
	client.Transport = &protectedTransport{base: transport, origin: authority(endpointURL), pin: pin, access: accessHeaders(access)}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrAuthentication }
	return &client, nil
}

func accessHeaders(headers http.Header) http.Header {
	out := make(http.Header)
	for _, key := range []string{"Cf-Access-Client-Id", "Cf-Access-Client-Secret"} {
		if value := headers.Get(key); value != "" {
			out.Set(key, value)
		}
	}
	return out
}

func (t *protectedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	forwarded := false
	defer func() {
		if !forwarded && req.Body != nil {
			_ = req.Body.Close()
		}
	}()
	if req.URL.Scheme != "https" || authority(req.URL) != t.origin || req.URL.User != nil ||
		(req.Host != "" && authority(&url.URL{Host: req.Host}) != t.origin) {
		return nil, ErrAuthentication
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(t.pin)
	body, err := json.Marshal(exchangeRequest{Challenge: challenge, PublicKeyDigest: digest[:]})
	if err != nil {
		return nil, err
	}
	endpoint := *req.URL
	endpoint.Path, endpoint.RawPath, endpoint.RawQuery, endpoint.Fragment, endpoint.ForceQuery = HandshakePath, "", "", "", false
	handshake, err := http.NewRequestWithContext(req.Context(), http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	outer := t.access.Clone()
	for key, values := range accessHeaders(req.Header) {
		outer[key] = values
	}
	handshake.Header = outer.Clone()
	handshake.Header.Set("Content-Type", "application/json")
	reply, err := t.base.RoundTrip(handshake)
	if err != nil {
		return nil, err
	}
	var offer exchangeOffer
	err = readJSON(io.LimitReader(reply.Body, 16<<10), &offer)
	_ = reply.Body.Close()
	if reply.StatusCode != http.StatusOK || err != nil {
		return nil, ErrAuthentication
	}
	transcript, err := verifyOffer(offer, challenge, t.pin)
	if err != nil {
		return nil, err
	}
	public, err := hpke.MLKEM768X25519().NewPublicKey(offer.Public)
	if err != nil {
		return nil, ErrAuthentication
	}
	enc, sender, err := hpke.NewSender(public, hpke.HKDFSHA256(), hpke.ExportOnly(), infoForRequest(transcript, req))
	if err != nil {
		return nil, err
	}
	send, receive, err := exchangeCiphers(sender)
	if err != nil {
		return nil, err
	}
	hasBody := req.Body != nil && req.Body != http.NoBody
	contentLength := req.ContentLength
	if hasBody && contentLength == 0 {
		contentLength = -1
	}
	headers := req.Header.Clone()
	headers.Del("Cf-Access-Client-Id")
	headers.Del("Cf-Access-Client-Secret")
	meta, err := json.Marshal(requestMetadata{Header: headers, ContentLength: contentLength, HasBody: hasBody})
	if err != nil {
		return nil, err
	}
	intro, err := send.seal(metadataRecord, meta)
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Header = outer
	for _, name := range []string{"Content-Type", "Te"} {
		if value := req.Header.Get(name); value != "" {
			out.Header.Set(name, value)
		}
	}
	out.Header.Set(ProtectedHeader, offer.ID)
	out.Header.Set(EncapsulationHeader, base64.RawURLEncoding.EncodeToString(enc))
	out.Header.Set("Cache-Control", "no-store, no-transform")
	out.Body = &sealedBody{source: req.Body, cipher: send, pending: intro}
	out.GetBody, out.Trailer, out.TransferEncoding = nil, nil, nil
	out.ContentLength = -1
	if req.Method == http.MethodGet && !hasBody {
		end, err := send.seal(endRecord, nil)
		if err != nil {
			return nil, err
		}
		encoded := base64.RawURLEncoding.EncodeToString(append(intro, end...))
		if len(encoded) > 12<<10 {
			return nil, errors.New("protected GET metadata is too large")
		}
		out.Header.Set(protectedGETHeader, encoded)
		out.Body, out.ContentLength = nil, 0
	} else if contentLength >= 0 && !strings.HasPrefix(req.URL.Path, "/api/clients/transfer/") {
		// Preserve a bounded unary request through HTTP/1.1 reverse proxies.
		if contentLength > maxProtectedUnary {
			return nil, errors.New("protected unary request is too large")
		}
		sealed := out.Body
		wire, err := io.ReadAll(sealed)
		if err != nil {
			return nil, err
		}
		_ = sealed.Close()
		out.Body = io.NopCloser(bytes.NewReader(wire))
		out.ContentLength = int64(len(wire))
	}
	forwarded = true
	response, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || response.Header.Get(ProtectedHeader) != "1" {
		_ = response.Body.Close()
		if response.StatusCode == http.StatusRequestEntityTooLarge && strings.HasPrefix(req.URL.Path, "/api/clients/transfer/") {
			// A proxy can reject ciphertext before the origin sees it. Expose
			// only this transport failure so existing chunk sizing can shrink.
			return &http.Response{StatusCode: http.StatusRequestEntityTooLarge, Status: "413 Request Entity Too Large", Body: http.NoBody, Header: make(http.Header), Request: req}, nil
		}
		return nil, ErrAuthentication
	}
	kind, data, err := receive.open(response.Body)
	var result responseMetadata
	if err != nil || kind != metadataRecord || decodeMetadata(data, &result) != nil || result.Status < 200 || result.Status > 599 {
		_ = response.Body.Close()
		return nil, ErrAuthentication
	}
	response.StatusCode = result.Status
	response.Status = strconv.Itoa(result.Status) + " " + http.StatusText(result.Status)
	response.Header = result.Header
	response.Trailer = make(http.Header)
	response.ContentLength = -1
	if value := result.Header.Get("Content-Length"); value != "" {
		if n, err := parseLength(value); err == nil {
			response.ContentLength = n
		}
	}
	response.Body = &openedBody{source: response.Body, cipher: receive, trailers: response.Trailer}
	response.Request = req
	return response, nil
}

func parseLength(value string) (int64, error) { return strconv.ParseInt(value, 10, 64) }

func (t *protectedTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
