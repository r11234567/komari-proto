package agenttransport

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/r11234567/komari-proto/signatures"
)

const (
	PinFileEnv                  = "KOMARI_AGENT_PQ_PIN_FILE"
	PanelKeyPath                = "/api/agent-pq/public-key"
	defaultHTTP2SendPingTimeout = 30 * time.Second
	defaultHTTP2PingTimeout     = 15 * time.Second
)

func applyHTTP2Watchdog(transport *http.Transport) {
	var cfg http.HTTP2Config
	if transport.HTTP2 != nil {
		cfg = *transport.HTTP2
	}
	if cfg.SendPingTimeout <= 0 {
		cfg.SendPingTimeout = defaultHTTP2SendPingTimeout
	}
	if cfg.PingTimeout <= 0 {
		cfg.PingTimeout = defaultHTTP2PingTimeout
	}
	transport.HTTP2 = &cfg
}

type outerStatusError struct {
	status     int
	retryAfter string
}

func (e *outerStatusError) Error() string {
	return "post-quantum transport intermediary status " + strconv.Itoa(e.status)
}

func isRetryableOuterStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func sanitizeRetryAfter(raw string) string {
	if len(raw) > 64 || strings.ContainsAny(raw, "\r\n") {
		return ""
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if seconds, err := strconv.Atoi(raw); err == nil {
		if seconds > 0 {
			return strconv.Itoa(seconds)
		}
		return ""
	}
	if _, err := http.ParseTime(raw); err == nil {
		return raw
	}
	return ""
}

func syntheticOuterResponse(req *http.Request, status int, retryAfter string) *http.Response {
	header := make(http.Header)
	if retryAfter != "" && (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) {
		header.Set("Retry-After", retryAfter)
	}
	return &http.Response{
		StatusCode: status,
		Status:     strconv.Itoa(status) + " " + http.StatusText(status),
		Header:     header,
		Body:       http.NoBody,
		Request:    req,
	}
}

type requestMetadata struct {
	Header        http.Header
	ContentLength int64
	HasBody       bool
}

type responseMetadata struct {
	Header        http.Header
	Status        int
	Authenticated bool
}

func mediaType(raw string) string {
	kind, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return ""
	}
	return kind
}

type sessionOpen struct {
	done chan struct{}
	err  error
}

type protectedTransport struct {
	base    http.RoundTripper
	origin  string
	pin     []byte
	access  http.Header
	mu      sync.Mutex
	opening *sessionOpen
	session *clientSession
}

type clientSession struct {
	id                  string
	root                [32]byte
	expires, guestUntil time.Time
	authenticated       bool
	seq                 uint64
}

// NewSameOriginClient keeps the existing HTTPS transport and protects the RPC
// or transfer inside its original HTTP method, path and streaming carrier.
func NewSameOriginClient(base *http.Client, endpoint, pinFile string, access http.Header) (*http.Client, error) {
	if pinFile == "" {
		return nil, errors.New("an independently verified ML-DSA-65 panel pin file is required")
	}
	encoded, err := os.ReadFile(pinFile)
	if err != nil {
		return nil, err
	}
	pin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return nil, errors.New("invalid ML-DSA-65 transport public key")
	}
	return NewSameOriginClientWithKey(base, endpoint, pin, access)
}

// NewSameOriginClientWithKey accepts a public key verified by the caller.
func NewSameOriginClientWithKey(base *http.Client, endpoint string, pin []byte, access http.Header) (*http.Client, error) {
	origin, err := CanonicalOrigin(endpoint)
	if err != nil {
		return nil, err
	}
	if signatures.PublicAlgorithm(pin) != signatures.MLDSA65 {
		return nil, errors.New("invalid ML-DSA-65 transport public key")
	}
	client, err := verifiedHTTPSClient(base)
	if err != nil {
		return nil, err
	}
	client.Transport = &protectedTransport{base: client.Transport, origin: origin, pin: bytes.Clone(pin), access: accessHeaders(access)}
	return client, nil
}

// FetchPanelKey imports an ML-DSA-65 key from the expected HTTPS origin.
// The fingerprint must come from the authenticated administrator.
func FetchPanelKey(ctx context.Context, base *http.Client, endpoint, fingerprint string, access http.Header) ([]byte, error) {
	digest, err := hex.DecodeString(strings.TrimSpace(fingerprint))
	if err != nil || len(digest) != sha256.Size {
		return nil, errors.New("enter the complete 64-character SHA-256 panel fingerprint")
	}
	origin, err := CanonicalOrigin(endpoint)
	if err != nil {
		return nil, err
	}
	client, err := verifiedHTTPSClient(base)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+PanelKeyPath+"?sha256="+hex.EncodeToString(digest), nil)
	if err != nil {
		return nil, err
	}
	req.Header = accessHeaders(access)
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("panel public key is unavailable at this HTTPS address")
	}
	const limit = 4096
	encoded, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(encoded) > limit {
		return nil, ErrAuthentication
	}
	pin, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(encoded)))
	actual := sha256.Sum256(pin)
	if err != nil || !bytes.Equal(actual[:], digest) || signatures.PublicAlgorithm(pin) != signatures.MLDSA65 {
		return nil, errors.New("panel public key does not match the verified SHA-256 fingerprint")
	}
	return pin, nil
}

// DiscoverPanelKey retrieves the active ML-DSA-65 key from the HTTPS origin
// without requiring a pre-shared SHA-256 fingerprint. TLS certificate
// verification is strictly enforced.
func DiscoverPanelKey(ctx context.Context, base *http.Client, endpoint string, access http.Header) ([]byte, string, error) {
	origin, err := CanonicalOrigin(endpoint)
	if err != nil {
		return nil, "", err
	}
	client, err := verifiedHTTPSClient(base)
	if err != nil {
		return nil, "", err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+PanelKeyPath, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header = accessHeaders(access)
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", errors.New("panel public key is unavailable at this HTTPS address")
	}
	const limit = 4096
	encoded, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(encoded) > limit {
		return nil, "", ErrAuthentication
	}
	pin, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || signatures.PublicAlgorithm(pin) != signatures.MLDSA65 {
		return nil, "", errors.New("panel returned an invalid ML-DSA-65 public key")
	}
	digest := sha256.Sum256(pin)
	return pin, hex.EncodeToString(digest[:]), nil
}

func verifiedHTTPSClient(base *http.Client) (*http.Client, error) {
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
	applyHTTP2Watchdog(transport)
	client.Transport = transport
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

func (t *protectedTransport) openSession(endpoint url.URL, outer http.Header) (*clientSession, error) {
	private, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, err
	}
	public := private.PublicKey().Bytes()
	body, _ := json.Marshal(exchangeRequest{Public: public, PublicKeyDigest: sha256.Sum256(t.pin)})
	endpoint.Path, endpoint.RawPath, endpoint.RawQuery, endpoint.Fragment, endpoint.ForceQuery = HandshakePath, "", "", "", false
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	handshake, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	handshake.Header = outer.Clone()
	handshake.Header.Set("Content-Type", "application/json")
	reply, err := t.base.RoundTrip(handshake)
	if err != nil {
		return nil, err
	}
	if isRetryableOuterStatus(reply.StatusCode) {
		_, _ = io.Copy(io.Discard, io.LimitReader(reply.Body, 4096))
		_ = reply.Body.Close()
		return nil, &outerStatusError{status: reply.StatusCode, retryAfter: sanitizeRetryAfter(reply.Header.Get("Retry-After"))}
	}
	var offer exchangeOffer
	err = readJSON(io.LimitReader(reply.Body, 16<<10), &offer)
	_ = reply.Body.Close()
	if reply.StatusCode != http.StatusOK || err != nil {
		return nil, ErrAuthentication
	}
	localExpires, localGuestUntil, err := verifyOfferAt(offer, t.origin, public, t.pin, time.Now())
	if err != nil {
		return nil, err
	}
	recipient, err := hpke.NewRecipient(offer.Encapsulation, private, hpke.HKDFSHA256(), hpke.ExportOnly(), []byte(profile+"/session\x00"+t.origin))
	if err != nil {
		return nil, ErrAuthentication
	}
	root, err := recipient.Export(offer.ID, 32)
	if err != nil {
		return nil, err
	}
	defer clear(root)
	session := &clientSession{id: offer.ID, expires: localExpires, guestUntil: localGuestUntil}
	copy(session.root[:], root)
	return session, nil
}

func (t *protectedTransport) nextSession(req *http.Request, outer http.Header) (clientSession, error) {
	for {
		t.mu.Lock()
		if s := t.session; s != nil && time.Until(s.expires) > 5*time.Second &&
			(s.authenticated || time.Until(s.guestUntil) > 5*time.Second) && s.seq < maxRequestSequence {
			s.seq++
			session := *s
			t.mu.Unlock()
			return session, nil
		}
		if op := t.opening; op == nil {
			op = &sessionOpen{done: make(chan struct{})}
			t.opening = op
			endpoint := *req.URL
			headers := outer.Clone()
			t.mu.Unlock()
			go func() {
				var (
					session *clientSession
					err     error
				)
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("agent transport handshake panic: %v", r)
					}
					t.mu.Lock()
					op.err = err
					if err == nil {
						if t.session != nil {
							clear(t.session.root[:])
						}
						t.session = session
					}
					t.opening = nil
					close(op.done)
					t.mu.Unlock()
				}()
				session, err = t.openSession(endpoint, headers)
			}()
			select {
			case <-req.Context().Done():
				return clientSession{}, req.Context().Err()
			case <-op.done:
				if op.err != nil {
					return clientSession{}, op.err
				}
				continue
			}
		} else {
			t.mu.Unlock()
			select {
			case <-req.Context().Done():
				return clientSession{}, req.Context().Err()
			case <-op.done:
				if op.err != nil {
					return clientSession{}, op.err
				}
				continue
			}
		}
	}
}

func (t *protectedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || "https://"+authority(req.URL) != t.origin || req.URL.User != nil ||
		(req.Host != "" && "https://"+authority(&url.URL{Host: req.Host}) != t.origin) || HasOrigin(req.Header) {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrAuthentication
	}
	outer := t.access.Clone()
	for key, values := range accessHeaders(req.Header) {
		outer[key] = values
	}
	response, missing, err := t.roundTrip(req, outer.Clone())
	// An intermediary can forge the outer rejection. Only replay the safe
	// bodyless health request. Mutating RPCs reconnect on their next attempt.
	if missing && req.Method == http.MethodGet && req.URL.Path == "/ping" && (req.Body == nil || req.Body == http.NoBody) {
		response, _, err = t.roundTrip(req, outer)
	}
	return response, err
}

func (t *protectedTransport) roundTrip(req *http.Request, outer http.Header) (*http.Response, bool, error) {
	forwarded := false
	defer func() {
		if !forwarded && req.Body != nil {
			_ = req.Body.Close()
		}
	}()
	session, err := t.nextSession(req, outer)
	if err != nil {
		var outerErr *outerStatusError
		if errors.As(err, &outerErr) {
			return syntheticOuterResponse(req, outerErr.status, outerErr.retryAfter), false, nil
		}
		return nil, false, err
	}
	defer clear(session.root[:])
	send, receive, err := sessionCiphers(session.root[:], session.id, session.seq, req)
	if err != nil {
		return nil, false, err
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
		return nil, false, err
	}
	intro, err := send.seal(metadataRecord, meta)
	if err != nil {
		return nil, false, err
	}
	out := req.Clone(req.Context())
	out.Header = outer
	for _, name := range []string{"Content-Type", "Te"} {
		if value := req.Header.Get(name); value != "" {
			out.Header.Set(name, value)
		}
	}
	out.Header.Set(ProtectedHeader, session.id)
	out.Header.Set(sequenceHeader, strconv.FormatUint(session.seq, 10))
	out.Header.Set("Cache-Control", "no-store, no-transform")
	out.Body = &sealedBody{source: req.Body, cipher: send, pending: intro}
	out.GetBody, out.Trailer, out.TransferEncoding = nil, nil, nil
	out.ContentLength = -1
	if req.Method == http.MethodGet && !hasBody {
		end, err := send.seal(endRecord, nil)
		if err != nil {
			return nil, false, err
		}
		encoded := base64.RawURLEncoding.EncodeToString(append(intro, end...))
		if len(encoded) > 12<<10 {
			return nil, false, errors.New("protected GET metadata is too large")
		}
		out.Header.Set(protectedGETHeader, encoded)
		out.Body, out.ContentLength = nil, 0
	} else if contentLength >= 0 && !strings.HasPrefix(req.URL.Path, "/api/clients/transfer/") {
		// Preserve a bounded unary request through HTTP/1.1 reverse proxies.
		if contentLength > maxProtectedUnary {
			return nil, false, errors.New("protected unary request is too large")
		}
		sealed := out.Body
		wire, err := io.ReadAll(io.LimitReader(sealed, 2*maxProtectedUnary))
		if err != nil {
			return nil, false, err
		}
		if len(wire) == 2*maxProtectedUnary {
			return nil, false, errors.New("protected unary request exceeds wire size limit")
		}
		_ = sealed.Close()
		out.Body = io.NopCloser(bytes.NewReader(wire))
		out.ContentLength = int64(len(wire))
	}
	forwarded = true
	response, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, false, err
	}
	if response.StatusCode != http.StatusOK || response.Header.Get(ProtectedHeader) != "1" {
		if isRetryableOuterStatus(response.StatusCode) {
			retryAfter := sanitizeRetryAfter(response.Header.Get("Retry-After"))
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			return syntheticOuterResponse(req, response.StatusCode, retryAfter), false, nil
		}
		_ = response.Body.Close()
		missing := response.StatusCode == http.StatusUnauthorized && response.Header.Get(sessionMissingHeader) == "1"
		if missing {
			t.mu.Lock()
			if t.session != nil && t.session.id == session.id {
				clear(t.session.root[:])
				t.session = nil
			}
			t.mu.Unlock()
		}
		if response.StatusCode == http.StatusRequestEntityTooLarge && strings.HasPrefix(req.URL.Path, "/api/clients/transfer/") {
			// A proxy can reject ciphertext before the origin sees it. Expose
			// only this transport failure so existing chunk sizing can shrink.
			return &http.Response{StatusCode: http.StatusRequestEntityTooLarge, Status: "413 Request Entity Too Large", Body: http.NoBody, Header: make(http.Header), Request: req}, false, nil
		}
		return nil, missing, ErrAuthentication
	}
	kind, data, err := receive.open(response.Body)
	var result responseMetadata
	if err != nil || kind != metadataRecord || decodeMetadata(data, &result) != nil || result.Status < 200 || result.Status > 599 {
		_ = response.Body.Close()
		return nil, false, ErrAuthentication
	}
	if result.Authenticated && !session.authenticated {
		t.mu.Lock()
		if t.session != nil && t.session.id == session.id {
			t.session.authenticated = true
		}
		t.mu.Unlock()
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
	return response, false, nil
}

func parseLength(value string) (int64, error) { return strconv.ParseInt(value, 10, 64) }

func (t *protectedTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
