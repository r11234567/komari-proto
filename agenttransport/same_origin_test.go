package agenttransport

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	websshv1 "github.com/r11234567/komari-proto/gen/go/komari/webssh/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/webssh/v1/websshv1connect"
	"github.com/r11234567/komari-proto/signatures"
)

func newProtectedFixture(t *testing.T, handler http.Handler, inspect func(*http.Request), revise func(*http.Response) error) (*httptest.Server, string) {
	t.Helper()
	pub, priv, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	pin := filepath.Join(t.TempDir(), "panel.pub")
	if err := os.WriteFile(pin, []byte(base64.StdEncoding.EncodeToString(pub)), 0600); err != nil {
		t.Fatal(err)
	}
	exchanges := &ExchangeServer{Sign: func(_, message []byte) ([]byte, error) { return signatures.Sign(signatures.MLDSA65, priv, message) }}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == HandshakePath {
			exchanges.Handshake(w, r)
			return
		}
		exchanges.ServeProtected(w, r, handler)
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)
	backend, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	reverse := &httputil.ReverseProxy{
		Transport: origin.Client().Transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			if inspect != nil {
				inspect(r.In)
				if r.In.Method != http.MethodGet {
					r.Out.Body = r.In.Body
				}
			}
			r.SetURL(backend)
			r.SetXForwarded()
		},
		ModifyResponse: revise,
		FlushInterval:  -1,
	}
	edge := httptest.NewUnstartedServer(reverse)
	edge.EnableHTTP2 = true
	edge.StartTLS()
	t.Cleanup(edge.Close)
	return edge, pin
}

type terminalFixture struct {
	websshv1connect.UnimplementedWebSSHServiceHandler
}

func (terminalFixture) AttachSession(_ context.Context, stream *connect.BidiStream[websshv1.AttachSessionRequest, websshv1.AttachSessionResponse]) error {
	for range 2 {
		if _, err := stream.Receive(); err != nil {
			return err
		}
		if err := stream.Send(&websshv1.AttachSessionResponse{}); err != nil {
			return err
		}
	}
	if _, err := stream.Receive(); !errors.Is(err, io.EOF) {
		return err
	}
	stream.ResponseTrailer().Set("X-Fixture-Trailer", "protected")
	return nil
}

func TestSameOriginGeneratedDuplexClients(t *testing.T) {
	_, handler := websshv1connect.NewWebSSHServiceHandler(terminalFixture{})
	edge, pin := newProtectedFixture(t, handler, nil, nil)
	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		options []connect.ClientOption
	}{
		{name: "connect"}, {name: "grpc", options: []connect.ClientOption{connect.WithGRPC()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			s := websshv1connect.NewWebSSHServiceClient(client, edge.URL, tc.options...).AttachSession(ctx)
			defer s.CloseResponse()
			for range 2 {
				if err := s.Send(&websshv1.AttachSessionRequest{}); err != nil {
					t.Fatal(err)
				}
				if _, err := s.Receive(); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.CloseRequest(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Receive(); !errors.Is(err, io.EOF) {
				t.Fatalf("terminal stream end: %v", err)
			}
			if s.ResponseTrailer().Get("X-Fixture-Trailer") != "protected" {
				t.Fatalf("terminal trailers: %v", s.ResponseTrailer())
			}
		})
	}
}

func TestSameOriginThroughTLSTerminatingProxy(t *testing.T) {
	const secret = "fixture-token-or-business-payload"
	var calls atomic.Int32
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "DPoP "+secret || r.Header.Get("DPoP") != secret {
			t.Errorf("inner authorization was not preserved")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read protected request: %v", err)
		}
		w.Header().Set("X-Business-Reply", secret)
		w.Header().Add("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(data)
		w.Header().Set("Grpc-Status", "0")
	}), func(r *http.Request) {
		for _, name := range []string{"Authorization", "Dpop", "X-Business-Reply"} {
			if r.Header.Get(name) != "" {
				t.Errorf("cleartext header %s at proxy", name)
			}
		}
		if r.Header.Get("Cf-Access-Client-Secret") != "edge-only" {
			t.Errorf("Cloudflare Access header lost")
		}
		if r.URL.Path != HandshakePath && r.Method != http.MethodGet && r.Body != http.NoBody {
			wire, err := io.ReadAll(r.Body)
			if err != nil || bytes.Contains(wire, []byte(secret)) {
				t.Errorf("sent plaintext or invalid outer body: %v", err)
			}
			r.Body = io.NopCloser(bytes.NewReader(wire))
		}
	}, func(r *http.Response) error {
		if r.Header.Get("X-Business-Reply") != "" {
			t.Errorf("cleartext response metadata at proxy")
		}
		if r.Header.Get(ProtectedHeader) != "" {
			wire, err := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if err != nil {
				return err
			}
			if bytes.Contains(wire, []byte(secret)) {
				t.Errorf("plain business response at proxy")
			}
			r.Body = io.NopCloser(bytes.NewReader(wire))
		}
		return nil
	})
	access := http.Header{"Cf-Access-Client-Secret": {"edge-only"}}
	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, access)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, content string
		body                  string
	}{
		{http.MethodPost, "/komari.example/Unary", "application/proto", secret},
		{http.MethodPost, "/komari.example/Duplex", "application/grpc", secret},
		{http.MethodPost, "/api/clients/transfer/fixture", "application/octet-stream", strings.Repeat(secret, 2000)},
		{http.MethodGet, "/ping", "", ""},
	} {
		req, err := http.NewRequest(tc.method, edge.URL+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "DPoP "+secret)
		req.Header.Set("Dpop", secret)
		if tc.content != "" {
			req.Header.Set("Content-Type", tc.content)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || string(body) != tc.body || response.StatusCode != http.StatusCreated ||
			response.Header.Get("X-Business-Reply") != secret || response.Trailer.Get("Grpc-Status") != "0" {
			t.Fatalf("incorrect protected response for %s: status=%d length=%d trailer=%v err=%v", tc.path, response.StatusCode, len(body), response.Trailer, err)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("business calls: %d", calls.Load())
	}
}

func TestSameOriginDuplexFlushAndTruncation(t *testing.T) {
	var truncate atomic.Bool
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var frame [5]byte
		for range 2 {
			if _, err := io.ReadFull(r.Body, frame[:]); err != nil {
				return
			}
			_, _ = w.Write(frame[:])
			w.(http.Flusher).Flush()
		}
		if _, err := io.ReadAll(r.Body); err != nil {
			t.Errorf("missing authenticated request EOF: %v", err)
		}
	}), nil, func(r *http.Response) error {
		if truncate.Load() && r.Header.Get(ProtectedHeader) != "" {
			wire, err := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if err != nil {
				return err
			}
			r.Body = io.NopCloser(bytes.NewReader(wire[:len(wire)-1]))
			r.ContentLength = -1
			r.Header.Del("Content-Length")
		}
		return nil
	})
	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, edge.URL+"/komari.example/Duplex", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	go func() { _, _ = pw.Write([]byte("first")) }()
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var first [5]byte
	if _, err := io.ReadFull(response.Body, first[:]); err != nil || string(first[:]) != "first" {
		t.Fatalf("missing first frame: %q %v", first, err)
	}
	if _, err := pw.Write([]byte("later")); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	next, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(next) != "later" {
		t.Fatalf("missing later frame: %q %v", next, err)
	}
	truncate.Store(true)
	response, err = client.Post(edge.URL+"/komari.example/Duplex", "application/grpc", strings.NewReader("firstlater"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("accepted truncated response: %v", err)
	}
}

func TestSameOriginRejectsWrongPinTamperingAndReplay(t *testing.T) {
	var hit atomic.Int32
	var tamper atomic.Bool
	var savedBody []byte
	var savedHeader http.Header
	var savedMu sync.Mutex
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit.Add(1)
		_, _ = w.Write([]byte("confirmed"))
	}), func(r *http.Request) {
		if r.URL.Path == HandshakePath {
			return
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read near-side records: %v", err)
			return
		}
		if tamper.Load() {
			wire[len(wire)-1] ^= 1
		}
		savedMu.Lock()
		savedBody, savedHeader = bytes.Clone(wire), r.Header.Clone()
		savedMu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(wire))
	}, nil)
	pub, _, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(t.TempDir(), "wrong.pub")
	if err := os.WriteFile(wrong, []byte(base64.StdEncoding.EncodeToString(pub)), 0600); err != nil {
		t.Fatal(err)
	}
	wrongClient, err := NewSameOriginClient(edge.Client(), edge.URL, wrong, nil)
	if err != nil {
		t.Fatal(err)
	}
	target := edge.URL + "/komari.example/Unary"
	if resp, err := wrongClient.Post(target, "application/proto", strings.NewReader("go")); resp != nil || !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong pin: %v, %v", resp, err)
	}
	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}
	tamper.Store(true)
	if resp, err := client.Post(target, "application/proto", strings.NewReader("go")); resp != nil || !errors.Is(err, ErrAuthentication) {
		t.Fatalf("altered request: %v, %v", resp, err)
	}
	if hit.Load() != 0 {
		t.Fatal("an unauthenticated request reached the business handler")
	}
	tamper.Store(false)
	resp, err := client.Post(target, "application/proto", strings.NewReader("go"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	savedMu.Lock()
	wire, headers := savedBody, savedHeader
	savedMu.Unlock()
	replay, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	replay.Header = headers
	response, err := edge.Client().Do(replay)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized || hit.Load() != 1 {
		t.Fatalf("replay status %d, business calls %d", response.StatusCode, hit.Load())
	}
}
