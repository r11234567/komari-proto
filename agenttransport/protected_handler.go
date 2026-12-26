package agenttransport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	protectedGETHeader = "X-Komari-PQ-Get"
	maxProtectedUnary  = 8 << 20
	maxBootstrapBody   = 16 << 10
)

var transportHeaders = []string{"Connection", "Transfer-Encoding", "Upgrade", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization"}

type RequestPolicy struct {
	// Bootstrap requests authenticate their complete body within a small limit.
	Bootstrap bool
	// Streaming allows the handler to consume records after its own authorization.
	Streaming bool
}

// ServeProtected authenticates the session metadata and unwraps records before
// passing control to the existing authorization and business handlers.
func (s *ExchangeServer) ServeProtected(w http.ResponseWriter, r *http.Request, handler http.Handler, policy RequestPolicy) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	id := r.Header.Get(ProtectedHeader)
	seq, err := strconv.ParseUint(r.Header.Get(sequenceHeader), 10, 64)
	if HasOrigin(r.Header) || len(id) != 32 || err != nil || seq == 0 || seq > maxRequestSequence {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	item, root, status := s.lookup(id)
	if status != 0 {
		if status == http.StatusUnauthorized {
			w.Header().Set(sessionMissingHeader, "1")
		} else if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "2")
		}
		w.WriteHeader(status)
		return
	}
	defer clear(root[:])
	receive, send, err := sessionCiphers(root[:], id, seq, r)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(handshakeTimeout))
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	source := r.Body
	if source == nil {
		source = http.NoBody
	}
	if raw := r.Header.Get(protectedGETHeader); raw != "" {
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(raw) > 12<<10 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		source = io.NopCloser(bytes.NewReader(data))
	}
	select {
	case s.requestIntros <- struct{}{}:
	default:
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	kind, data, err := receive.open(source)
	<-s.requestIntros
	var meta requestMetadata
	if err != nil || kind != metadataRecord || decodeMetadata(data, &meta) != nil || meta.ContentLength < -1 ||
		mediaType(meta.Header.Get("Content-Type")) != mediaType(r.Header.Get("Content-Type")) || HasOrigin(meta.Header) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	agent, fresh := s.recordRequest(id, item, seq)
	if !fresh {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	defer s.endRequest(item)
	if !policy.Bootstrap && !policy.Streaming && meta.HasBody && meta.ContentLength < 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if policy.Bootstrap && meta.ContentLength > maxBootstrapBody ||
		!policy.Streaming && meta.ContentLength > maxProtectedUnary {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if policy.Bootstrap {
		select {
		case s.guestBodies <- struct{}{}:
			defer func() { <-s.guestBodies }()
		default:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
	}
	ctx := context.WithValue(r.Context(), sessionContextKey{}, sessionContext{server: s, id: id, item: item})
	r = r.Clone(context.WithValue(ctx, sessionAgentKey{}, agent))
	proxy := r.Header
	r.Header = meta.Header
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	for key := range r.Header {
		lower := strings.ToLower(key)
		if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "cf-") || lower == "forwarded" || lower == "x-real-ip" {
			delete(r.Header, key)
		}
	}
	for _, key := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-IP", "Cf-Connecting-Ip"} {
		if values := proxy.Values(key); len(values) != 0 {
			r.Header[http.CanonicalHeaderKey(key)] = values
		}
	}
	for _, key := range transportHeaders {
		r.Header.Del(key)
	}
	opened := &openedBody{source: source, cipher: receive}
	r.Body = opened
	r.ContentLength = meta.ContentLength
	r.TransferEncoding = nil
	contentType := mediaType(r.Header.Get("Content-Type"))
	if r.ProtoMajor == 1 && policy.Streaming && meta.ContentLength < 0 && strings.HasPrefix(contentType, "application/connect+") {
		// The inner Connect handler can respond while the HTTP/1 client
		// request is still arriving. HTTP/2 already permits this.
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			w.WriteHeader(http.StatusHTTPVersionNotSupported)
			return
		}
	}
	if !meta.HasBody {
		if meta.ContentLength != 0 || !emptyBody(r.Body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = http.NoBody
	}
	if meta.HasBody && !policy.Bootstrap && !policy.Streaming {
		r.Body = &sizedBody{ReadCloser: opened, left: meta.ContentLength}
	}
	// Pre-authentication enrollment needs at most a small, complete message.
	// Other unary bodies are read only after application proof validation.
	if meta.HasBody && policy.Bootstrap {
		var plain []byte
		var err error
		if meta.ContentLength >= 0 {
			plain, err = io.ReadAll(io.LimitReader(r.Body, meta.ContentLength+1))
			if err != nil || int64(len(plain)) != meta.ContentLength {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else {
			plain, err = io.ReadAll(io.LimitReader(r.Body, maxBootstrapBody+1))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(plain) > maxBootstrapBody {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			r.ContentLength = int64(len(plain))
		}
		r.Body = io.NopCloser(bytes.NewReader(plain))
	}
	if policy.Streaming {
		_ = controller.SetReadDeadline(time.Time{})
	}
	output := &protectedWriter{outer: w, header: make(http.Header), cipher: send, contentType: contentType,
		session: sessionContext{server: s, id: id, item: item}}
	handler.ServeHTTP(output, r)
	output.finish()
}

type sizedBody struct {
	io.ReadCloser
	left int64
}

func (b *sizedBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		if emptyBody(b.ReadCloser) {
			return 0, io.EOF
		}
		return 0, errRecord
	}
	n, err := b.ReadCloser.Read(p[:min(int64(len(p)), b.left)])
	b.left -= int64(n)
	if err == io.EOF && b.left != 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func emptyBody(r io.Reader) bool {
	var data [1]byte
	n, err := io.ReadFull(r, data[:])
	return n == 0 && err == io.EOF
}

type protectedWriter struct {
	outer       http.ResponseWriter
	header      http.Header
	cipher      *recordCipher
	contentType string
	session     sessionContext
	started     bool
	err         error
}

func (w *protectedWriter) Unwrap() http.ResponseWriter { return w.outer }
func (w *protectedWriter) Header() http.Header         { return w.header }

func (w *protectedWriter) WriteHeader(status int) {
	if w.started {
		return
	}
	w.started = true
	header := w.header.Clone()
	for _, name := range header.Values("Trailer") {
		for _, key := range strings.Split(name, ",") {
			header.Del(strings.TrimSpace(key))
		}
	}
	for key := range header {
		if strings.HasPrefix(key, http.TrailerPrefix) {
			delete(header, key)
		}
	}
	data, err := json.Marshal(responseMetadata{Header: header, Status: status, Authenticated: w.session.authenticated()})
	if err != nil {
		w.err = err
		return
	}
	frame, err := w.cipher.seal(metadataRecord, data)
	if err != nil {
		w.err = err
		return
	}
	outer := w.outer.Header()
	contentType := w.contentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	outer.Set("Content-Type", contentType)
	outer.Set(ProtectedHeader, "1")
	outer.Set("X-Accel-Buffering", "no")
	if strings.HasPrefix(contentType, "application/grpc") {
		outer.Add("Trailer", "Grpc-Status")
	}
	w.outer.WriteHeader(http.StatusOK)
	_, w.err = w.outer.Write(frame)
}

func (w *protectedWriter) Write(data []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	written := 0
	for len(data) > 0 && w.err == nil {
		n := min(len(data), recordSize)
		frame, err := w.cipher.seal(dataRecord, data[:n])
		if err == nil {
			_, err = w.outer.Write(frame)
		}
		if err != nil {
			w.err = err
			break
		}
		written += n
		data = data[n:]
	}
	return written, w.err
}

func (w *protectedWriter) Flush() { _ = w.FlushError() }

func (w *protectedWriter) FlushError() error {
	w.WriteHeader(http.StatusOK)
	if w.err != nil {
		return w.err
	}
	return http.NewResponseController(w.outer).Flush()
}

func (w *protectedWriter) finish() {
	w.WriteHeader(http.StatusOK)
	if w.err != nil {
		return
	}
	trailers := make(http.Header)
	for _, name := range w.header.Values("Trailer") {
		for _, key := range strings.Split(name, ",") {
			key = http.CanonicalHeaderKey(strings.TrimSpace(key))
			if values := w.header.Values(key); len(values) != 0 {
				trailers[key] = values
			}
		}
	}
	for key, values := range w.header {
		if name, found := strings.CutPrefix(key, http.TrailerPrefix); found {
			trailers[http.CanonicalHeaderKey(name)] = values
		}
	}
	data, err := json.Marshal(trailers)
	if err != nil {
		return
	}
	frame, err := w.cipher.seal(endRecord, data)
	if err == nil {
		_, err = w.outer.Write(frame)
		if err == nil && strings.HasPrefix(w.contentType, "application/grpc") {
			w.outer.Header().Set("Grpc-Status", "0")
		}
	}
}
