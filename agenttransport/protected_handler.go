package agenttransport

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	protectedGETHeader = "X-Komari-PQ-Get"
	maxProtectedUnary  = 8 << 20
)

var transportHeaders = []string{"Connection", "Transfer-Encoding", "Upgrade", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization"}

// ServeProtected unwraps one exchange before passing the request to existing
// authorization and business handlers. The outer proxy sees its original
// method, path and protocol content type, plus encrypted records.
func (s *ExchangeServer) ServeProtected(w http.ResponseWriter, r *http.Request, handler http.Handler) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	id, enc := r.Header.Get(ProtectedHeader), r.Header.Get(EncapsulationHeader)
	if len(id) != 32 || len(enc) != base64.RawURLEncoding.EncodedLen(1120) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pending, ok := s.take(id)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	decoded, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	recipient, err := hpke.NewRecipient(decoded, pending.key, hpke.HKDFSHA256(), hpke.ExportOnly(), infoForRequest(pending.info, r))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	receive, send, err := exchangeCiphers(recipient)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(exchangeLifetime))
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	source := r.Body
	if raw := r.Header.Get(protectedGETHeader); raw != "" {
		if r.Method != http.MethodGet || r.ContentLength > 0 || len(raw) > 12<<10 || !emptyBody(r.Body) {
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
	kind, data, err := receive.open(source)
	var meta requestMetadata
	if err != nil || kind != metadataRecord || decodeMetadata(data, &meta) != nil || meta.ContentLength < -1 ||
		meta.Header.Get("Content-Type") != r.Header.Get("Content-Type") || meta.Header.Get("Origin") != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r = r.Clone(r.Context())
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
	r.Body = &openedBody{source: source, cipher: receive}
	r.ContentLength = meta.ContentLength
	r.TransferEncoding = nil
	if r.ProtoMajor == 1 && meta.ContentLength < 0 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/connect+") {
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
	// A complete, known-length RPC must authenticate its end before the
	// handler can apply mutations, even if its decoder stops after one frame.
	if meta.HasBody && meta.ContentLength >= 0 && !strings.HasPrefix(r.URL.Path, "/api/clients/transfer/") {
		if meta.ContentLength > maxProtectedUnary {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		plain, err := io.ReadAll(io.LimitReader(r.Body, meta.ContentLength+1))
		if err != nil || int64(len(plain)) != meta.ContentLength {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(plain))
	}
	_ = controller.SetReadDeadline(time.Time{})
	output := &protectedWriter{outer: w, header: make(http.Header), cipher: send, contentType: r.Header.Get("Content-Type")}
	handler.ServeHTTP(output, r)
	output.finish()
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
	data, err := json.Marshal(responseMetadata{Header: header, Status: status})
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
