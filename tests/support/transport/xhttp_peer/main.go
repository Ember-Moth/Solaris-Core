// Command xhttp-peer is an independent XHTTP server for Solaris contract
// tests: TLS + HTTP/2 from the Go standard library, a VLESS echo behind the
// default path placements, and one JSON line per request event.
//
// The first path segment selects a scenario: ok, delay1 (seq 1 answers late),
// fail3 (seq 3 gets 500), get404 (download GET gets 404), one500 (stream-one
// POST gets 500). Usage: xhttp-peer cert.pem key.pem
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var out = json.NewEncoder(os.Stdout)
var outMu sync.Mutex

func emit(event map[string]any) {
	event["t"] = time.Now().UnixNano()
	outMu.Lock()
	defer outMu.Unlock()
	_ = out.Encode(event)
}

// session reorders uploads by seq and runs a VLESS echo over them.
type session struct {
	mu      sync.Mutex
	pending map[uint64][]byte
	next    uint64
	input   []byte
	header  bool
	down    chan []byte
}

var sessions sync.Map

func get(id string) *session {
	s, _ := sessions.LoadOrStore(id, &session{pending: map[uint64][]byte{}, down: make(chan []byte, 1024)})
	return s.(*session)
}

// feed consumes ordered upload bytes: strip the VLESS request, echo the rest.
func (s *session) feed(data []byte) {
	s.input = append(s.input, data...)
	if !s.header {
		// Version, UUID, addons, command, then port and a VMess-style address.
		in := s.input
		if len(in) < 19 || len(in) < 19+int(in[17]) {
			return
		}
		n := 18 + int(in[17])
		command := in[n]
		n++
		if command != 3 {
			if len(in) < n+4 {
				return
			}
			switch in[n+2] {
			case 1:
				n += 3 + 4
			case 2:
				n += 3 + 1 + int(in[n+3])
			case 3:
				n += 3 + 16
			}
		}
		if len(in) < n {
			return
		}
		s.header = true
		s.input = in[n:]
		s.down <- []byte{0, 0}
	}
	if len(s.input) > 0 {
		s.down <- append([]byte(nil), s.input...)
		s.input = s.input[:0]
	}
}

func (s *session) push(seq uint64, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[seq] = data
	for {
		data, ok := s.pending[s.next]
		if !ok {
			return
		}
		delete(s.pending, s.next)
		s.next++
		s.feed(data)
	}
}

func padding(r *http.Request) int {
	if ref := r.Header.Get("Referer"); ref != "" {
		if u, err := url.Parse(ref); err == nil {
			return len(u.Query().Get("x_padding"))
		}
	}
	return -1
}

func handle(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	scenario, id, seq := parts[0], "", int64(-1)
	if len(parts) > 1 {
		id = parts[1]
	}
	if len(parts) > 2 && parts[2] != "" {
		seq, _ = strconv.ParseInt(parts[2], 10, 64)
	}
	event := map[string]any{"event": "request", "method": r.Method, "path": r.URL.Path, "scenario": scenario,
		"session": id, "seq": seq, "padding": padding(r), "proto": r.Proto,
		"content_type": r.Header.Get("Content-Type"), "content_length": r.ContentLength,
		"user_agent": r.Header.Get("User-Agent"), "authority": r.Host}
	switch {
	case r.Method == http.MethodGet && id != "":
		emit(event)
		if scenario == "get404" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s := get(id)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		for {
			select {
			case data := <-s.down:
				if _, err := w.Write(data); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				emit(map[string]any{"event": "download-closed", "session": id})
				return
			}
		}
	case id != "" && seq >= 0:
		body, err := io.ReadAll(r.Body)
		event["length"] = len(body)
		emit(event)
		if err != nil || (scenario == "fail3" && seq == 3) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		get(id).push(uint64(seq), body)
		if scenario == "delay1" && seq == 1 {
			time.Sleep(1500 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
		emit(map[string]any{"event": "response", "session": id, "seq": seq})
	case id != "":
		// stream-up: the upload is one streaming body for this session.
		emit(event)
		s := get(id)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		buf := make([]byte, 32768)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				s.mu.Lock()
				s.feed(append([]byte(nil), buf[:n]...))
				s.mu.Unlock()
			}
			if err != nil {
				emit(map[string]any{"event": "upload-ended", "session": id})
				return
			}
		}
	default:
		// stream-one: one POST carries both directions.
		emit(event)
		if scenario == "one500" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		s := &session{pending: map[uint64][]byte{}, down: make(chan []byte, 1024)}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 32768)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					s.feed(append([]byte(nil), buf[:n]...))
				}
				if err != nil {
					return
				}
			}
		}()
		for {
			select {
			case data := <-s.down:
				if _, err := w.Write(data); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			case <-done:
				emit(map[string]any{"event": "upload-ended", "session": ""})
				return
			case <-r.Context().Done():
				return
			}
		}
	}
}

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(handle),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}}
	fmt.Printf("{\"port\":%d}\n", listener.Addr().(*net.TCPAddr).Port)
	_ = server.ServeTLS(listener, "", "")
}
