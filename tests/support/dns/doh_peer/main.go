// Independent RFC 8484 DNS-over-HTTPS peer for the Solaris DoH client contract.
//
// It speaks HTTP/2 directly through x/net/http2 frames and HPACK (not through
// net/http), so every fault below is injected at the frame level and none of it
// shares code with the client under test. The scenario is selected by the first
// label of the DNS question name (for example "ok.doh.test"). Statistics are
// exposed on a separate cleartext control port. Loopback only.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type options struct {
	cert, key, host, alpn string
	cbc, plain            bool
	maxStreams, window    uint
	ackDelay              time.Duration
}

var opts options

type request struct {
	Conn          int    `json:"conn"`
	Stream        uint32 `json:"stream"`
	Method        string `json:"method"`
	Scheme        string `json:"scheme"`
	Path          string `json:"path"`
	Authority     string `json:"authority"`
	ContentType   string `json:"content_type"`
	Accept        string `json:"accept"`
	ContentLength string `json:"content_length"`
	BodyLen       int    `json:"body_len"`
	DNSID         int    `json:"dns_id"`
	QType         int    `json:"qtype"`
	Scenario      string `json:"scenario"`
	Name          string `json:"name"`
	Headers       int    `json:"headers"`
}
type reset struct {
	Conn   int    `json:"conn"`
	Stream uint32 `json:"stream"`
	Code   uint32 `json:"code"`
}
type clientSettings struct {
	EnablePush int64 `json:"enable_push"`
	MaxStreams int64 `json:"max_concurrent_streams"`
	MaxHeader  int64 `json:"max_header_list_size"`
	Count      int   `json:"count"`
}
type statistics struct {
	mu              sync.Mutex
	Connections     int            `json:"connections"`
	Plain           int            `json:"plain_connections"`
	HandshakeErrors int            `json:"handshake_errors"`
	HTTP1           int            `json:"http1_requests"`
	ALPN            map[string]int `json:"alpn"`
	Requests        []request      `json:"requests"`
	Resets          []reset        `json:"resets"`
	Pings           int            `json:"pings"`
	PingsAnswered   int            `json:"pings_answered"`
	GoAways         int            `json:"goaways_received"`
	GoAwaysSent     int            `json:"goaways_sent"`
	PushPromises    int            `json:"push_promises"`
	PushResets      int            `json:"push_resets"`
	MaxConcurrent   int            `json:"max_concurrent"`
	FlowViolations  int            `json:"flow_violations"`
	Closed          int            `json:"closed_by_client"`
	Settings        clientSettings `json:"client_settings"`
	Bad             []string       `json:"bad"`
	active          int
}

var stats = &statistics{ALPN: map[string]int{}, Settings: clientSettings{EnablePush: -1, MaxStreams: -1, MaxHeader: -1}}

func (s *statistics) bad(format string, args ...any) {
	s.mu.Lock()
	s.Bad = append(s.Bad, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}
func (s *statistics) with(f func()) { s.mu.Lock(); f(); s.mu.Unlock() }
func (s *statistics) snapshot() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Requests == nil {
		s.Requests = []request{}
	}
	if s.Resets == nil {
		s.Resets = []reset{}
	}
	if s.Bad == nil {
		s.Bad = []string{}
	}
	out, _ := json.Marshal(s)
	return out
}
func (s *statistics) reset() {
	s.mu.Lock()
	s.Connections, s.Plain, s.HandshakeErrors, s.HTTP1 = 0, 0, 0, 0
	s.ALPN, s.Requests, s.Resets, s.Bad = map[string]int{}, nil, nil, nil
	s.Pings, s.PingsAnswered, s.GoAways, s.GoAwaysSent, s.PushPromises, s.PushResets = 0, 0, 0, 0, 0, 0
	s.MaxConcurrent, s.FlowViolations, s.Closed, s.active = 0, 0, 0, 0
	s.Settings = clientSettings{EnablePush: -1, MaxStreams: -1, MaxHeader: -1}
	s.mu.Unlock()
}

var connectionCounter int32

// ---- DNS helpers (minimal, independent of the C implementation) ----

type question struct {
	raw   []byte // question section including QTYPE/QCLASS
	name  string
	qtype int
	id    int
	flags int
}

func parseQuery(q []byte) (question, bool) {
	if len(q) < 12 {
		return question{}, false
	}
	out := question{id: int(binary.BigEndian.Uint16(q)), flags: int(binary.BigEndian.Uint16(q[2:]))}
	offset, labels := 12, []string{}
	for {
		if offset >= len(q) {
			return out, false
		}
		n := int(q[offset])
		if n == 0 {
			offset++
			break
		}
		if n > 63 || offset+1+n > len(q) {
			return out, false
		}
		labels = append(labels, string(q[offset+1:offset+1+n]))
		offset += 1 + n
	}
	if offset+4 > len(q) {
		return out, false
	}
	out.raw = q[12 : offset+4]
	out.qtype = int(binary.BigEndian.Uint16(q[offset:]))
	out.name = strings.Join(labels, ".")
	return out, true
}
func u32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func u16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func aRecord(ttl uint32) []byte {
	r := []byte{0xc0, 0x0c, 0, 1, 0, 1}
	r = append(r, u32(ttl)...)
	return append(r, 0, 4, 127, 0, 0, 42)
}
func encodeName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}
func soaRecord(ttl, minimum uint32) []byte {
	rdata := append(encodeName("ns.doh.test"), encodeName("hostmaster.doh.test")...)
	for _, v := range []uint32{1, 3600, 600, 86400, minimum} {
		rdata = append(rdata, u32(v)...)
	}
	r := []byte{0xc0, 0x0c, 0, 6, 0, 1}
	r = append(r, u32(ttl)...)
	r = append(r, u16(uint16(len(rdata)))...)
	return append(r, rdata...)
}
func reply(q question, id int, flags int, rcode int, answers [][]byte, authority [][]byte) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out, uint16(id))
	binary.BigEndian.PutUint16(out[2:], uint16(flags|rcode))
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(out[8:], uint16(len(authority)))
	out = append(out, q.raw...)
	for _, r := range answers {
		out = append(out, r...)
	}
	for _, r := range authority {
		out = append(out, r...)
	}
	return out
}

const normalFlags = 0x8180

// ---- HTTP/2 connection ----

type stream struct {
	id        uint32
	method    string
	headers   []hpack.HeaderField
	body      []byte
	cancelled atomic.Bool
	q         question
	scenario  string
	counted   bool
}
type conn struct {
	raw           net.Conn
	index         int
	fr            *http2.Framer
	wmu           sync.Mutex
	encBuf        bytes.Buffer
	enc           *hpack.Encoder
	mu            sync.Mutex
	streams       map[uint32]*stream
	credit        int
	lastProcessed uint32
	dropPings     bool
	closed        atomic.Bool
}

func (c *conn) fail(err error) {
	if err != nil && !c.closed.Load() {
		stats.bad("write: %v", err)
	}
}
func (c *conn) sendHeaders(id uint32, end bool, fields ...hpack.HeaderField) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.encBuf.Reset()
	for _, f := range fields {
		_ = c.enc.WriteField(f)
	}
	block := append([]byte(nil), c.encBuf.Bytes()...)
	const chunk = 16000
	first := true
	for {
		fragment := block
		last := true
		if len(fragment) > chunk {
			fragment, last = block[:chunk], false
		}
		if first {
			c.fail(c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: fragment, EndStream: end, EndHeaders: last}))
			first = false
		} else {
			c.fail(c.fr.WriteContinuation(id, last, fragment))
		}
		if last {
			return
		}
		block = block[chunk:]
	}
}
func (c *conn) sendData(id uint32, end bool, data []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for len(data) > 16384 {
		c.fail(c.fr.WriteData(id, false, data[:16384]))
		data = data[16384:]
	}
	c.fail(c.fr.WriteData(id, end, data))
}
func (c *conn) sendReset(id uint32, code http2.ErrCode) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.fail(c.fr.WriteRSTStream(id, code))
}
func (c *conn) sendGoAway(last uint32, code http2.ErrCode) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	stats.with(func() { stats.GoAwaysSent++ })
	c.fail(c.fr.WriteGoAway(last, code, nil))
}
func hf(name, value string) hpack.HeaderField { return hpack.HeaderField{Name: name, Value: value} }
func (c *conn) final(st *stream, body []byte, extra ...hpack.HeaderField) {
	fields := []hpack.HeaderField{hf(":status", "200"), hf("content-type", "application/dns-message"),
		hf("content-length", fmt.Sprint(len(body))), hf("cache-control", "max-age=60")}
	c.sendHeaders(st.id, false, append(fields, extra...)...)
	c.sendData(st.id, true, body)
	c.finish(st)
}
func (c *conn) finish(st *stream) {
	stats.with(func() {
		if st.counted {
			st.counted = false
			stats.active--
		}
	})
}
func (c *conn) closeNow() { c.closed.Store(true); _ = c.raw.Close() }

func (c *conn) run() {
	magic := make([]byte, len(http2.ClientPreface))
	_ = c.raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c.raw, magic); err != nil || string(magic) != http2.ClientPreface {
		stats.bad("client preface missing or invalid")
		return
	}
	_ = c.raw.SetReadDeadline(time.Time{})
	c.fr = http2.NewFramer(c.raw, c.raw)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.fr.MaxHeaderListSize = 1 << 20
	c.enc = hpack.NewEncoder(&c.encBuf)
	c.streams = map[uint32]*stream{}
	c.credit = 65535
	var settings []http2.Setting
	if opts.maxStreams > 0 {
		settings = append(settings, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: uint32(opts.maxStreams)})
	}
	if opts.window > 0 {
		settings = append(settings, http2.Setting{ID: http2.SettingInitialWindowSize, Val: uint32(opts.window)})
	}
	c.wmu.Lock()
	c.fail(c.fr.WriteSettings(settings...))
	c.wmu.Unlock()
	for {
		frame, err := c.fr.ReadFrame()
		if err != nil {
			if !c.closed.Load() {
				if _, ok := err.(http2.ConnectionError); ok {
					stats.bad("connection error from client: %v", err)
				} else if err == io.EOF || strings.Contains(err.Error(), "closed") || strings.Contains(err.Error(), "reset") || strings.Contains(err.Error(), "EOF") {
					stats.with(func() { stats.Closed++ })
				} else {
					stats.bad("read: %v", err)
				}
			}
			c.mu.Lock()
			for _, st := range c.streams {
				st.cancelled.Store(true)
			}
			c.mu.Unlock()
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			stats.with(func() {
				stats.Settings.Count++
				if v, ok := f.Value(http2.SettingEnablePush); ok {
					stats.Settings.EnablePush = int64(v)
				}
				if v, ok := f.Value(http2.SettingMaxConcurrentStreams); ok {
					stats.Settings.MaxStreams = int64(v)
				}
				if v, ok := f.Value(http2.SettingMaxHeaderListSize); ok {
					stats.Settings.MaxHeader = int64(v)
				}
			})
			ack := func() {
				c.wmu.Lock()
				c.fail(c.fr.WriteSettingsAck())
				c.wmu.Unlock()
			}
			if opts.ackDelay > 0 {
				time.AfterFunc(opts.ackDelay, ack)
			} else {
				ack()
			}
		case *http2.MetaHeadersFrame:
			c.onHeaders(f)
		case *http2.DataFrame:
			c.onData(f)
		case *http2.RSTStreamFrame:
			stats.with(func() {
				stats.Resets = append(stats.Resets, reset{c.index, f.StreamID, uint32(f.ErrCode)})
				if f.StreamID%2 == 0 {
					stats.PushResets++
				}
			})
			c.mu.Lock()
			if st := c.streams[f.StreamID]; st != nil {
				st.cancelled.Store(true)
				c.finish(st)
			}
			c.mu.Unlock()
		case *http2.PingFrame:
			stats.with(func() {
				if !f.IsAck() {
					stats.Pings++
				}
			})
			if !f.IsAck() && !c.dropPings {
				c.wmu.Lock()
				c.fail(c.fr.WritePing(true, f.Data))
				c.wmu.Unlock()
				stats.with(func() { stats.PingsAnswered++ })
			}
		case *http2.GoAwayFrame:
			stats.with(func() { stats.GoAways++ })
		}
	}
}

func (c *conn) onData(f *http2.DataFrame) {
	c.mu.Lock()
	st := c.streams[f.StreamID]
	c.mu.Unlock()
	if st == nil {
		return
	}
	n := len(f.Data())
	st.body = append(st.body, f.Data()...)
	if opts.window > 0 {
		c.mu.Lock()
		c.credit -= n
		over := c.credit < 0
		c.mu.Unlock()
		if over || len(st.body) > int(opts.window)*64 {
			stats.with(func() { stats.FlowViolations++ })
		}
		// Release credit slowly, so a client that ignores flow control is caught.
		time.AfterFunc(15*time.Millisecond, func() {
			c.mu.Lock()
			c.credit += n
			c.mu.Unlock()
			c.wmu.Lock()
			c.fail(c.fr.WriteWindowUpdate(0, uint32(n)))
			if n > 0 && !f.StreamEnded() {
				c.fail(c.fr.WriteWindowUpdate(f.StreamID, uint32(n)))
			}
			c.wmu.Unlock()
		})
	}
	if f.StreamEnded() {
		c.dispatch(st)
	}
}
func (c *conn) onHeaders(f *http2.MetaHeadersFrame) {
	st := &stream{id: f.StreamID, method: f.PseudoValue("method"), headers: f.Fields}
	c.mu.Lock()
	c.streams[f.StreamID] = st
	c.mu.Unlock()
	stats.with(func() {
		st.counted = true
		stats.active++
		if stats.active > stats.MaxConcurrent {
			stats.MaxConcurrent = stats.active
		}
	})
	if st.method == "GET" && !f.StreamEnded() {
		stats.bad("GET with a body")
	}
	if f.StreamEnded() {
		c.dispatch(st)
	}
}
func headerValue(st *stream, name string) string {
	for _, h := range st.headers {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

// dispatch decodes the DNS query (GET: unpadded base64url, POST: raw body),
// records the request and runs the selected scenario concurrently.
func (c *conn) dispatch(st *stream) {
	path := headerValue(st, ":path")
	query := st.body
	if st.method == "GET" {
		raw := ""
		if i := strings.Index(path, "?dns="); i >= 0 {
			raw = path[i+5:]
		} else {
			stats.bad("GET without ?dns=")
		}
		decoded, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil || strings.ContainsAny(raw, "=+/") {
			stats.bad("GET dns parameter is not canonical unpadded base64url: %q", raw)
		}
		query = decoded
	}
	q, ok := parseQuery(query)
	if !ok {
		stats.bad("request body is not a DNS query")
	}
	st.q = q
	if i := strings.Index(q.name, "."); i >= 0 {
		st.scenario = q.name[:i]
	} else {
		st.scenario = q.name
	}
	c.mu.Lock()
	processed := st.scenario != "unprocessed"
	if strings.HasPrefix(st.scenario, "gw0") && c.index == 1 {
		processed = false
	}
	if st.scenario == "gwb" && c.index == 1 {
		processed = false
	}
	if processed {
		c.lastProcessed = st.id
	}
	c.mu.Unlock()
	stats.with(func() {
		stats.Requests = append(stats.Requests, request{Conn: c.index, Stream: st.id, Method: st.method,
			Scheme: headerValue(st, ":scheme"), Path: path, Authority: headerValue(st, ":authority"),
			ContentType: headerValue(st, "content-type"), Accept: headerValue(st, "accept"),
			ContentLength: headerValue(st, "content-length"), BodyLen: len(query), DNSID: q.id, QType: q.qtype,
			Scenario: st.scenario, Name: q.name, Headers: len(st.headers)})
	})
	go c.answer(st)
}

func (c *conn) wait(st *stream, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if st.cancelled.Load() || c.closed.Load() {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return !st.cancelled.Load() && !c.closed.Load()
}

func (c *conn) answer(st *stream) {
	q := st.q
	ok := func(ttl uint32) []byte { return reply(q, 0, normalFlags, 0, [][]byte{aRecord(ttl)}, nil) }
	negative := func() []byte { return reply(q, 0, normalFlags, 3, nil, [][]byte{soaRecord(300, 60)}) }
	switch st.scenario {
	case "ok", "reuse1", "reuse2", "reuse3":
		c.final(st, ok(60))
	case "loop":
		// 127.0.0.1 so a host-level proxy flow can reach a local origin;
		// other loopback aliases are not routable on every platform.
		body := ok(60)
		body[len(body)-1] = 1
		c.final(st, body)
	case "slow", "slowa", "slowb":
		if c.wait(st, 150*time.Millisecond) {
			c.final(st, ok(60))
		}
	case "slow3", "maxone", "flow":
		if c.wait(st, 300*time.Millisecond) {
			c.final(st, ok(60))
		}
	case "slow5", "pingack":
		if c.wait(st, 600*time.Millisecond) {
			c.final(st, ok(60))
		}
	case "ctcase":
		body := ok(60)
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "Application/DNS-Message"), hf("content-length", fmt.Sprint(len(body))))
		c.sendData(st.id, true, body)
		c.finish(st)
	case "age20":
		c.final(st, ok(100), hf("age", "20"))
	case "agews":
		c.final(st, ok(100), hf("age", " 20 "))
	case "ageeq":
		c.final(st, ok(20), hf("age", "20"))
	case "ageover":
		c.final(st, ok(30), hf("age", "99999999999999999999"))
	case "negage":
		c.final(st, negative(), hf("age", "20"))
	case "neg0":
		c.final(st, negative())
	case "negage500":
		c.final(st, negative(), hf("age", "500"))
	case "agebad":
		c.final(st, ok(60), hf("age", "abc"))
	case "ageneg":
		c.final(st, ok(60), hf("age", "-5"))
	case "ageempty":
		c.final(st, ok(60), hf("age", ""))
	case "agelist":
		c.final(st, ok(60), hf("age", "1, 2"))
	case "agedec":
		c.final(st, ok(60), hf("age", "1.5"))
	case "agedup":
		c.final(st, ok(60), hf("age", "1"), hf("age", "2"))
	case "ctparam":
		body := ok(60)
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message; charset=utf-8"), hf("content-length", fmt.Sprint(len(body))))
		c.sendData(st.id, true, body)
		c.finish(st)
	case "cttext", "ctmissing", "ctdup":
		body := ok(60)
		fields := []hpack.HeaderField{hf(":status", "200"), hf("content-length", fmt.Sprint(len(body)))}
		switch st.scenario {
		case "cttext":
			fields = append(fields, hf("content-type", "text/plain"))
		case "ctdup":
			fields = append(fields, hf("content-type", "application/dns-message"), hf("content-type", "application/dns-message"))
		}
		c.sendHeaders(st.id, false, fields...)
		c.sendData(st.id, true, body)
		c.finish(st)
	case "encoded":
		c.final(st, ok(60), hf("content-encoding", "gzip"))
	case "s404", "s500", "s204", "s302", "s308", "s206":
		code := strings.TrimPrefix(st.scenario, "s")
		fields := []hpack.HeaderField{hf(":status", code), hf("content-type", "application/dns-message")}
		if code[0] == '3' {
			fields = append(fields, hf("location", "https://redirect.invalid/dns-query"))
		}
		body := ok(60)
		if code == "204" {
			c.sendHeaders(st.id, true, fields...)
		} else {
			fields = append(fields, hf("content-length", fmt.Sprint(len(body))))
			c.sendHeaders(st.id, false, fields...)
			c.sendData(st.id, true, body)
		}
		c.finish(st)
	case "info103", "info100":
		code := "103"
		if st.scenario == "info100" {
			code = "100"
		}
		c.sendHeaders(st.id, false, hf(":status", code), hf("link", "</x>; rel=preload"))
		c.final(st, ok(60))
	case "info101":
		c.sendHeaders(st.id, false, hf(":status", "101"))
		c.final(st, ok(60))
	case "infoflood":
		for i := 0; i < 20; i++ {
			c.sendHeaders(st.id, false, hf(":status", "103"))
		}
		c.final(st, ok(60))
	case "infoend":
		c.sendHeaders(st.id, true, hf(":status", "103"))
		c.finish(st)
	case "trailers":
		body := ok(60)
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message"))
		c.sendData(st.id, false, body)
		c.sendHeaders(st.id, true, hf("x-trailer", "1"))
		c.finish(st)
	case "badid":
		c.final(st, reply(q, 0x1234, normalFlags, 0, [][]byte{aRecord(60)}, nil))
	case "badq":
		r := ok(60)
		r[13] = 'z'
		c.final(st, r)
	case "tc":
		c.final(st, reply(q, 0, normalFlags|0x0200, 0, [][]byte{aRecord(60)}, nil))
	case "query":
		c.final(st, reply(q, 0, 0x0100, 0, [][]byte{aRecord(60)}, nil)) // QR clear: not a response
	case "garbage":
		c.final(st, []byte("this is not a DNS message at all"))
	case "short":
		c.final(st, []byte{0, 0, 0x81, 0x80, 0})
	case "empty":
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message"))
		c.sendData(st.id, true, nil)
		c.finish(st)
	case "emptyend":
		c.sendHeaders(st.id, true, hf(":status", "200"), hf("content-type", "application/dns-message"))
		c.finish(st)
	case "clshort":
		body := ok(60)
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message"), hf("content-length", fmt.Sprint(len(body)+50)))
		c.sendData(st.id, true, body)
		c.finish(st)
	case "cllong":
		body := ok(60)
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message"), hf("content-length", "10"))
		c.sendData(st.id, true, body)
		c.finish(st)
	case "clbad":
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message"), hf("content-length", "abc"))
		c.sendData(st.id, true, ok(60))
		c.finish(st)
	case "big", "bigcl":
		body := make([]byte, 4000)
		fields := []hpack.HeaderField{hf(":status", "200"), hf("content-type", "application/dns-message")}
		if st.scenario == "bigcl" {
			fields = append(fields, hf("content-length", "4000"))
		}
		c.sendHeaders(st.id, false, fields...)
		c.sendData(st.id, true, body)
		c.finish(st)
	case "bighdr":
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message"), hf("x-pad", strings.Repeat("a", 20000)))
		c.sendData(st.id, true, ok(60))
		c.finish(st)
	case "manyhdr":
		fields := []hpack.HeaderField{hf(":status", "200"), hf("content-type", "application/dns-message")}
		for i := 0; i < 100; i++ {
			fields = append(fields, hf(fmt.Sprintf("x-h%03d", i), "v"))
		}
		c.sendHeaders(st.id, false, fields...)
		c.sendData(st.id, true, ok(60))
		c.finish(st)
	case "push", "pushearly":
		c.wmu.Lock()
		c.encBuf.Reset()
		for _, f := range []hpack.HeaderField{hf(":method", "GET"), hf(":scheme", "https"), hf(":authority", "doh.test"), hf(":path", "/pushed")} {
			_ = c.enc.WriteField(f)
		}
		block := append([]byte(nil), c.encBuf.Bytes()...)
		stats.with(func() { stats.PushPromises++ })
		c.fail(c.fr.WritePushPromise(http2.PushPromiseParam{StreamID: st.id, PromiseID: 2, BlockFragment: block, EndHeaders: true}))
		c.wmu.Unlock()
		time.Sleep(30 * time.Millisecond)
		if !st.cancelled.Load() {
			c.final(st, ok(60))
		}
	case "rst_internal":
		c.sendReset(st.id, http2.ErrCodeInternal)
		c.finish(st)
	case "rst_refused":
		c.sendReset(st.id, http2.ErrCodeRefusedStream)
		c.finish(st)
	case "rst_noerror":
		c.sendReset(st.id, http2.ErrCodeNo)
		c.finish(st)
	case "close0":
		c.closeNow()
	case "closemid":
		c.sendHeaders(st.id, false, hf(":status", "200"), hf("content-type", "application/dns-message"))
		time.Sleep(20 * time.Millisecond)
		c.closeNow()
	case "hang":
		<-time.After(10 * time.Second)
	case "pingdrop":
		c.dropPings = true
		<-time.After(10 * time.Second)
	case "gw0", "gw0all":
		c.mu.Lock()
		first := c.index == 1
		c.mu.Unlock()
		if first || st.scenario == "gw0all" {
			c.sendGoAway(0, http2.ErrCodeNo)
			time.AfterFunc(300*time.Millisecond, c.closeNow)
			return
		}
		c.final(st, ok(60))
	case "gwslow":
		// First connection: announce GOAWAY(0) late; later ones answer slowly. A
		// retried query must keep its original deadline across both.
		if c.index == 1 {
			if c.wait(st, 200*time.Millisecond) {
				c.sendGoAway(0, http2.ErrCodeNo)
				time.AfterFunc(300*time.Millisecond, c.closeNow)
			}
			return
		}
		if c.wait(st, 600*time.Millisecond) {
			c.final(st, ok(60))
		}
	case "gwdone":
		c.final(st, ok(60))
		c.sendGoAway(st.id, http2.ErrCodeNo)
	case "gwa":
		// Processed stream: answered after the GOAWAY announced it as the last one.
		if c.wait(st, 250*time.Millisecond) {
			c.final(st, ok(60))
		}
	case "gwb":
		if c.index == 1 {
			c.mu.Lock()
			last := c.lastProcessed
			c.mu.Unlock()
			c.sendGoAway(last, http2.ErrCodeNo)
			return
		}
		c.final(st, ok(60))
	default:
		stats.bad("unknown scenario %q", st.scenario)
		c.final(st, ok(60))
	}
}

// ---- listeners ----

func serveHTTP1(connection net.Conn) {
	reader := bufio.NewReader(connection)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	stats.with(func() { stats.HTTP1++ })
	body := reply(question{raw: []byte{0}}, 0, normalFlags, 0, nil, nil)
	_, _ = fmt.Fprintf(connection, "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: %d\r\nconnection: close\r\n\r\n", len(body))
	_, _ = connection.Write(body)
	_ = request.Body.Close()
}

func serve(raw net.Conn, config *tls.Config) {
	defer raw.Close()
	index := int(atomic.AddInt32(&connectionCounter, 1))
	stats.with(func() { stats.Connections++ })
	var transport net.Conn = raw
	if opts.plain {
		stats.with(func() { stats.Plain++ })
	} else {
		secured := tls.Server(raw, config)
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		if err := secured.Handshake(); err != nil {
			stats.with(func() { stats.HandshakeErrors++ })
			return
		}
		_ = raw.SetDeadline(time.Time{})
		protocol := secured.ConnectionState().NegotiatedProtocol
		stats.with(func() { stats.ALPN[protocol]++ })
		if protocol != "h2" {
			serveHTTP1(secured)
			return
		}
		transport = secured
	}
	peer := &conn{raw: transport, index: index}
	peer.run()
}

func main() {
	var certificate, key, alpn, host, ackDelay string
	flag.StringVar(&certificate, "cert", "", "PEM certificate")
	flag.StringVar(&key, "key", "", "PEM key")
	flag.StringVar(&alpn, "alpn", "h2", "ALPN selection: h2, http1 or none")
	flag.StringVar(&host, "host", "127.0.0.1", "loopback address")
	flag.BoolVar(&opts.cbc, "cbc", false, "TLS 1.2 ECDHE-CBC only (outside the HTTP/2 profile)")
	flag.BoolVar(&opts.plain, "plain", false, "serve HTTP/2 without TLS (prior knowledge)")
	flag.UintVar(&opts.maxStreams, "max-streams", 0, "advertise SETTINGS_MAX_CONCURRENT_STREAMS")
	flag.UintVar(&opts.window, "window", 0, "advertise SETTINGS_INITIAL_WINDOW_SIZE")
	flag.StringVar(&ackDelay, "ack-delay", "0s", "delay the SETTINGS ACK")
	flag.Parse()
	opts.cert, opts.key, opts.host, opts.alpn = certificate, key, host, alpn
	if d, err := time.ParseDuration(ackDelay); err == nil {
		opts.ackDelay = d
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	switch alpn {
	case "h2":
		config.NextProtos = []string{"h2"}
	case "http1":
		config.NextProtos = []string{"http/1.1"}
	}
	if opts.cbc {
		config.MaxVersion = tls.VersionTLS12
		config.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
	}
	if !opts.plain {
		pair, err := tls.LoadX509KeyPair(certificate, key)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		config.Certificates = []tls.Certificate{pair}
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	control, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(stats.snapshot()) })
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		stats.reset()
		atomic.StoreInt32(&connectionCounter, 0)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("/quit", func(w http.ResponseWriter, r *http.Request) {
		go func() { time.Sleep(10 * time.Millisecond); os.Exit(0) }()
	})
	go func() { _ = http.Serve(control, mux) }()
	fmt.Printf("{\"port\":%d,\"control\":%d}\n", listener.Addr().(*net.TCPAddr).Port, control.Addr().(*net.TCPAddr).Port)
	_ = os.Stdout.Sync()
	for {
		accepted, err := listener.Accept()
		if err != nil {
			return
		}
		go serve(accepted, config)
	}
}
