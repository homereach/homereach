// Package mux is the Homereach stream multiplexer (SPEC.md §5): 12-byte frames, per-stream credit flow control.
package mux

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// ALPN identifies a device control session.
const ALPN = "homereach/1"

// MinFrame is the smallest max_frame a peer may declare: it must hold a CTRL certificate chain
// (Let's Encrypt's default chain with cross-signs is about 5 KB of PEM).
const MinFrame = 8192

const (
	frameVer = 1

	tData   = 0
	tWindow = 1
	tPing   = 2
	tGoAway = 3
	tHello  = 4
	tOpen   = 5
	tCtrl   = 6

	fAck = 0x1
	fFin = 0x2
	fRst = 0x4

	maxCtlPayload = 64 << 10
	pingEvery     = 30 * time.Second
	deadAfter     = 90 * time.Second
)

// GOAWAY codes.
const (
	GoNormal       = 0
	GoProtocol     = 1
	GoUnauthorized = 2
	GoReplaced     = 3
	GoInternal     = 4
)

var (
	ErrProtocol = errors.New("protocol error")
	ErrReset    = errors.New("stream reset") // the peer aborted the stream (RST)
	errClosed   = errors.New("closed")
	errTooMany  = errors.New("too many streams")

	// ErrFrameTooLarge: a CTRL payload would exceed the peer's max_frame.
	ErrFrameTooLarge = errors.New("payload larger than peer max_frame")
)

// GoAwayError is returned when the peer ends the session.
type GoAwayError struct{ Code uint32 }

func (e GoAwayError) Error() string { return fmt.Sprintf("goaway %d", e.Code) }

type Hello struct {
	Window     uint32 `json:"window"`
	MaxStreams uint32 `json:"max_streams"`
	MaxFrame   uint32 `json:"max_frame"`
	TLS        string `json:"tls,omitempty"`
	Pair       string `json:"pair,omitempty"`
	SW         string `json:"sw,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
}

type header struct {
	typ            uint8
	flags          uint16
	stream, length uint32
}

func writeFrame(w io.Writer, typ uint8, flags uint16, stream, length uint32, payload []byte) error {
	b := make([]byte, 12+len(payload))
	b[0], b[1] = frameVer, typ
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint32(b[4:], stream)
	binary.BigEndian.PutUint32(b[8:], length)
	copy(b[12:], payload)
	_, err := w.Write(b)
	return err
}

func readHeader(r io.Reader) (header, error) {
	var b [12]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return header{}, err
	}
	if b[0] != frameVer {
		return header{}, ErrProtocol
	}
	return header{b[1], binary.BigEndian.Uint16(b[2:]), binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[8:])}, nil
}

func hasPayload(typ uint8) bool { return typ == tData || typ == tHello || typ == tOpen || typ == tCtrl }

func WriteHello(w io.Writer, h Hello) error {
	p, _ := json.Marshal(h)
	return writeFrame(w, tHello, 0, 0, uint32(len(p)), p)
}

// WriteGoAway refuses a connection before a session exists.
func WriteGoAway(w io.Writer, code uint32) error { return writeFrame(w, tGoAway, 0, 0, code, nil) }

func ReadHello(r io.Reader) (Hello, error) {
	var h Hello
	hd, err := readHeader(r)
	if err != nil {
		return h, err
	}
	if hd.typ == tGoAway {
		return h, GoAwayError{hd.length}
	}
	if hd.typ != tHello || hd.stream != 0 || hd.length > maxCtlPayload {
		return h, ErrProtocol
	}
	p := make([]byte, hd.length)
	if _, err := io.ReadFull(r, p); err != nil {
		return h, err
	}
	if err := json.Unmarshal(p, &h); err != nil || h.Window == 0 || h.MaxStreams == 0 || h.MaxFrame < MinFrame {
		return h, ErrProtocol
	}
	return h, nil
}

// Session is one device ↔ relay connection. On the device side it is also a net.Listener of incoming streams.
type Session struct {
	conn        net.Conn
	local, peer Hello
	onCtrl      func(*Session, []byte)
	accept      chan *Stream // nil on the relay side: only the relay opens streams

	wmu     sync.Mutex
	mu      sync.Mutex
	streams map[uint32]*Stream // nil once closed
	nextID  uint32
	err     error
	pings   map[uint32]chan struct{} // our PINGs awaiting their ACK, by value
	pingSeq uint32

	done      chan struct{}
	closeOnce sync.Once
}

// NewSession starts a session after both HELLOs were exchanged. acceptStreams is true on the device side.
func NewSession(conn net.Conn, local, peer Hello, acceptStreams bool, onCtrl func(*Session, []byte)) *Session {
	s := &Session{conn: conn, local: local, peer: peer, onCtrl: onCtrl, streams: map[uint32]*Stream{}, pings: map[uint32]chan struct{}{}, done: make(chan struct{})}
	if acceptStreams {
		s.accept = make(chan *Stream, local.MaxStreams)
	}
	go s.readLoop()
	go s.pingLoop()
	return s
}

func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) Close() error {
	s.close(errClosed)
	return nil
}

func (s *Session) GoAway(code uint32) {
	s.write(tGoAway, 0, 0, code, nil)
	s.close(fmt.Errorf("sent goaway %d", code))
}

// WriteCtrl sends a CTRL message; it must fit the peer's max_frame (SPEC §5.1).
func (s *Session) WriteCtrl(p []byte) error {
	if len(p) > int(s.peer.MaxFrame) {
		return ErrFrameTooLarge
	}
	return s.write(tCtrl, 0, 0, uint32(len(p)), p)
}

// Accept returns the next stream the relay opened (device side).
func (s *Session) Accept() (net.Conn, error) {
	if s.accept == nil {
		return nil, errors.New("relay side never accepts streams")
	}
	select {
	case st := <-s.accept:
		return st, nil
	case <-s.done:
		return nil, net.ErrClosed
	}
}

// Ping sends a PING and waits for its ACK with the same value (SPEC §5.5), returning the round trip.
func (s *Session) Ping(timeout time.Duration) (time.Duration, error) {
	ack := make(chan struct{})
	s.mu.Lock()
	s.pingSeq++
	v := s.pingSeq | 1<<31 // apart from pingLoop's Unix times
	s.pings[v] = ack
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pings, v)
		s.mu.Unlock()
	}()
	t0 := time.Now()
	if err := s.write(tPing, 0, 0, v, nil); err != nil {
		return 0, err
	}
	select {
	case <-ack:
		return time.Since(t0), nil
	case <-s.done:
		return 0, net.ErrClosed
	case <-time.After(timeout):
		return 0, fmt.Errorf("no PING ACK with value %d within %s", v, timeout)
	}
}

// WriteFrame writes one raw frame with no checks, for conformance tests that send malformed frames.
func (s *Session) WriteFrame(typ uint8, flags uint16, stream, length uint32, payload []byte) error {
	return s.write(typ, flags, stream, length, payload)
}

func (s *Session) Addr() net.Addr { return addr("homereach") }

func (s *Session) write(typ uint8, flags uint16, stream, length uint32, payload []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return writeFrame(s.conn, typ, flags, stream, length, payload)
}

func (s *Session) close(err error) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		streams := s.streams
		s.streams = nil
		s.err = err
		s.mu.Unlock()
		s.conn.Close()
		close(s.done)
		for _, st := range streams {
			st.kill()
		}
	})
}

func (s *Session) pingLoop() {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			if err := s.write(tPing, 0, 0, uint32(time.Now().Unix()), nil); err != nil {
				s.close(err)
				return
			}
		}
	}
}

func (s *Session) readLoop() {
	err := s.readFrames()
	if errors.Is(err, ErrProtocol) {
		s.write(tGoAway, 0, 0, GoProtocol, nil)
	}
	s.close(err)
}

func (s *Session) readFrames() error {
	for {
		s.conn.SetReadDeadline(time.Now().Add(deadAfter))
		h, err := readHeader(s.conn)
		if err != nil {
			return err
		}
		var p []byte
		if hasPayload(h.typ) {
			limit := s.local.MaxFrame // DATA, OPEN and CTRL alike, so the peer can size its TLS input buffer

			if h.length > limit {
				return ErrProtocol
			}
			p = make([]byte, h.length)
			if _, err := io.ReadFull(s.conn, p); err != nil {
				return err
			}
		}
		switch h.typ {
		case tData:
			if st := s.get(h.stream); st != nil { // unknown stream: late frame after a reset, drop it
				if err := st.recv(p, h.flags); err != nil {
					return err
				}
			}
		case tWindow:
			if st := s.get(h.stream); st != nil {
				st.addCredit(h.length)
			}
		case tPing:
			if h.flags&fAck == 0 {
				if err := s.write(tPing, fAck, 0, h.length, nil); err != nil {
					return err
				}
			} else {
				s.mu.Lock()
				if ack, ok := s.pings[h.length]; ok {
					close(ack)
					delete(s.pings, h.length)
				}
				s.mu.Unlock()
			}
		case tGoAway:
			return GoAwayError{h.length}
		case tOpen:
			if err := s.onOpen(h.stream, p); err != nil {
				return err
			}
		case tCtrl:
			if s.onCtrl != nil {
				go s.onCtrl(s, p)
			}
		default:
			return ErrProtocol
		}
	}
}

func (s *Session) get(id uint32) *Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

func (s *Session) remove(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams != nil {
		delete(s.streams, id)
	}
}

func (s *Session) onOpen(id uint32, meta []byte) error {
	if s.accept == nil || id == 0 {
		return ErrProtocol
	}
	s.mu.Lock()
	_, dup := s.streams[id]
	if s.streams == nil || dup || len(s.streams) >= int(s.local.MaxStreams) {
		s.mu.Unlock()
		return s.write(tData, fRst, id, 0, nil)
	}
	st := newStream(s, id, meta)
	s.streams[id] = st
	s.mu.Unlock()
	select {
	case s.accept <- st:
		return nil
	default: // nobody is accepting fast enough
		s.remove(id)
		return s.write(tData, fRst, id, 0, nil)
	}
}

// Open starts a stream toward the device (relay side).
func (s *Session) Open(meta []byte) (*Stream, error) { return s.open(meta, true) }

// OpenBeyondLimit opens a stream even past the device's max_streams, which the device must answer with
// RST (SPEC §5.3). For conformance testing only; a relay never does this.
func (s *Session) OpenBeyondLimit(meta []byte) (*Stream, error) { return s.open(meta, false) }

func (s *Session) open(meta []byte, limit bool) (*Stream, error) {
	s.mu.Lock()
	if s.streams == nil {
		s.mu.Unlock()
		return nil, errClosed
	}
	if limit && len(s.streams) >= int(s.peer.MaxStreams) {
		s.mu.Unlock()
		return nil, errTooMany
	}
	s.nextID++
	st := newStream(s, s.nextID, meta)
	s.streams[st.id] = st
	s.mu.Unlock()
	if err := s.write(tOpen, 0, st.id, uint32(len(meta)), meta); err != nil {
		s.remove(st.id)
		return nil, err
	}
	return st, nil
}

// Stream is one browser connection carried over a session. It implements net.Conn.
type Stream struct {
	s      *Session
	id     uint32
	remote string

	mu                      sync.Mutex
	cond                    *sync.Cond
	buf                     []byte
	recvAvail, sendCredit   uint32
	finRecv, finSent, reset bool
	rdl, wdl                deadline
}

// deadline wakes the stream's waiters when it passes, so Read and Write can return a timeout.
type deadline struct {
	t     time.Time
	timer *time.Timer
}

func (d *deadline) set(st *Stream, t time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.t = t
	if !t.IsZero() {
		d.timer = time.AfterFunc(time.Until(t), func() {
			st.mu.Lock()
			st.cond.Broadcast()
			st.mu.Unlock()
		})
	}
	st.cond.Broadcast() // waiters re-check against the new deadline
}

func (d *deadline) passed() bool { return !d.t.IsZero() && !time.Now().Before(d.t) }

func newStream(s *Session, id uint32, meta []byte) *Stream {
	st := &Stream{s: s, id: id, recvAvail: s.local.Window, sendCredit: s.peer.Window, remote: "homereach"}
	var m struct {
		Remote string `json:"remote"`
	}
	if json.Unmarshal(meta, &m) == nil && m.Remote != "" {
		st.remote = m.Remote
	}
	st.cond = sync.NewCond(&st.mu)
	return st
}

func (st *Stream) recv(p []byte, flags uint16) error {
	st.mu.Lock()
	if flags&fRst != 0 {
		st.reset = true
		st.cond.Broadcast()
		st.mu.Unlock()
		st.s.remove(st.id)
		return nil
	}
	if uint32(len(p)) > st.recvAvail {
		st.mu.Unlock()
		return ErrProtocol
	}
	st.recvAvail -= uint32(len(p))
	st.buf = append(st.buf, p...)
	if flags&fFin != 0 {
		st.finRecv = true
	}
	done := st.finRecv && st.finSent
	st.cond.Broadcast()
	st.mu.Unlock()
	if done {
		st.s.remove(st.id)
	}
	return nil
}

func (st *Stream) addCredit(n uint32) {
	st.mu.Lock()
	st.sendCredit += n
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) kill() {
	st.mu.Lock()
	st.reset = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) Read(b []byte) (int, error) {
	st.mu.Lock()
	for {
		if st.rdl.passed() { // checked first, like net.Conn, even when data is buffered
			st.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if len(st.buf) > 0 || st.finRecv || st.reset {
			break
		}
		st.cond.Wait()
	}
	if len(st.buf) == 0 {
		reset := st.reset
		st.mu.Unlock()
		if reset {
			return 0, ErrReset
		}
		return 0, io.EOF
	}
	n := copy(b, st.buf)
	st.buf = st.buf[n:]
	st.recvAvail += uint32(n)
	more := !st.finRecv
	st.mu.Unlock()
	if more {
		st.s.write(tWindow, 0, st.id, uint32(n), nil)
	}
	return n, nil
}

func (st *Stream) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		st.mu.Lock()
		for {
			if st.wdl.passed() {
				st.mu.Unlock()
				return total, os.ErrDeadlineExceeded
			}
			if st.sendCredit > 0 || st.reset || st.finSent {
				break
			}
			st.cond.Wait()
		}
		if st.reset || st.finSent {
			st.mu.Unlock()
			return total, errClosed
		}
		n := min(uint32(len(b)), st.sendCredit, st.s.peer.MaxFrame)
		st.sendCredit -= n
		st.mu.Unlock()
		if err := st.s.write(tData, 0, st.id, n, b[:n]); err != nil {
			return total, err
		}
		total += int(n)
		b = b[n:]
	}
	return total, nil
}

// CloseWrite sends FIN: no more data from this side.
func (st *Stream) CloseWrite() error {
	st.mu.Lock()
	if st.finSent || st.reset {
		st.mu.Unlock()
		return nil
	}
	st.finSent = true
	done := st.finRecv
	st.cond.Broadcast()
	st.mu.Unlock()
	err := st.s.write(tData, fFin, st.id, 0, nil)
	if done {
		st.s.remove(st.id)
	}
	return err
}

// Close ends both directions: FIN if the peer already finished, RST otherwise.
func (st *Stream) Close() error {
	st.mu.Lock()
	if st.reset || (st.finSent && st.finRecv) {
		st.mu.Unlock()
		return nil
	}
	graceful := st.finRecv
	finSent := st.finSent
	st.reset = true
	st.cond.Broadcast()
	st.mu.Unlock()
	var err error
	if !graceful {
		err = st.s.write(tData, fRst, st.id, 0, nil)
	} else if !finSent {
		err = st.s.write(tData, fFin, st.id, 0, nil)
	}
	st.s.remove(st.id)
	return err
}

type addr string

func (a addr) Network() string { return "homereach" }
func (a addr) String() string  { return string(a) }

// RemoteAddr is the browser's address as reported by the relay in OPEN.
func (st *Stream) RemoteAddr() net.Addr { return addr(st.remote) }
func (st *Stream) LocalAddr() net.Addr  { return addr("homereach") }

// Deadlines work like net.Conn's: a passed deadline makes Read and Write return os.ErrDeadlineExceeded,
// so device-side servers can time out idle and slow clients.
func (st *Stream) SetDeadline(t time.Time) error {
	st.rdl.set(st, t)
	st.wdl.set(st, t)
	return nil
}
func (st *Stream) SetReadDeadline(t time.Time) error  { st.rdl.set(st, t); return nil }
func (st *Stream) SetWriteDeadline(t time.Time) error { st.wdl.set(st, t); return nil }
