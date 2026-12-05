package mux

// Frame-level guarantees of SPEC §5, checked against a peer driven by hand, one frame at a time.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type frame struct {
	header
	payload []byte
}

// rawPeer is the far end of a pipe; the Session under test is on the other end.
type rawPeer struct {
	t      *testing.T
	c      net.Conn
	frames chan frame
}

var (
	testLocal = Hello{Window: 8192, MaxStreams: 2, MaxFrame: MinFrame} // what the Session under test declares
	testPeer  = Hello{Window: 10000, MaxStreams: 2, MaxFrame: MinFrame}
)

// raw starts a Session (device side if device, else relay side) wired to a rawPeer.
func raw(t *testing.T, device bool) (*Session, *rawPeer) {
	a, b := net.Pipe()
	s := NewSession(a, testLocal, testPeer, device, nil)
	p := &rawPeer{t, b, make(chan frame, 256)}
	go func() {
		defer close(p.frames)
		for {
			h, err := readHeader(b)
			if err != nil {
				return
			}
			var pl []byte
			if hasPayload(h.typ) {
				pl = make([]byte, h.length)
				if _, err := io.ReadFull(b, pl); err != nil {
					return
				}
			}
			p.frames <- frame{h, pl}
		}
	}()
	t.Cleanup(func() { s.Close(); b.Close() })
	return s, p
}

func (p *rawPeer) send(typ uint8, flags uint16, stream, length uint32, payload []byte) {
	writeFrame(p.c, typ, flags, stream, length, payload) // may fail once the session hung up; tests check what came back
}

func (p *rawPeer) next() frame {
	p.t.Helper()
	select {
	case f, ok := <-p.frames:
		if !ok {
			p.t.Fatal("session closed the connection")
		}
		return f
	case <-time.After(2 * time.Second):
		p.t.Fatal("no frame from the session")
	}
	return frame{}
}

func TestProtocolErrorsSendGoAway(t *testing.T) {
	cases := []struct {
		name   string
		device bool
		send   func(p *rawPeer)
	}{
		{"unknown ver (§5.1)", true, func(p *rawPeer) { p.c.Write([]byte{2, tPing, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) }},
		{"unknown type (§5.1)", true, func(p *rawPeer) { p.send(7, 0, 0, 0, nil) }},
		{"payload over max_frame (§5.1)", true, func(p *rawPeer) { p.send(tCtrl, 0, 0, MinFrame+1, nil) }},
		{"device opens a stream (§5.3)", false, func(p *rawPeer) { p.send(tOpen, 0, 1, 2, []byte("{}")) }},
		{"OPEN on stream 0 (§5.3)", true, func(p *rawPeer) { p.send(tOpen, 0, 0, 2, []byte("{}")) }},
		{"DATA beyond credit (§5.4)", true, func(p *rawPeer) {
			p.send(tOpen, 0, 1, 2, []byte("{}"))
			p.send(tData, 0, 1, testLocal.Window, make([]byte, testLocal.Window)) // exactly the credit: fine
			p.send(tData, 0, 1, 1, []byte{0})                                     // one byte too many
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, p := raw(t, tc.device)
			tc.send(p)
			for {
				f := p.next()
				if f.typ == tGoAway {
					if f.length != GoProtocol {
						t.Fatalf("GOAWAY %d, want protocol_error", f.length)
					}
					break
				}
			}
			<-s.Done()
			if !errors.Is(s.Err(), ErrProtocol) {
				t.Fatalf("session ended with %v", s.Err())
			}
		})
	}
}

// §5.5: PING is answered with PING|ACK carrying the same value.
func TestPingAck(t *testing.T) {
	_, p := raw(t, true)
	p.send(tPing, 0, 0, 42, nil)
	if f := p.next(); f.typ != tPing || f.flags != fAck || f.length != 42 {
		t.Fatalf("got %+v, want PING|ACK 42", f.header)
	}
}

// §5.3: an OPEN beyond the device's max_streams is answered with RST, and the session survives.
func TestOpenBeyondMaxStreamsIsReset(t *testing.T) {
	s, p := raw(t, true)
	for id := uint32(1); id <= testLocal.MaxStreams+1; id++ {
		p.send(tOpen, 0, id, 2, []byte("{}"))
	}
	if f := p.next(); f.typ != tData || f.flags != fRst || f.stream != testLocal.MaxStreams+1 {
		t.Fatalf("got %+v, want RST on stream %d", f.header, testLocal.MaxStreams+1)
	}
	p.send(tPing, 0, 0, 1, nil)
	if f := p.next(); f.typ != tPing {
		t.Fatalf("session not alive after RST: %+v", f.header)
	}
	select {
	case <-s.Done():
		t.Fatal(s.Err())
	default:
	}
}

// §5.1, §5.4: a sender never exceeds its credit or the peer's max_frame, and resumes when credit returns.
// §5.3: stream ids are nonzero and never reused.
func TestSenderRespectsCreditAndMaxFrame(t *testing.T) {
	s, p := raw(t, false)
	a, err := s.Open([]byte(`{"remote":"203.0.113.5:1"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.Open(nil)
	if a.id == 0 || b.id == a.id {
		t.Fatalf("stream ids %d, %d", a.id, b.id)
	}
	for range 2 {
		if f := p.next(); f.typ != tOpen {
			t.Fatalf("got %+v, want OPEN", f.header)
		}
	}

	body := bytes.Repeat([]byte("0123456789"), 3000)
	go a.Write(body)
	credit, got := testPeer.Window, 0
	for got < len(body) {
		f := p.next()
		if f.typ != tData || f.stream != a.id {
			t.Fatalf("unexpected %+v", f.header)
		}
		got += len(f.payload)
		if len(f.payload) > int(testPeer.MaxFrame) || got > int(credit) {
			t.Fatalf("frame of %d bytes, %d sent against %d credit", len(f.payload), got, credit)
		}
		if got == int(credit) {
			credit += 7000 // hand back less than a full window each time
			p.send(tWindow, 0, a.id, 7000, nil)
		}
	}
}

// §5.3: each direction ends with FIN and the stream is gone once both are seen; RST aborts at once.
func TestStreamCloseAndReset(t *testing.T) {
	s, p := raw(t, false)
	st, _ := s.Open(nil)
	p.next() // OPEN
	p.send(tData, fFin, st.id, 2, []byte("hi"))
	if b, err := io.ReadAll(st); string(b) != "hi" || err != nil {
		t.Fatalf("read %q %v, want hi then EOF", b, err)
	}
	if s.get(st.id) == nil {
		t.Fatal("stream gone after one FIN")
	}
	st.CloseWrite()
	if f := p.next(); f.typ != tData || f.flags != fFin || f.stream != st.id {
		t.Fatalf("got %+v, want FIN", f.header)
	}
	if s.get(st.id) != nil {
		t.Fatal("stream still tracked after both FINs")
	}

	st, _ = s.Open(nil)
	p.next()
	p.send(tData, fRst, st.id, 0, nil)
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, ErrReset) {
		t.Fatalf("read after RST: %v", err)
	}
	if s.get(st.id) != nil {
		t.Fatal("stream still tracked after RST")
	}
	p.send(tData, 0, st.id, 1, []byte{0}) // late DATA for a reset stream is dropped, not an error
	p.send(tPing, 0, 0, 9, nil)
	if f := p.next(); f.typ != tPing {
		t.Fatalf("session not alive after late DATA: %+v", f.header)
	}
}

// §5.1: CTRL payloads must fit the peer's max_frame; the sender refuses rather than break the session.
func TestWriteCtrlTooLarge(t *testing.T) {
	s, p := raw(t, false)
	if err := s.WriteCtrl(make([]byte, testPeer.MaxFrame+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got %v", err)
	}
	s.WriteCtrl([]byte(`{"op":"x"}`))
	if f := p.next(); f.typ != tCtrl {
		t.Fatalf("got %+v", f.header)
	}
}

// §5.2: HELLO fields are validated; a GOAWAY instead of HELLO is reported as such.
func TestReadHello(t *testing.T) {
	ok := Hello{Window: 1, MaxStreams: 1, MaxFrame: MinFrame}
	for name, h := range map[string]Hello{
		"max_frame below 8192": {Window: 1, MaxStreams: 1, MaxFrame: MinFrame - 1},
		"zero window":          {MaxStreams: 1, MaxFrame: MinFrame},
		"zero max_streams":     {Window: 1, MaxFrame: MinFrame},
	} {
		var b bytes.Buffer
		WriteHello(&b, h)
		if _, err := ReadHello(&b); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}
	var b bytes.Buffer
	WriteHello(&b, ok)
	if got, err := ReadHello(&b); err != nil || got != ok {
		t.Fatalf("valid HELLO: %+v %v", got, err)
	}
	WriteGoAway(&b, GoUnauthorized)
	var ga GoAwayError
	if _, err := ReadHello(&b); !errors.As(err, &ga) || ga.Code != GoUnauthorized {
		t.Fatalf("got %v, want GOAWAY unauthorized", err)
	}
}
