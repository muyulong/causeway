package tunnel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestFrameRoundtrip(t *testing.T) {
	var buf bytes.Buffer
	frames := []Frame{
		{Type: FrameRegister, StreamID: 0, Payload: []byte("hello")},
		{Type: FrameStreamData, StreamID: 7, Payload: make([]byte, MaxFrameSize/2)},
		{Type: FrameHeartbeat, StreamID: 0, Payload: nil},
	}
	for _, f := range frames {
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	for _, want := range frames {
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if got.Type != want.Type || got.StreamID != want.StreamID || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("frame mismatch: got %+v want %+v", got, want)
		}
	}
}

func TestMuxEcho(t *testing.T) {
	c1, c2 := net.Pipe()
	m1 := NewMux(c1, 1)
	m2 := NewMux(c2, 2)
	defer m1.Close()
	defer m2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go m1.Serve(ctx)
	go m2.Serve(ctx)

	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		for {
			s, err := m2.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(s, s)
				_ = s.Close()
			}()
		}
	}()

	s, err := m1.OpenStream("test", "", 0)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	payload := bytes.Repeat([]byte("ping"), 1000)
	if _, err := s.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echo mismatch")
	}
	_ = s.Close()
	_ = m1.Close()
	select {
	case <-echoDone:
	case <-time.After(3 * time.Second):
		t.Fatal("echo loop did not stop")
	}
}

// waitStreamGone polls until id is absent from the mux stream table.
func waitStreamGone(t *testing.T, m *Mux, id uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		_, ok := m.streams[id]
		m.mu.Unlock()
		if !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("stream %d still present in mux", id)
}

// tcpPair returns the two ends of a loopback TCP connection. TCP buffers
// writes, which lets the test order close frames deterministically instead of
// relying on net.Pipe's synchronous hand-off.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c2 := <-accepted
	if c2 == nil {
		t.Fatalf("accept failed")
	}
	return c1, c2
}

func TestStreamCleanupOnClose(t *testing.T) {
	c1, c2 := tcpPair(t)
	m1 := NewMux(c1, 1)
	m2 := NewMux(c2, 2)
	defer m1.Close()
	defer m2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Only m2 reads initially, so both Close calls below can emit their close
	// frames before m1's readLoop reclaims anything.
	go m2.Serve(ctx)

	s1, err := m1.OpenStream("test", "", 0)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	s2, err := m2.AcceptStream()
	if err != nil {
		t.Fatalf("accept stream: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("close m2 stream: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("close m1 stream: %v", err)
	}
	go m1.Serve(ctx)

	waitStreamGone(t, m2, s2.id)
	waitStreamGone(t, m1, s1.id)
}

func TestStreamCloseForgetsLocalEntry(t *testing.T) {
	c1, c2 := tcpPair(t)
	m1 := NewMux(c1, 1)
	m2 := NewMux(c2, 2)
	defer m1.Close()
	defer m2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go m1.Serve(ctx)
	go m2.Serve(ctx)

	s1, err := m1.OpenStream("test", "", 0)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	s2, err := m2.AcceptStream()
	if err != nil {
		t.Fatalf("accept stream: %v", err)
	}

	// Queue bytes toward s1 so the local close can be checked against a
	// non-empty buffer.
	const pending = "pending"
	if _, err := s2.Write([]byte(pending)); err != nil {
		t.Fatalf("write: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		s1.mu.Lock()
		n := len(s1.buf)
		s1.mu.Unlock()
		if n >= len(pending) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("buffered data did not arrive")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// The closing side must drop its routing entry without waiting for a
	// close frame from the peer.
	if err := s1.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	waitStreamGone(t, m1, s1.id)

	// Buffered bytes remain readable, then the stream reports EOF.
	got := make([]byte, len(pending))
	if _, err := io.ReadFull(s1, got); err != nil {
		t.Fatalf("read buffered bytes after close: %v", err)
	}
	if string(got) != pending {
		t.Fatalf("buffered bytes = %q, want %q", got, pending)
	}
	if _, err := s1.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after drain = %v, want EOF", err)
	}

	_ = s2.Close()
}

func TestStreamTableReclaimedAfterManyCloses(t *testing.T) {
	c1, c2 := tcpPair(t)
	m1 := NewMux(c1, 1)
	m2 := NewMux(c2, 2)
	defer m1.Close()
	defer m2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go m1.Serve(ctx)
	go m2.Serve(ctx)

	const n = 100
	for i := 0; i < n; i++ {
		s1, err := m1.OpenStream("test", "", 0)
		if err != nil {
			t.Fatalf("open stream %d: %v", i, err)
		}
		s2, err := m2.AcceptStream()
		if err != nil {
			t.Fatalf("accept stream %d: %v", i, err)
		}
		if err := s2.Close(); err != nil {
			t.Fatalf("close remote %d: %v", i, err)
		}
		if err := s1.Close(); err != nil {
			t.Fatalf("close local %d: %v", i, err)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		m1.mu.Lock()
		n1 := len(m1.streams)
		m1.mu.Unlock()
		m2.mu.Lock()
		n2 := len(m2.streams)
		m2.mu.Unlock()
		if n1 == 0 && n2 == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream tables not reclaimed: m1=%d m2=%d", n1, n2)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStreamBufferLimit(t *testing.T) {
	c1, c2 := net.Pipe()
	m1 := NewMux(c1, 1)
	m2 := NewMux(c2, 2)
	defer m1.Close()
	defer m2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go m1.Serve(ctx)
	go m2.Serve(ctx)

	s1, err := m1.OpenStream("test", "", 0)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	s2, err := m2.AcceptStream()
	if err != nil {
		t.Fatalf("accept stream: %v", err)
	}

	// Nobody reads s2, so its buffer grows until the mux rejects the frame.
	payload := bytes.Repeat([]byte("x"), maxStreamBuffer+MaxFrameSize)
	if _, err := s1.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}

	waitStreamGone(t, m2, s2.id)

	s2.mu.Lock()
	aborted := s2.localClosed && s2.remoteClosed
	s2.mu.Unlock()
	if !aborted {
		t.Fatal("over-limit stream was not aborted")
	}

	// The mux must keep serving other streams.
	s3, err := m1.OpenStream("test", "", 0)
	if err != nil {
		t.Fatalf("open second stream: %v", err)
	}
	defer s3.Close()
	s4, err := m2.AcceptStream()
	if err != nil {
		t.Fatalf("accept second stream: %v", err)
	}
	defer s4.Close()

	want := []byte("still-alive")
	errc := make(chan error, 1)
	go func() {
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(s4, buf); err != nil {
			errc <- err
			return
		}
		if _, err := s4.Write(buf); err != nil {
			errc <- err
			return
		}
		errc <- nil
	}()
	if _, err := s3.Write(want); err != nil {
		t.Fatalf("write second stream: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(s3, got); err != nil {
		t.Fatalf("read second stream: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("second stream mismatch: got %q want %q", got, want)
	}
	if err := <-errc; err != nil {
		t.Fatalf("second stream echo: %v", err)
	}
}

func TestMuxConcurrentStreams(t *testing.T) {
	c1, c2 := net.Pipe()
	m1 := NewMux(c1, 1)
	m2 := NewMux(c2, 2)
	defer m1.Close()
	defer m2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go m1.Serve(ctx)
	go m2.Serve(ctx)

	go func() {
		for {
			s, err := m2.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(s, s)
				_ = s.Close()
			}()
		}
	}()

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := m1.OpenStream("test", "", 0)
			if err != nil {
				errs <- fmt.Errorf("stream %d open: %w", i, err)
				return
			}
			defer s.Close()
			payload := bytes.Repeat([]byte{byte('a' + i)}, 4096)
			if _, err := s.Write(payload); err != nil {
				errs <- fmt.Errorf("stream %d write: %w", i, err)
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(s, got); err != nil {
				errs <- fmt.Errorf("stream %d read: %w", i, err)
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- fmt.Errorf("stream %d echo mismatch", i)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
