package socks

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/ferry"
)

type abortTarget struct {
	net.Conn
	aborted atomic.Bool
	half    atomic.Bool
	ready   chan struct{}
	cut     chan struct{}
}

func (c *abortTarget) Cut() {
	c.aborted.Store(true)
	close(c.cut)
}
func (c *abortTarget) CloseWrite() error {
	c.half.Store(true)
	close(c.ready)
	return nil
}

type failedSink struct{ fail bool }

func (s failedSink) Read([]byte) (int, error) { return 0, io.EOF }
func (s failedSink) Close() error             { return nil }
func (s failedSink) Write(p []byte) (int, error) {
	if s.fail {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestSpliceAbortOnlyOnFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		a, b := net.Pipe()
		target := &abortTarget{Conn: a, ready: make(chan struct{}), cut: make(chan struct{})}
		go func() {
			defer b.Close()
			<-target.ready
			_, _ = b.Write([]byte("response"))
		}()
		ferry.Join(failedSink{fail}, target)
		a.Close()
		if fail {
			// ferry cuts a source asynchronously when its sink already ended.
			select {
			case <-target.cut:
			case <-time.After(time.Second):
				t.Fatal("no cut after a failed write")
			}
		}
		if target.aborted.Load() != fail || !target.half.Load() {
			t.Fatalf("fail=%v abort=%v half=%v", fail, target.aborted.Load(), target.half.Load())
		}
	}
}
