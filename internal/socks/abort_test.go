package socks

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
)

type abortTarget struct {
	net.Conn
	aborted atomic.Bool
	half    atomic.Bool
}

func (c *abortTarget) Abort() { c.aborted.Store(true) }
func (c *abortTarget) CloseWrite() error {
	c.half.Store(true)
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
		target := &abortTarget{Conn: a}
		go func() {
			defer b.Close()
			_, _ = b.Write([]byte("response"))
		}()
		splice(failedSink{fail}, target)
		a.Close()
		if target.aborted.Load() != fail || !target.half.Load() {
			t.Fatalf("fail=%v abort=%v half=%v", fail, target.aborted.Load(), target.half.Load())
		}
	}
}
