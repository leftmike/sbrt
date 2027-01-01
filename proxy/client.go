package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/leftmike/sbrt/inner"
)

type connKey struct{}

type connInfo struct {
	id     uint64
	client *clientConn
}

func connOf(ctx context.Context) connInfo {
	c, _ := ctx.Value(connKey{}).(connInfo)
	return c
}

func (c connInfo) pid() uint32 {
	if c.client == nil {
		return 0
	}
	return c.client.pid.Load()
}

// clientConn reads the relay's preamble before the first byte of client data.
// The command can connect to the socket too, so only the relay's is believed;
// on any other connection, a preamble is just bad HTTP.
type clientConn struct {
	*net.UnixConn
	relayPid func() int
	once     sync.Once
	err      error
	pid      atomic.Uint32
}

func (c *clientConn) Read(b []byte) (int, error) {
	c.once.Do(func() {
		if peer, err := peerPid(c.UnixConn); err != nil || peer != c.relayPid() {
			return
		}
		var pre [inner.PreambleSize]byte
		if _, c.err = io.ReadFull(c.UnixConn, pre[:]); c.err == nil {
			c.pid.Store(binary.BigEndian.Uint32(pre[:]))
		}
	})
	if c.err != nil {
		return 0, c.err
	}
	return c.UnixConn.Read(b)
}

type clientListener struct {
	net.Listener
	relayPid func() int
}

func (l clientListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if uc, ok := c.(*net.UnixConn); ok && err == nil {
		return &clientConn{UnixConn: uc, relayPid: l.relayPid}, nil
	}
	return c, err
}
