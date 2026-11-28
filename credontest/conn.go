package credontest

import (
	"bufio"
	"net"
	"strconv"
	"sync"
)

// socketAddr is a socket peer's address: the uid the kernel recorded.
type socketAddr struct{ uid uint32 }

func (a socketAddr) Network() string { return "unix" }
func (a socketAddr) String() string  { return "uid:" + strconv.FormatUint(uint64(a.uid), 10) }

// addrOf is a connection's peer address as the service sees it.
func addrOf(c net.Conn) net.Addr {
	if pc, ok := c.(*peekedConn); ok {
		return pc.addr
	}
	return c.RemoteAddr()
}

// peekedConn is a connection whose first bytes were peeked to route it.
type peekedConn struct {
	net.Conn

	r    *bufio.Reader
	addr net.Addr
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c *peekedConn) RemoteAddr() net.Addr       { return c.addr }

// chanListener is a listener its connections are handed to.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) put(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.done:
		_ = c.Close()
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return socketAddr{} }
