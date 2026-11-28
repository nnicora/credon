package rpc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/nnicora/credon/peercred"
)

// errServerHungUp is a connection the listening process closed before its credentials were read. It is not an
// identity refusal: Darwin answers ENOTCONN for a peer that is gone (peercred), which says nothing about who listens —
// credon itself closes, as it accepts it, a connection from a process no profile lists.
var errServerHungUp = errors.New("credon: the server closed the connection before its credentials were read")

// socketDial connects to the socket at path and, when serverUID is set, checks the listening process's uid before the
// connection is used, recording a mismatch.
func socketDial(ctx context.Context, path string, serverUID *uint32, events *Events) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if serverUID == nil {
		return c, nil
	}
	if err := checkServerUID(c, path, *serverUID); err != nil {
		_ = c.Close()
		var ie *IdentityError
		if errors.As(err, &ie) {
			events.record(KindIdentity, err)
		}
		return nil, err
	}
	events.Clear()
	return c, nil
}

// checkServerUID is WithServerUID's check of one connection. Its refusals are IdentityErrors; a server that hung up
// first is errServerHungUp, which is not.
func checkServerUID(c net.Conn, path string, want uint32) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return &IdentityError{errors.New("credon: not a unix-socket connection")}
	}
	creds, err := peercred.Of(uc)
	if errors.Is(err, syscall.ENOTCONN) {
		return fmt.Errorf("%w: %s: %w", errServerHungUp, path, err)
	}
	if err != nil {
		return &IdentityError{fmt.Errorf("credon: the credentials of the process serving %s cannot be read: %w", path, err)}
	}
	if creds.UID != want {
		return &IdentityError{fmt.Errorf("credon: the process serving %s runs as uid %d, not the expected uid %d: "+
			"refusing to talk to it", path, creds.UID, want)}
	}
	return nil
}
