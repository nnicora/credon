package rpc

// refusal.go — telling credon's refusal of this client's certificate, and a server certificate that does not verify,
// from a server that is merely not reachable.
//
// credon's network listener checks a client certificate in the TLS handshake (it is listed, in scope, unrevoked), and
// crypto/tls answers a failed check with a bad_certificate alert. ONLY AN AUTHENTICATED ALERT COUNTS: an alert is a
// record anyone on the path can write into an unprotected stream. On TLS 1.2, and during a TLS 1.3 handshake, it is
// forgeable; on TLS 1.3 after the client's handshake completed — the server checks the client's certificate after it
// sent its Finished — the alert is encrypted under the server's application traffic key, which only the server this
// client verified can produce. So a refusal is recorded only from a TLS 1.3 connection whose handshake completed
// (watch). Every other failure stays a transient one.

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"sync"

	"google.golang.org/grpc/credentials"
)

// IdentityError is a server that is not the one this client expects: the socket's peer runs as another uid, or the
// server's certificate does not verify (against the CA, the host name, or the URI the client requires).
type IdentityError struct{ Err error }

func (e *IdentityError) Error() string { return e.Err.Error() }
func (e *IdentityError) Unwrap() error { return e.Err }

// isIdentityFailure reports whether a handshake failed because the server's certificate does not verify.
func isIdentityFailure(err error) bool {
	var ie *IdentityError
	var cv *tls.CertificateVerificationError
	return errors.As(err, &ie) || errors.As(err, &cv)
}

// certificateRefusals are the TLS alerts by which a server refuses the client's certificate (RFC 8446 §6.2):
// bad_certificate (what crypto/tls sends for a failed VerifyConnection), unsupported_certificate, certificate_revoked,
// certificate_expired, certificate_unknown, unknown_ca, access_denied, certificate_required.
var certificateRefusals = []tls.AlertError{42, 43, 44, 45, 46, 48, 49, 116}

// isCertificateRefusal reports whether err is a TLS alert from the peer that refuses this client's certificate.
// crypto/tls reports an alert it received as a *net.OpError whose Op is "remote error".
func isCertificateRefusal(err error) bool {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return false
	}
	var ae tls.AlertError
	if errors.As(op.Err, &ae) {
		return slices.Contains(certificateRefusals, ae)
	}
	msg := op.Err.Error()
	return slices.ContainsFunc(certificateRefusals, func(a tls.AlertError) bool { return a.Error() == msg })
}

// refusalConn is a TLS 1.3 connection whose handshake completed: a certificate refusal read on it is recorded.
type refusalConn struct {
	net.Conn

	events *Events
	once   sync.Once
}

func (c *refusalConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && isCertificateRefusal(err) {
		c.once.Do(func() { c.events.record(KindRefused, err) })
	}
	return n, err
}

// watch wraps conn, an established TLS connection in state, so an authenticated certificate refusal read on it is
// recorded. Any other connection is returned as it is.
func watch(conn net.Conn, state tls.ConnectionState, events *Events) net.Conn {
	if state.Version != tls.VersionTLS13 || !state.HandshakeComplete {
		return conn
	}
	return &refusalConn{Conn: conn, events: events}
}

// watchedCreds is gRPC's TLS credentials, recording a server certificate that does not verify and watching every
// connection for a refusal.
type watchedCreds struct {
	credentials.TransportCredentials

	events *Events
}

func (w watchedCreds) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn,
	credentials.AuthInfo, error,
) {
	conn, info, err := w.TransportCredentials.ClientHandshake(ctx, authority, raw)
	if err != nil {
		if isIdentityFailure(err) {
			w.events.record(KindIdentity, err)
		}
		return nil, nil, err
	}
	w.events.Clear()
	if ti, ok := info.(credentials.TLSInfo); ok {
		conn = watch(conn, ti.State, w.events)
	}
	return conn, info, nil
}

func (w watchedCreds) Clone() credentials.TransportCredentials {
	return watchedCreds{TransportCredentials: w.TransportCredentials.Clone(), events: w.events}
}

// tlsDial opens a TLS connection with cfg — the server name is the address's host unless cfg names one — records a
// server certificate that does not verify, and watches the connection for a refusal.
func tlsDial(ctx context.Context, cfg *tls.Config, addr string, events *Events) (net.Conn, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := cfg
	if c.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		c = cfg.Clone()
		c.ServerName = host
	}
	tc := tls.Client(raw, c)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		if isIdentityFailure(err) {
			events.record(KindIdentity, err)
		}
		return nil, err
	}
	events.Clear()
	return watch(tc, tc.ConnectionState(), events), nil
}
