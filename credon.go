// Package credon is the client of credon, the credential sidecar: a service asks it for the credential of a profile —
// the login and password it uses to reach a database or another service — instead of holding a password of its own.
// The password is kept and rotated in a KMS; credon follows it and hands each caller the current version and, while a
// rotation's overlap lasts, the previous one.
//
//	c, err := credon.New("unix:///run/credon/credon.sock",
//		credon.WithServerUID(10444),
//		credon.WithRequestKeyFile("/etc/credon/caller.key"),
//		credon.WithIdentityFingerprint("sha256:…"))
//	…
//	cred, err := c.GetCredential(ctx, "orders-db")
//	…
//	defer cred.Zero()
//	connect(cred.Current.Username, cred.Current.Value)
//
// # What a call checks
//
// Every request is signed with the caller's request key over the profile, a fresh nonce, the time, and the one-time
// P-256 key the answer is to be sealed to (wire.RequestTranscript). The answer is accepted only when
//   - it is signed by credon's identity — the pinned one (WithIdentityFingerprint) or, without a pin, the one the
//     first verified answer was signed by (trust on first use) — over the request's nonce and signature and the
//     sealed record (wire.ResponseTranscript): no other party can answer, and no answer to another request is taken;
//   - the record opens with the one-time key under the profile's info string, and is a well-formed credential record.
//
// On the socket, WithServerUID also checks the uid of the process serving it before a byte is sent; on the network the
// server's certificate is verified against the CA bundle and the host name (or WithServerURI).
//
// # Rotation
//
// Credential.Current is what to log in with. Credential.Previous, when set, is the version Current replaced, still
// accepted by the target until its ReadableUntil: a pool opened with it may keep its connections until then. Ask
// again — credon's answer is cheap — rather than caching a credential longer than a connection pool's refresh.
//
// The values are secrets: the caller owns them and zeroes them when done (Credential.Zero).
package credon

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nnicora/credon/internal/rpc"
	credonv1 "github.com/nnicora/credon/proto/v1"
	"github.com/nnicora/credon/wire"
)

// Credential is a profile's credential: the current version and, during a rotation's overlap, the previous one.
type Credential = wire.Credential

// CredentialVersion is one version of a credential: its id, the login it is for, the secret value, and when it became
// current (and, for the previous version, until when it is served).
type CredentialVersion = wire.CredentialVersion

// Client asks one credon for credentials. It is safe for concurrent use.
type Client struct {
	t      rpc.Transport
	events *rpc.Events
	key    ed25519.PrivateKey
	pins   []string

	retries    int
	retryDelay time.Duration
	maxDelay   time.Duration

	// learned is the fingerprint trusted on first use (no pins); last, the fingerprint of the last verified answer.
	learned atomic.Pointer[string]
	last    atomic.Pointer[string]
	closed  atomic.Bool

	// now is the clock requests are stamped with.
	now func() time.Time
}

// New returns a Client of the credon at address: a unix socket — "unix:///path" or an absolute path — or the network
// listener, "host:port". Nothing is connected until the first call.
//
// A socket client needs WithServerUID (or WithAnyServer); a network client needs WithTLSFiles (or WithTLS). Every
// client needs a request key (WithRequestKey, WithRequestKeyFile).
func New(address string, opts ...Option) (*Client, error) {
	s := settings{retries: DefaultRetries, retryDelay: DefaultRetryDelay, maxDelay: DefaultMaxRetryDelay}
	for _, o := range opts {
		o(&s)
	}
	if err := errors.Join(s.errs...); err != nil {
		clear(s.requestKey)
		return nil, err
	}
	cfg, err := s.transportConfig(address)
	if err == nil && s.requestKey == nil {
		err = errors.New("credon: a client needs a request key (WithRequestKey or WithRequestKeyFile): credon " +
			"releases a credential only to a signed request")
	}
	if err == nil && s.required && len(s.pins) == 0 {
		err = errors.New("credon: WithRequiredPins: no identity is pinned (WithIdentityFingerprint)")
	}
	if err != nil {
		clear(s.requestKey)
		return nil, err
	}
	t, err := rpc.Dial(cfg)
	if err != nil {
		clear(s.requestKey)
		return nil, err
	}
	return &Client{t: t, events: cfg.Events, key: s.requestKey, pins: s.pins, retries: s.retries,
		retryDelay: s.retryDelay, maxDelay: s.maxDelay, now: time.Now}, nil
}

// transportConfig is where the client connects and how, from the address and the options.
func (s *settings) transportConfig(address string) (rpc.Config, error) {
	cfg := rpc.Config{HTTP: s.transport == TransportHTTP, Events: &rpc.Events{}}
	path, isSocket := strings.CutPrefix(address, "unix://")
	if isSocket || strings.HasPrefix(address, "/") {
		if !isSocket {
			path = address
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return cfg, fmt.Errorf("credon: %q: a socket is an absolute, clean path", address)
		}
		if s.tlsFiles != nil || s.tlsConfig != nil || s.serverURI != "" {
			return cfg, errors.New("credon: the TLS options are a network client's; the socket has no TLS")
		}
		if s.serverUID == nil && !s.anyServer {
			return cfg, errors.New("credon: a socket client needs WithServerUID (the uid credon runs as) or " +
				"WithAnyServer")
		}
		if s.serverUID != nil && s.anyServer {
			return cfg, errors.New("credon: WithServerUID and WithAnyServer are exclusive")
		}
		cfg.Socket, cfg.ServerUID = path, s.serverUID
		return cfg, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return cfg, fmt.Errorf("credon: %q is neither a socket (unix:///path) nor host:port", address)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return cfg, fmt.Errorf("credon: %q: the port is 1 to 65535", address)
	}
	if s.serverUID != nil || s.anyServer {
		return cfg, errors.New("credon: WithServerUID and WithAnyServer are a socket client's")
	}
	tc, err := s.networkTLS()
	if err != nil {
		return cfg, err
	}
	cfg.Address, cfg.TLS = address, tc
	return cfg, nil
}

// Fingerprint is the fingerprint of the identity the last verified answer was signed by; "" before the first.
func (c *Client) Fingerprint() string {
	if fp := c.last.Load(); fp != nil {
		return *fp
	}
	return ""
}

// Close closes the connection and wipes the client's request key. A call afterwards fails with ErrClosed.
func (c *Client) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	err := c.t.Close()
	clear(c.key)
	return err
}

// GetCredential asks for profile's credential. A transient failure (ErrUnavailable, ErrNoCredential) is asked again
// as WithRetries allows, never past ctx's deadline; every other failure is returned at once.
func (c *Client) GetCredential(ctx context.Context, profile string) (Credential, error) {
	if !wire.ValidProfile(profile) {
		return Credential{}, fail(ErrInvalidArgument, fmt.Sprintf("%q is not a profile name (1 to %d bytes of a-z, "+
			"0-9, '.', '_', '-', starting with a letter or a digit)", profile, wire.MaxProfileLen), nil)
	}
	for attempt := 0; ; attempt++ {
		if c.closed.Load() {
			return Credential{}, ErrClosed
		}
		cred, err := c.ask(ctx, profile)
		if err == nil {
			return cred, nil
		}
		var ce *callError
		if !errors.As(err, &ce) || !ce.retry || attempt >= c.retries {
			return Credential{}, err
		}
		if !c.wait(ctx, c.pause(attempt, ce.delay)) {
			return Credential{}, err
		}
	}
}

// pause is the wait before attempt+1: the client's own, doubling from retryDelay up to maxDelay with a jitter of up to
// a fifth either way, or longer when credon named a delay.
func (c *Client) pause(attempt int, named time.Duration) time.Duration {
	d := c.retryDelay << min(attempt, 16)
	if d <= 0 || d > c.maxDelay {
		d = c.maxDelay
	}
	d += time.Duration((rand.Float64()*0.4 - 0.2) * float64(d)) //nolint:gosec // a jitter, not a secret
	return max(d, named)
}

// wait pauses d, or reports false when ctx would end first (the call then returns its last error).
func (c *Client) wait(ctx context.Context, d time.Duration) bool {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ask is one attempt: a new one-time key, nonce and signature, the request, and the answer's checks.
func (c *Client) ask(ctx context.Context, profile string) (Credential, error) {
	sk, err := wire.NewOneTimeKey()
	if err != nil {
		return Credential{}, fmt.Errorf("credon: one-time key: %w", err)
	}
	recipient := sk.PublicKey().Bytes()
	nonce := wire.NewNonce()
	ts := wire.TimestampMS(c.now())
	sig := wire.SignRequest(c.key, wire.RequestTranscript(profile, ts, nonce, recipient))
	req := &credonv1.GetCredentialRequest{Profile: profile, RecipientPublicKey: recipient, RequestNonce: nonce,
		Auth: &credonv1.RequestAuth{TimestampMs: ts, Signature: sig}}
	mark := c.events.Mark()
	resp, err := c.t.GetCredential(ctx, req)
	if err != nil {
		kind, recorded := c.events.Since(mark)
		return Credential{}, classify(ctx, err, kind, recorded)
	}
	return c.accept(profile, req, sk, resp)
}

// accept checks an answer (the package doc's "What a call checks") and opens its record.
func (c *Client) accept(profile string, req *credonv1.GetCredentialRequest, sk hpke.PrivateKey,
	resp *credonv1.GetCredentialResponse,
) (Credential, error) {
	id := ed25519.PublicKey(resp.GetIdentityPublicKey())
	if err := wire.CheckPublicKey(id); err != nil {
		return Credential{}, fail(ErrBadResponse, "the answer's identity key is not a usable Ed25519 key", err)
	}
	fp := wire.Fingerprint(id)
	if err := c.trusted(fp); err != nil {
		return Credential{}, err
	}
	transcript := wire.ResponseTranscript(profile, req.GetRequestNonce(), req.GetAuth().GetSignature(),
		req.GetRecipientPublicKey(), resp.GetEnc(), resp.GetSealedCredential(), id)
	if err := wire.VerifyResponse(id, transcript, resp.GetResponseSignature()); err != nil {
		return Credential{}, fail(ErrBadResponse, "the answer's signature does not verify over this request", err)
	}
	if len(resp.GetSealedCredential()) > wire.MaxSealedLen {
		return Credential{}, fail(ErrBadResponse, "the sealed credential is longer than any record", nil)
	}
	record, err := wire.Open(sk, wire.CredentialInfo(profile), resp.GetEnc(), resp.GetSealedCredential())
	if err != nil {
		return Credential{}, fail(ErrBadResponse, "the sealed credential does not open", err)
	}
	cred, err := wire.ParseRecord(record)
	clear(record)
	if err != nil {
		return Credential{}, fail(ErrBadResponse, "the answer is not a credential record", err)
	}
	if len(c.pins) == 0 && !c.learned.CompareAndSwap(nil, &fp) && *c.learned.Load() != fp {
		cred.Zero()
		return Credential{}, fail(ErrServerIdentity, "the answer is signed by "+fp+", not by "+*c.learned.Load()+
			", which this client trusted on first use", nil)
	}
	c.last.Store(&fp)
	return cred, nil
}

// trusted refuses an identity other than a pinned one or, without pins, the one trusted on first use.
func (c *Client) trusted(fp string) error {
	if len(c.pins) > 0 {
		for _, p := range c.pins {
			if p == fp {
				return nil
			}
		}
		return fail(ErrServerIdentity, "the answer is signed by "+fp+", which is not pinned (WithIdentityFingerprint)",
			nil)
	}
	if l := c.learned.Load(); l != nil && *l != fp {
		return fail(ErrServerIdentity, "the answer is signed by "+fp+", not by "+*l+", which this client trusted on "+
			"first use", nil)
	}
	return nil
}
