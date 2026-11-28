package credon

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nnicora/credon/internal/rpc"
	"github.com/nnicora/credon/peercred"
	"github.com/nnicora/credon/wire"
)

// Option configures a Client (New).
type Option func(*settings)

// Transport is the protocol a Client speaks to credon.
type Transport int

const (
	// TransportGRPC is gRPC over HTTP/2: the default.
	TransportGRPC Transport = iota
	// TransportHTTP is credon's JSON API over HTTP/1.1 (POST /v1/credential/{profile}).
	TransportHTTP
)

// The defaults of the retry options.
const (
	// DefaultRetries is how many more times a call asks after a transient failure.
	DefaultRetries = 3
	// DefaultRetryDelay is the first pause before asking again; each further pause doubles, up to DefaultMaxRetryDelay.
	DefaultRetryDelay = 250 * time.Millisecond
	// DefaultMaxRetryDelay caps a pause the client chooses; a longer one credon names (RetryInfo) is waited for.
	DefaultMaxRetryDelay = 5 * time.Second
)

type settings struct {
	errs []error

	requestKey ed25519.PrivateKey
	serverUID  *uint32
	anyServer  bool
	pins       []string
	required   bool
	transport  Transport

	tlsConfig *tls.Config
	tlsFiles  *tlsFiles
	serverURI string

	retries    int
	retryDelay time.Duration
	maxDelay   time.Duration
}

func (s *settings) fail(format string, args ...any) {
	s.errs = append(s.errs, fmt.Errorf(format, args...))
}

// WithRequestKey is the caller's Ed25519 request key: every request is signed with it, and credon releases a
// credential only to a request signed by a key the caller's entry lists. Required (or WithRequestKeyFile). The Client
// keeps its own copy and wipes it on Close.
func WithRequestKey(key ed25519.PrivateKey) Option {
	return func(s *settings) {
		if len(key) != ed25519.PrivateKeySize {
			s.fail("credon: WithRequestKey: an Ed25519 private key is %d bytes", ed25519.PrivateKeySize)
			return
		}
		s.requestKey = slices.Clone(key)
	}
}

// WithRequestKeyFile reads the request key (WithRequestKey) from a PEM PKCS #8 file, as credon's
// `credon keygen caller` writes it. The file must not be readable or writable by other users.
func WithRequestKeyFile(path string) Option {
	return func(s *settings) {
		fi, err := os.Stat(path)
		if err != nil {
			s.fail("credon: WithRequestKeyFile: %w", err)
			return
		}
		if fi.Mode().Perm()&0o007 != 0 {
			s.fail("credon: WithRequestKeyFile: %s is accessible to other users (mode %04o): make it 0600 or 0640",
				path, fi.Mode().Perm())
			return
		}
		b, err := os.ReadFile(path) //nolint:gosec // the application names its own key file
		if err != nil {
			s.fail("credon: WithRequestKeyFile: %w", err)
			return
		}
		defer clear(b)
		key, err := wire.ParsePrivateKey(b)
		if err != nil {
			s.fail("credon: WithRequestKeyFile: %s: %w", path, err)
			return
		}
		s.requestKey = key
	}
}

// WithServerUID requires, on the socket, that the process listening runs as uid: every connection is checked (the
// kernel's peer credentials) before it is used, and a mismatch fails the call with ErrServerIdentity. A socket client
// needs it or WithAnyServer. Root, the overflow id and (uid_t)-1/-2 are refused: they name no one in particular.
func WithServerUID(uid uint32) Option {
	return func(s *settings) {
		if why := peercred.RefusedID(uid, true); why != "" {
			s.fail("credon: WithServerUID(%d): %s", uid, why)
			return
		}
		s.serverUID = &uid
	}
}

// WithAnyServer accepts, on the socket, any process listening: the socket's directory permissions, and the answer's
// signature by the pinned identity (WithIdentityFingerprint), are then what authenticates credon.
func WithAnyServer() Option { return func(s *settings) { s.anyServer = true } }

// WithIdentityFingerprint pins credon's identity: an answer signed by an identity whose fingerprint (wire.Fingerprint,
// what `credon keygen identity` prints and credon logs at start) is none of fps fails with ErrServerIdentity. One
// fingerprint, or two while the deployment moves to a new identity. Without it the client trusts the identity of the
// first answer it verifies and requires every later answer to be signed by it (trust on first use), unless
// WithRequiredPins.
func WithIdentityFingerprint(fps ...string) Option {
	return func(s *settings) {
		if len(fps) == 0 || len(fps) > 2 {
			s.fail("credon: WithIdentityFingerprint: one fingerprint, or two while the identity changes")
			return
		}
		for _, fp := range fps {
			if !wire.ValidFingerprint(fp) {
				s.fail("credon: WithIdentityFingerprint: %q is not a fingerprint (sha256: and 64 lower-case hex digits)", fp)
				return
			}
		}
		s.pins = slices.Clone(fps)
	}
}

// WithRequiredPins makes New refuse a Client without WithIdentityFingerprint: no trust on first use.
func WithRequiredPins() Option { return func(s *settings) { s.required = true } }

// WithTransport selects the protocol: TransportGRPC (the default) or TransportHTTP.
func WithTransport(t Transport) Option {
	return func(s *settings) {
		if t != TransportGRPC && t != TransportHTTP {
			s.fail("credon: WithTransport(%d): not a transport", t)
			return
		}
		s.transport = t
	}
}

// WithTLSFiles is a network client's mutual TLS from files: the client's certificate chain (leaf first) and key, PEM,
// and the CA bundle the server's certificate must verify against (the system's CAs are never consulted). The files
// are read again when they change, so a rotated certificate is used by the next connection. The server's certificate
// must name the address's host, unless WithServerURI names what it must carry instead.
func WithTLSFiles(certFile, keyFile, serverCAFile string) Option {
	return func(s *settings) {
		f := &tlsFiles{cert: certFile, key: keyFile, ca: serverCAFile}
		if _, err := f.load(); err != nil {
			s.fail("credon: WithTLSFiles: %w", err)
			return
		}
		s.tlsFiles = f
	}
}

// WithTLS is a network client's mutual TLS from a configuration the application builds: it must present a client
// certificate and verify the server's (no InsecureSkipVerify without its own VerifyConnection). TLS 1.2 is the floor.
func WithTLS(cfg *tls.Config) Option {
	return func(s *settings) {
		if cfg == nil {
			s.fail("credon: WithTLS: no configuration")
			return
		}
		if cfg.InsecureSkipVerify && cfg.VerifyConnection == nil && cfg.VerifyPeerCertificate == nil {
			s.fail("credon: WithTLS: the configuration does not verify the server's certificate")
			return
		}
		s.tlsConfig = cfg.Clone()
	}
}

// WithServerURI requires the server's certificate to carry uri — a SPIFFE ID, such as
// spiffe://example.org/ns/payments/sa/credon — as a URI SAN, in place of the address's host name. The chain still
// verifies against the CA bundle.
func WithServerURI(uri string) Option {
	return func(s *settings) {
		if uri == "" {
			s.fail("credon: WithServerURI: no URI")
			return
		}
		s.serverURI = uri
	}
}

// WithRetries is how many more times a call asks after a transient failure (ErrUnavailable: credon not reachable,
// starting, busy, or without a current version): 0 asks once. Each attempt is a new request, with a new one-time key.
// A call never waits past its context's deadline. Default DefaultRetries.
func WithRetries(n int) Option {
	return func(s *settings) {
		if n < 0 {
			s.fail("credon: WithRetries(%d): not a count", n)
			return
		}
		s.retries = n
	}
}

// WithRetryDelay is the first pause before asking again and the longest pause the client chooses (it doubles from
// first to max, jittered); a longer delay credon names in its answer is waited for. Defaults DefaultRetryDelay and
// DefaultMaxRetryDelay.
func WithRetryDelay(first, maxDelay time.Duration) Option {
	return func(s *settings) {
		if first <= 0 || maxDelay < first {
			s.fail("credon: WithRetryDelay(%v, %v): 0 < first <= max", first, maxDelay)
			return
		}
		s.retryDelay, s.maxDelay = first, maxDelay
	}
}

// networkTLS is the network client's TLS configuration from the options.
func (s *settings) networkTLS() (*tls.Config, error) {
	switch {
	case s.tlsFiles != nil && s.tlsConfig != nil:
		return nil, errors.New("credon: WithTLSFiles and WithTLS are exclusive")
	case s.tlsFiles == nil && s.tlsConfig == nil:
		return nil, errors.New("credon: a network client needs WithTLSFiles or WithTLS (credon's network port is mutual TLS)")
	}
	if s.tlsFiles != nil {
		return s.tlsFiles.config(s.serverURI), nil
	}
	cfg := s.tlsConfig
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if s.serverURI != "" {
		if cfg.RootCAs == nil {
			return nil, errors.New("credon: WithServerURI with WithTLS needs the configuration's RootCAs")
		}
		roots, uri := cfg.RootCAs, s.serverURI
		cfg.InsecureSkipVerify = true //nolint:gosec // replaced by verifyServer, below
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { return verifyServer(cs, roots, "", uri) }
	}
	return cfg, nil
}

// verifyServer verifies the server's chain against roots and that its leaf names host (a DNS name or IP address) or,
// when uri is set, carries uri as a URI SAN.
func verifyServer(cs tls.ConnectionState, roots *x509.CertPool, host, uri string) error {
	if len(cs.PeerCertificates) == 0 {
		return &rpc.IdentityError{Err: errors.New("credon: the server presented no certificate")}
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool(), DNSName: host,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if uri != "" {
		opts.DNSName = ""
	}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	leaf := cs.PeerCertificates[0]
	if _, err := leaf.Verify(opts); err != nil {
		return &rpc.IdentityError{Err: fmt.Errorf("credon: the server's certificate does not verify: %w", err)}
	}
	if uri != "" && !slices.ContainsFunc(leaf.URIs, func(u *url.URL) bool { return u.String() == uri }) {
		return &rpc.IdentityError{Err: fmt.Errorf("credon: the server's certificate does not carry the URI %q", uri)}
	}
	return nil
}

// tlsFiles is WithTLSFiles: the files, read again when one of them changes.
type tlsFiles struct {
	cert, key, ca string

	mu     sync.Mutex
	stamp  string
	loaded *tlsMaterial
}

type tlsMaterial struct {
	cert  tls.Certificate
	roots *x509.CertPool
}

// stampOf is the three files' sizes and modification times: a change of any of them reloads.
func (f *tlsFiles) stampOf() (string, error) {
	var st strings.Builder
	for _, p := range []string{f.cert, f.key, f.ca} {
		fi, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&st, "%s|%d|%d;", p, fi.Size(), fi.ModTime().UnixNano())
	}
	return st.String(), nil
}

func (f *tlsFiles) load() (*tlsMaterial, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stamp, err := f.stampOf()
	if err != nil {
		if f.loaded != nil {
			return f.loaded, nil // a file being replaced: the last good material
		}
		return nil, err
	}
	if f.loaded != nil && stamp == f.stamp {
		return f.loaded, nil
	}
	cert, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		if f.loaded != nil {
			return f.loaded, nil
		}
		return nil, err
	}
	caPEM, err := os.ReadFile(f.ca)
	if err != nil {
		if f.loaded != nil {
			return f.loaded, nil
		}
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		if f.loaded != nil {
			return f.loaded, nil
		}
		return nil, fmt.Errorf("%s holds no PEM certificate", f.ca)
	}
	f.loaded, f.stamp = &tlsMaterial{cert: cert, roots: roots}, stamp
	return f.loaded, nil
}

// config is the TLS configuration over the files: the client certificate and the CA read at each handshake, and the
// server verified by verifyServer against the host name the connection is made to, or uri.
func (f *tlsFiles) config(uri string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		m, err := f.load()
		if err != nil {
			return nil, err
		}
		return &m.cert, nil
	}
	cfg.InsecureSkipVerify = true //nolint:gosec // replaced by verifyServer, below
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		m, err := f.load()
		if err != nil {
			return &rpc.IdentityError{Err: fmt.Errorf("credon: the server CA bundle: %w", err)}
		}
		return verifyServer(cs, m.roots, cs.ServerName, uri)
	}
	return cfg
}
