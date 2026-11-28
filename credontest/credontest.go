// Package credontest is an in-process credon for an application's tests: it serves GetCredential on a unix socket
// (gRPC and the JSON API, as credon does) and, with WithTLS, on a mutual-TLS port, answers each profile's credential
// as a real credon would — sealed to the request's one-time key and signed by its identity — and checks each request
// as credon does: the profile lists the caller's request key, the signature verifies, the timestamp is within the
// skew, the nonce is new.
//
//	srv, err := credontest.Start()
//	…
//	defer srv.Close()
//	key, _ := credontest.NewRequestKey()
//	_ = srv.AddProfile("orders-db", key.Public().(ed25519.PublicKey))
//	_ = srv.SetCredential("orders-db", credon.Credential{Current: credon.CredentialVersion{…}})
//	c, _ := credon.New(srv.SocketAddress(), credon.WithServerUID(srv.ServerUID()), credon.WithRequestKey(key),
//		credon.WithIdentityFingerprint(srv.Fingerprint()))
//
// It also plays the failures an application must handle (FailNext) and the impostors a client must refuse (SetMode).
// It is not credon: nothing is read from a KMS, nothing is audited, and it is not hardened for anything but tests.
package credontest

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/nnicora/credon/peercred"
	credonv1 "github.com/nnicora/credon/proto/v1"
	"github.com/nnicora/credon/wire"
)

// Mode is how the server answers a request it would serve: honestly, or as one of the impostors a client must refuse.
type Mode int

const (
	// Honest answers as credon does.
	Honest Mode = iota
	// GarbledSeal answers a sealed credential that does not open (signed as it is): the client fails with
	// ErrBadResponse.
	GarbledSeal
	// OtherProfileSeal seals the record under another profile's info string: ErrBadResponse.
	OtherProfileSeal
	// UnpaddedRecord seals a record that is not padded to whole blocks: ErrBadResponse.
	UnpaddedRecord
	// ForeignSignature presents the server's identity but signs with another key: ErrBadResponse.
	ForeignSignature
	// NoSignature answers no response signature: ErrBadResponse.
	NoSignature
	// WrongNonce signs over a nonce other than the request's (an answer to another request): ErrBadResponse.
	WrongNonce
	// OtherIdentity answers with another identity, which signs validly: ErrServerIdentity for a client that pinned
	// (or first trusted) the server's.
	OtherIdentity
)

// DefaultMaxSkew is how far a request's timestamp may be from the server's clock.
const DefaultMaxSkew = 2 * time.Minute

// Option configures a Server (Start).
type Option func(*Server) error

// WithTLS also serves on a mutual-TLS port on 127.0.0.1, with certificates of a CA made for the server
// (ClientTLSFiles, NetworkAddress, ServerURI).
func WithTLS() Option { return func(s *Server) error { s.serveTLS = true; return nil } }

// WithIdentity is the server's identity key; by default one is made.
func WithIdentity(key ed25519.PrivateKey) Option {
	return func(s *Server) error {
		if len(key) != ed25519.PrivateKeySize {
			return errors.New("credontest: WithIdentity: not an Ed25519 private key")
		}
		s.identity = slices.Clone(key)
		return nil
	}
}

// WithAllowedUIDs lists the uids the socket serves; by default it serves every process.
func WithAllowedUIDs(uids ...uint32) Option {
	return func(s *Server) error { s.uids = slices.Clone(uids); return nil }
}

// WithMaxSkew is how far a request's timestamp may be from the server's clock (default DefaultMaxSkew).
func WithMaxSkew(d time.Duration) Option {
	return func(s *Server) error { s.maxSkew = d; return nil }
}

// WithRetryDelay is the delay the server's transient refusals name (RetryInfo); default 10 ms, so tests that ask again
// do not wait.
func WithRetryDelay(d time.Duration) Option {
	return func(s *Server) error { s.retryDelay = d; return nil }
}

// Server is an in-process credon. Its methods are safe for concurrent use.
type Server struct {
	identity   ed25519.PrivateKey
	uids       []uint32
	maxSkew    time.Duration
	retryDelay time.Duration
	serveTLS   bool

	mu         sync.Mutex
	profiles   map[string]*profile
	nonces     map[string]struct{}
	failures   []wire.Reason
	mode       Mode
	refuseTLS  bool
	requests   atomic.Int64
	dir        string
	socketPath string
	tlsAddr    string
	pki        *pki
	grpc       *grpc.Server
	http       *http.Server
	listeners  []net.Listener
	wg         sync.WaitGroup
	closed     atomic.Bool
}

type profile struct {
	keys []ed25519.PublicKey
	cred *wire.Credential
}

// NewRequestKey makes a caller's request key.
func NewRequestKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// Start starts a server on a socket in a new private directory (and, with WithTLS, on a TLS port).
func Start(opts ...Option) (*Server, error) {
	s := &Server{maxSkew: DefaultMaxSkew, retryDelay: 10 * time.Millisecond, profiles: map[string]*profile{},
		nonces: map[string]struct{}{}}
	for _, o := range opts {
		if err := o(s); err != nil {
			return nil, err
		}
	}
	if s.identity == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		s.identity = priv
	}
	// A short path: a socket's path is at most 104 bytes on Darwin.
	dir, err := os.MkdirTemp("", "credontest")
	if err != nil {
		return nil, err
	}
	s.dir = dir
	s.socketPath = filepath.Join(dir, "credon.sock")
	if err := s.start(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Server) start() error {
	s.grpc = grpc.NewServer(grpc.MaxRecvMsgSize(64 << 10))
	svc := &service{s: s}
	credonv1.RegisterCredentialServiceServer(s.grpc, svc)
	mux := runtime.NewServeMux(runtime.WithMarshalerOption(runtime.MIMEWildcard, &runtime.JSONPb{
		// credon refuses a request that carries a field it does not have.
		UnmarshalOptions: protojson.UnmarshalOptions{DiscardUnknown: false},
	}))
	if err := credonv1.RegisterCredentialServiceHandlerServer(context.Background(), mux, svc); err != nil {
		return err
	}
	s.http = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return peer.NewContext(ctx, &peer.Peer{Addr: addrOf(c)})
		}}
	grpcL, httpL := newChanListener(), newChanListener()
	s.listeners = append(s.listeners, grpcL, httpL)
	s.serve(func() { _ = s.grpc.Serve(grpcL) })
	s.serve(func() { _ = s.http.Serve(httpL) })

	var lc net.ListenConfig
	sock, err := lc.Listen(context.Background(), "unix", s.socketPath)
	if err != nil {
		return err
	}
	s.listeners = append(s.listeners, sock)
	s.serve(func() { s.acceptSocket(sock, grpcL, httpL) })
	if !s.serveTLS {
		return nil
	}
	if s.pki, err = newPKI(s.dir); err != nil {
		return err
	}
	cfg := s.pki.serverTLS()
	cfg.VerifyConnection = func(tls.ConnectionState) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.refuseTLS {
			return errors.New("credontest: the client's certificate is refused")
		}
		return nil
	}
	tcp, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	tl := tls.NewListener(tcp, cfg)
	s.listeners = append(s.listeners, tl)
	s.tlsAddr = tl.Addr().String()
	s.serve(func() { s.acceptTLS(tl, grpcL, httpL) })
	return nil
}

func (s *Server) serve(f func()) {
	s.wg.Add(1)
	go func() { defer s.wg.Done(); f() }()
}

// Close stops the server and removes its directory.
func (s *Server) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	for _, l := range s.listeners {
		_ = l.Close()
	}
	if s.grpc != nil {
		s.grpc.Stop()
	}
	if s.http != nil {
		_ = s.http.Close()
	}
	s.wg.Wait()
	clear(s.identity)
	return os.RemoveAll(s.dir)
}

// SocketAddress is the socket's address, as credon.New takes it.
func (s *Server) SocketAddress() string { return "unix://" + s.socketPath }

// NetworkAddress is the TLS port's host:port; "" without WithTLS.
func (s *Server) NetworkAddress() string { return s.tlsAddr }

// ServerUID is the uid the server runs as (this process's), for credon.WithServerUID.
func (s *Server) ServerUID() uint32 { return uint32(os.Getuid()) } //nolint:gosec // a uid

// ServerURI is the URI SAN the server's TLS certificate carries, for credon.WithServerURI.
func (s *Server) ServerURI() string { return serverURI }

// ClientTLSFiles are a client certificate and key the TLS port accepts and the CA its certificate verifies against,
// for credon.WithTLSFiles; empty without WithTLS.
func (s *Server) ClientTLSFiles() (certFile, keyFile, serverCAFile string) {
	if s.pki == nil {
		return "", "", ""
	}
	return s.pki.clientCert, s.pki.clientKey, s.pki.caFile
}

// Fingerprint is the server's identity fingerprint, for credon.WithIdentityFingerprint.
func (s *Server) Fingerprint() string {
	return wire.Fingerprint(s.identity.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // an ed25519 key
}

// AddProfile serves a profile to the callers holding one of requestKeys (at least one).
func (s *Server) AddProfile(name string, requestKeys ...ed25519.PublicKey) error {
	if !wire.ValidProfile(name) {
		return fmt.Errorf("credontest: %q is not a profile name", name)
	}
	if len(requestKeys) == 0 {
		return errors.New("credontest: a profile lists at least one request key")
	}
	for _, k := range requestKeys {
		if err := wire.CheckPublicKey(k); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles[name] = &profile{keys: slices.Clone(requestKeys)}
	return nil
}

// SetCredential is what the profile serves from now on (the server keeps a copy).
func (s *Server) SetCredential(name string, c wire.Credential) error {
	if _, err := wire.MarshalRecord(c); err != nil {
		return err
	}
	cp := wire.Credential{Current: copyVersion(c.Current)}
	if c.Previous != nil {
		p := copyVersion(*c.Previous)
		cp.Previous = &p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.profiles[name]
	if !ok {
		return fmt.Errorf("credontest: no profile %q (AddProfile)", name)
	}
	p.cred.Zero()
	p.cred = &cp
	return nil
}

func copyVersion(v wire.CredentialVersion) wire.CredentialVersion {
	v.Value = slices.Clone(v.Value)
	return v
}

// ClearCredential makes the profile hold no credential: requests are refused with CREDON_NO_CREDENTIAL.
func (s *Server) ClearCredential(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.profiles[name]; ok {
		p.cred.Zero()
		p.cred = nil
	}
}

// FailNext refuses the next n requests with reason (a transient refusal, with a RetryInfo).
func (s *Server) FailNext(n int, reason wire.Reason) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for range n {
		s.failures = append(s.failures, reason)
	}
}

// SetMode is how requests are answered from now on.
func (s *Server) SetMode(m Mode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = m
}

// RefuseClientCertificates makes the TLS port refuse every client certificate in the handshake, as credon refuses
// one no profile lists.
func (s *Server) RefuseClientCertificates(refuse bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuseTLS = refuse
}

// Requests is how many requests reached the service.
func (s *Server) Requests() int { return int(s.requests.Load()) }

// acceptSocket hands each socket connection to the gRPC server (an HTTP/2 preface) or the HTTP server.
func (s *Server) acceptSocket(l net.Listener, grpcL, httpL *chanListener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.serve(func() {
			uc, ok := c.(*net.UnixConn)
			if !ok {
				_ = c.Close()
				return
			}
			creds, err := peercred.Of(uc)
			if err != nil || (len(s.uids) > 0 && !slices.Contains(s.uids, creds.UID)) {
				_ = c.Close()
				return
			}
			br := bufio.NewReader(c)
			head, err := br.Peek(3)
			if err != nil {
				_ = c.Close()
				return
			}
			pc := &peekedConn{Conn: c, r: br, addr: socketAddr{uid: creds.UID}}
			if string(head) == "PRI" {
				grpcL.put(pc)
			} else {
				httpL.put(pc)
			}
		})
	}
}

// acceptTLS completes each TLS handshake and hands the connection over by its ALPN protocol.
func (s *Server) acceptTLS(l net.Listener, grpcL, httpL *chanListener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.serve(func() {
			tc, ok := c.(*tls.Conn)
			if !ok {
				_ = c.Close()
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = c.Close()
				return
			}
			if tc.ConnectionState().NegotiatedProtocol == "h2" {
				grpcL.put(tc)
			} else {
				httpL.put(tc)
			}
		})
	}
}

// service is the gRPC service (and, through the gateway, the JSON API).
type service struct {
	credonv1.UnimplementedCredentialServiceServer

	s *Server
}

func (v *service) GetCredential(ctx context.Context, req *credonv1.GetCredentialRequest,
) (*credonv1.GetCredentialResponse, error) {
	return v.s.answer(ctx, req)
}

var errDenied = status.Error(codes.PermissionDenied, "credon: permission denied")

// answer is GetCredential: credon's checks, in credon's order, then the answer as the mode makes it.
func (s *Server) answer(ctx context.Context, req *credonv1.GetCredentialRequest) (*credonv1.GetCredentialResponse, error) {
	s.requests.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failures) > 0 {
		reason := s.failures[0]
		s.failures = s.failures[1:]
		return nil, s.refusal(reason)
	}
	if p, ok := peer.FromContext(ctx); ok {
		if sa, ok := p.Addr.(socketAddr); ok && len(s.uids) > 0 && !slices.Contains(s.uids, sa.uid) {
			return nil, errDenied
		}
	}
	prof, ok := s.profiles[req.GetProfile()]
	if !ok {
		return nil, errDenied
	}
	auth := req.GetAuth()
	if len(req.GetRequestNonce()) != wire.NonceLen || len(auth.GetSignature()) != wire.SignatureLen {
		return nil, status.Error(codes.InvalidArgument, "credon: request_nonce is 16 bytes and auth.signature 64")
	}
	recipient, err := wire.ParseRecipientKey(req.GetRecipientPublicKey())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if skew := time.Since(time.UnixMilli(auth.GetTimestampMs())); skew > s.maxSkew || -skew > s.maxSkew {
		return nil, errDenied
	}
	transcript := wire.RequestTranscript(req.GetProfile(), auth.GetTimestampMs(), req.GetRequestNonce(),
		req.GetRecipientPublicKey())
	if !slices.ContainsFunc(prof.keys, func(k ed25519.PublicKey) bool {
		return wire.VerifyRequest(k, transcript, auth.GetSignature()) == nil
	}) {
		return nil, errDenied
	}
	if _, seen := s.nonces[string(req.GetRequestNonce())]; seen {
		return nil, errDenied
	}
	s.nonces[string(req.GetRequestNonce())] = struct{}{}
	if prof.cred == nil {
		return nil, s.refusal(wire.ReasonNoCredential)
	}
	return s.sealAndSign(req, recipient, *prof.cred)
}

func (s *Server) sealAndSign(req *credonv1.GetCredentialRequest, recipient hpke.PublicKey, cred wire.Credential,
) (*credonv1.GetCredentialResponse, error) {
	record, err := wire.MarshalRecord(cred)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer clear(record)
	if s.mode == UnpaddedRecord {
		record = record[:unpaddedLen(cred)]
	}
	info := wire.CredentialInfo(req.GetProfile())
	if s.mode == OtherProfileSeal {
		info = wire.CredentialInfo(req.GetProfile() + "x")
	}
	enc, sealed, err := wire.Seal(recipient, info, record)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if s.mode == GarbledSeal {
		sealed[0] ^= 1
	}
	identity, signer := s.identity, s.identity
	if s.mode == OtherIdentity || s.mode == ForeignSignature {
		_, other, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		signer = other
		if s.mode == OtherIdentity {
			identity = other
		}
	}
	idPub := identity.Public().(ed25519.PublicKey) //nolint:forcetypeassert // an ed25519 key
	nonce := req.GetRequestNonce()
	if s.mode == WrongNonce {
		nonce = wire.NewNonce()
	}
	resp := &credonv1.GetCredentialResponse{Enc: enc, SealedCredential: sealed, IdentityPublicKey: idPub}
	if s.mode != NoSignature {
		resp.ResponseSignature = wire.SignResponse(signer, wire.ResponseTranscript(req.GetProfile(), nonce,
			req.GetAuth().GetSignature(), req.GetRecipientPublicKey(), enc, sealed, idPub))
	}
	return resp, nil
}

// unpaddedLen is the length of c's record without its padding.
func unpaddedLen(c wire.Credential) int {
	size := func(v wire.CredentialVersion) int {
		return 4 + len(v.Version) + 4 + len(v.Username) + 4 + len(v.Value) + 16
	}
	n := 2 + size(c.Current)
	if c.Previous != nil {
		n += size(*c.Previous)
	}
	return n
}

// refusal is credon's refusal of reason: its code, an ErrorInfo and a RetryInfo.
func (s *Server) refusal(reason wire.Reason) error {
	st, err := status.New(codes.Code(reason.Code()), "credon: "+string(reason)).WithDetails(
		&errdetails.ErrorInfo{Reason: string(reason), Domain: wire.Domain},
		&errdetails.RetryInfo{RetryDelay: durationpb.New(s.retryDelay)})
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	return st.Err()
}
