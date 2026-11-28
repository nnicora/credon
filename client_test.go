package credon_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nnicora/credon"
	"github.com/nnicora/credon/credontest"
	"github.com/nnicora/credon/wire"
)

const profile = "orders-db"

var at = time.UnixMilli(1764320400000).UTC()

func current() credon.Credential {
	return credon.Credential{
		Current: credon.CredentialVersion{Version: "orders-db.0002", Username: "orders_app_b", Value: []byte("n3w-Secret"),
			ActiveFrom: at},
		Previous: &credon.CredentialVersion{Version: "orders-db.0001", Username: "orders_app_a", Value: []byte("0ld-Secret"),
			ActiveFrom: at.Add(-24 * time.Hour), ReadableUntil: at.Add(time.Hour)},
	}
}

func publicOf(t *testing.T, key ed25519.PrivateKey) ed25519.PublicKey {
	t.Helper()
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("public key %T", key.Public())
	}
	return pub
}

// fixture is a test server with the profile, a caller key it lists, and the credential set.
type fixture struct {
	srv *credontest.Server
	key ed25519.PrivateKey
}

func newFixture(t *testing.T, opts ...credontest.Option) *fixture {
	t.Helper()
	srv, err := credontest.Start(opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	key, err := credontest.NewRequestKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.AddProfile(profile, publicOf(t, key)); err != nil {
		t.Fatal(err)
	}
	if err := srv.SetCredential(profile, current()); err != nil {
		t.Fatal(err)
	}
	return &fixture{srv: srv, key: key}
}

// socketClient is a client of the fixture's socket.
func (f *fixture) socketClient(t *testing.T, opts ...credon.Option) *credon.Client {
	t.Helper()
	base := []credon.Option{credon.WithServerUID(f.srv.ServerUID()), credon.WithRequestKey(f.key),
		credon.WithRetryDelay(time.Millisecond, 5*time.Millisecond)}
	c, err := credon.New(f.srv.SocketAddress(), append(base, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// networkClient is a client of the fixture's TLS port.
func (f *fixture) networkClient(t *testing.T, opts ...credon.Option) *credon.Client {
	t.Helper()
	cert, key, ca := f.srv.ClientTLSFiles()
	base := []credon.Option{credon.WithTLSFiles(cert, key, ca), credon.WithRequestKey(f.key),
		credon.WithRetryDelay(time.Millisecond, 5*time.Millisecond)}
	c, err := credon.New(f.srv.NetworkAddress(), append(base, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return c
}

func checkCredential(t *testing.T, got credon.Credential) {
	t.Helper()
	want := current()
	if got.Current.Version != want.Current.Version || got.Current.Username != want.Current.Username ||
		!bytes.Equal(got.Current.Value, want.Current.Value) || !got.Current.ActiveFrom.Equal(at) {
		t.Fatalf("current: %+v", got.Current)
	}
	if got.Previous == nil || got.Previous.Username != "orders_app_a" || !bytes.Equal(got.Previous.Value, want.Previous.Value) ||
		!got.Previous.ReadableUntil.Equal(want.Previous.ReadableUntil) {
		t.Fatalf("previous: %+v", got.Previous)
	}
}

func TestGetCredentialOnEveryTransport(t *testing.T) {
	f := newFixture(t, credontest.WithTLS())
	for name, c := range map[string]*credon.Client{
		"socket gRPC":  f.socketClient(t, credon.WithIdentityFingerprint(f.srv.Fingerprint())),
		"socket HTTP":  f.socketClient(t, credon.WithTransport(credon.TransportHTTP)),
		"network gRPC": f.networkClient(t, credon.WithIdentityFingerprint(f.srv.Fingerprint())),
		"network HTTP": f.networkClient(t, credon.WithTransport(credon.TransportHTTP)),
		"network URI":  f.networkClient(t, credon.WithServerURI(f.srv.ServerURI())),
	} {
		t.Run(name, func(t *testing.T) {
			if c.Fingerprint() != "" {
				t.Fatal("a fingerprint before the first answer")
			}
			got, err := c.GetCredential(ctx(t), profile)
			if err != nil {
				t.Fatal(err)
			}
			checkCredential(t, got)
			if c.Fingerprint() != f.srv.Fingerprint() {
				t.Fatalf("fingerprint %s", c.Fingerprint())
			}
			got.Zero()
			if string(got.Current.Value) == "n3w-Secret" {
				t.Fatal("Zero left the value")
			}
			// The next request is a new one: a new nonce, a new one-time key.
			if _, err := c.GetCredential(ctx(t), profile); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEveryImpostorIsRefused(t *testing.T) {
	for mode, want := range map[credontest.Mode]error{
		credontest.GarbledSeal:      credon.ErrBadResponse,
		credontest.OtherProfileSeal: credon.ErrBadResponse,
		credontest.UnpaddedRecord:   credon.ErrBadResponse,
		credontest.ForeignSignature: credon.ErrBadResponse,
		credontest.NoSignature:      credon.ErrBadResponse,
		credontest.WrongNonce:       credon.ErrBadResponse,
		credontest.OtherIdentity:    credon.ErrServerIdentity,
	} {
		t.Run(want.Error()+"/"+string(rune('0'+mode)), func(t *testing.T) {
			f := newFixture(t)
			f.srv.SetMode(mode)
			c := f.socketClient(t, credon.WithIdentityFingerprint(f.srv.Fingerprint()))
			_, err := c.GetCredential(ctx(t), profile)
			if !errors.Is(err, want) {
				t.Fatalf("mode %d: %v; want %v", mode, err, want)
			}
			if strings.Contains(err.Error(), "n3w-Secret") || strings.Contains(err.Error(), "0ld-Secret") {
				t.Fatalf("the error shows a value: %v", err)
			}
			if f.srv.Requests() != 1 {
				t.Fatalf("a refused answer was asked again: %d requests", f.srv.Requests())
			}
		})
	}
}

func TestTheIdentityIsPinnedOrTrustedOnFirstUse(t *testing.T) {
	f := newFixture(t)
	other, err := credontest.NewRequestKey()
	if err != nil {
		t.Fatal(err)
	}
	wrongPin := wire.Fingerprint(publicOf(t, other))
	c := f.socketClient(t, credon.WithIdentityFingerprint(wrongPin))
	if _, err := c.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrServerIdentity) {
		t.Fatalf("a wrong pin: %v", err)
	}
	// Two pins while the identity changes: either is accepted.
	c2 := f.socketClient(t, credon.WithIdentityFingerprint(wrongPin, f.srv.Fingerprint()))
	if _, err := c2.GetCredential(ctx(t), profile); err != nil {
		t.Fatal(err)
	}
	// No pin: the first identity is trusted, and another afterwards is refused.
	tofu := f.socketClient(t)
	if _, err := tofu.GetCredential(ctx(t), profile); err != nil {
		t.Fatal(err)
	}
	f.srv.SetMode(credontest.OtherIdentity)
	if _, err := tofu.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrServerIdentity) {
		t.Fatalf("another identity after the first: %v", err)
	}
	if tofu.Fingerprint() != f.srv.Fingerprint() {
		t.Fatal("the learned fingerprint changed")
	}
}

func TestRefusalsAndRetries(t *testing.T) {
	f := newFixture(t)
	c := f.socketClient(t, credon.WithRetries(2))

	f.srv.ClearCredential(profile)
	_, err := c.GetCredential(ctx(t), profile)
	if !errors.Is(err, credon.ErrNoCredential) || !errors.Is(err, credon.ErrUnavailable) {
		t.Fatalf("no credential: %v", err)
	}
	if f.srv.Requests() != 3 {
		t.Fatalf("no credential was asked %d times; want 1 + 2 retries", f.srv.Requests())
	}
	if err := f.srv.SetCredential(profile, current()); err != nil {
		t.Fatal(err)
	}
	f.srv.FailNext(2, wire.ReasonBusy)
	if got, err := c.GetCredential(ctx(t), profile); err != nil {
		t.Fatalf("after two busy answers: %v", err)
	} else {
		checkCredential(t, got)
	}
	f.srv.FailNext(3, wire.ReasonStarting)
	if _, err := c.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrUnavailable) {
		t.Fatalf("starting, past the retries: %v", err)
	}

	// Refusals are not asked again.
	before := f.srv.Requests()
	if _, err := c.GetCredential(ctx(t), "unknown"); !errors.Is(err, credon.ErrPermissionDenied) {
		t.Fatalf("an unknown profile: %v", err)
	}
	other, err := credontest.NewRequestKey()
	if err != nil {
		t.Fatal(err)
	}
	unlisted := f.socketClient(t, credon.WithRequestKey(other))
	if _, err := unlisted.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrPermissionDenied) {
		t.Fatalf("an unlisted key: %v", err)
	}
	if f.srv.Requests() != before+2 {
		t.Fatalf("a refusal was asked again: %d requests", f.srv.Requests()-before)
	}
	if _, err := c.GetCredential(ctx(t), "Not-A-Profile"); !errors.Is(err, credon.ErrInvalidArgument) {
		t.Fatalf("a bad profile name: %v", err)
	}
	// A context that ends stops the retries.
	f.srv.ClearCredential(profile)
	slow := f.socketClient(t, credon.WithRetries(100), credon.WithRetryDelay(time.Second, time.Second))
	short, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := slow.GetCredential(short, profile); !errors.Is(err, credon.ErrNoCredential) || time.Since(start) > time.Second {
		t.Fatalf("a short deadline: %v after %v", err, time.Since(start))
	}
}

func TestTheServerIsAuthenticated(t *testing.T) {
	f := newFixture(t, credontest.WithTLS())
	// The socket's peer runs as another uid.
	c, err := credon.New(f.srv.SocketAddress(), credon.WithServerUID(f.srv.ServerUID()+1), credon.WithRequestKey(f.key))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrServerIdentity) {
		t.Fatalf("another uid: %v", err)
	}
	// The server's certificate does not carry the URI required.
	for _, tr := range []credon.Transport{credon.TransportGRPC, credon.TransportHTTP} {
		n := f.networkClient(t, credon.WithServerURI("spiffe://credontest.invalid/other"), credon.WithTransport(tr))
		if _, err := n.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrServerIdentity) {
			t.Fatalf("transport %d, another URI: %v", tr, err)
		}
	}
	// The server's certificate is of another CA.
	other := newFixture(t, credontest.WithTLS())
	cert, key, _ := f.srv.ClientTLSFiles()
	_, _, otherCA := other.srv.ClientTLSFiles()
	n, err := credon.New(f.srv.NetworkAddress(), credon.WithTLSFiles(cert, key, otherCA), credon.WithRequestKey(f.key))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	if _, err := n.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrServerIdentity) {
		t.Fatalf("another CA: %v", err)
	}
}

func TestARefusedCertificateIsPermissionDenied(t *testing.T) {
	f := newFixture(t, credontest.WithTLS())
	f.srv.RefuseClientCertificates(true)
	for _, tr := range []credon.Transport{credon.TransportGRPC, credon.TransportHTTP} {
		c := f.networkClient(t, credon.WithTransport(tr), credon.WithRetries(0))
		if _, err := c.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrPermissionDenied) {
			t.Fatalf("transport %d: %v", tr, err)
		}
	}
	f.srv.RefuseClientCertificates(false)
	c := f.networkClient(t)
	if _, err := c.GetCredential(ctx(t), profile); err != nil {
		t.Fatal(err)
	}
}

func TestNewRefusesAnIncompleteClient(t *testing.T) {
	f := newFixture(t, credontest.WithTLS())
	cert, key, ca := f.srv.ClientTLSFiles()
	keyFile := filepath.Join(t.TempDir(), "caller.key")
	privPEM, _, err := wire.MarshalKeyPair(f.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, privPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	sock := f.srv.SocketAddress()
	for name, c := range map[string]struct {
		addr string
		opts []credon.Option
	}{
		"no request key":      {sock, []credon.Option{credon.WithServerUID(f.srv.ServerUID())}},
		"no server uid":       {sock, []credon.Option{credon.WithRequestKey(f.key)}},
		"uid and any":         {sock, []credon.Option{credon.WithRequestKey(f.key), credon.WithServerUID(1000), credon.WithAnyServer()}},
		"root":                {sock, []credon.Option{credon.WithRequestKey(f.key), credon.WithServerUID(0)}},
		"TLS on the socket":   {sock, []credon.Option{credon.WithRequestKey(f.key), credon.WithAnyServer(), credon.WithTLSFiles(cert, key, ca)}},
		"no TLS":              {f.srv.NetworkAddress(), []credon.Option{credon.WithRequestKey(f.key)}},
		"uid on the network":  {f.srv.NetworkAddress(), []credon.Option{credon.WithRequestKey(f.key), credon.WithTLSFiles(cert, key, ca), credon.WithServerUID(1000)}},
		"a bad fingerprint":   {sock, []credon.Option{credon.WithRequestKey(f.key), credon.WithAnyServer(), credon.WithIdentityFingerprint("sha256:00")}},
		"required pins":       {sock, []credon.Option{credon.WithRequestKey(f.key), credon.WithAnyServer(), credon.WithRequiredPins()}},
		"a relative socket":   {"unix://run/credon.sock", []credon.Option{credon.WithRequestKey(f.key), credon.WithAnyServer()}},
		"no port":             {"localhost", []credon.Option{credon.WithRequestKey(f.key), credon.WithTLSFiles(cert, key, ca)}},
		"an open key file":    {sock, []credon.Option{credon.WithRequestKeyFile(keyFile), credon.WithAnyServer()}},
		"missing TLS files":   {f.srv.NetworkAddress(), []credon.Option{credon.WithRequestKey(f.key), credon.WithTLSFiles(cert+"x", key, ca)}},
		"negative retries":    {sock, []credon.Option{credon.WithRequestKey(f.key), credon.WithAnyServer(), credon.WithRetries(-1)}},
		"an unknown protocol": {sock, []credon.Option{credon.WithRequestKey(f.key), credon.WithAnyServer(), credon.WithTransport(7)}},
	} {
		if cl, err := credon.New(c.addr, c.opts...); err == nil {
			_ = cl.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	// The key file, made private, is read.
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := credon.New(sock, credon.WithRequestKeyFile(keyFile), credon.WithAnyServer())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetCredential(ctx(t), profile); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetCredential(ctx(t), profile); !errors.Is(err, credon.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
}
