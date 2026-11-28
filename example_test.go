package credon_test

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/nnicora/credon"
	"github.com/nnicora/credon/credontest"
)

// A service asks its credon sidecar for the credential it logs in with. Here the sidecar is credontest's.
func ExampleClient_GetCredential() {
	srv, err := credontest.Start()
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = srv.Close() }()
	key, err := credontest.NewRequestKey()
	if err != nil {
		fmt.Println(err)
		return
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	_ = srv.AddProfile("orders-db", pub)
	_ = srv.SetCredential("orders-db", credon.Credential{Current: credon.CredentialVersion{
		Version: "orders-db.0001", Username: "orders_app", Value: []byte("s3cret"), ActiveFrom: time.Now()}})

	c, err := credon.New(srv.SocketAddress(),
		credon.WithServerUID(srv.ServerUID()),
		credon.WithRequestKey(key),
		credon.WithIdentityFingerprint(srv.Fingerprint()),
		credon.WithRequiredPins())
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = c.Close() }()

	cred, err := c.GetCredential(context.Background(), "orders-db")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer cred.Zero()
	fmt.Println(cred.Current.Username, cred.Current.Version, cred.Previous == nil)
	// Output: orders_app orders-db.0001 true
}

func TestWithTLSTakesTheApplicationsConfiguration(t *testing.T) {
	f := newFixture(t, credontest.WithTLS())
	certFile, keyFile, caFile := f.srv.ClientTLSFiles()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: roots, MinVersion: tls.VersionTLS12}
	for name, c := range map[string]struct {
		uri  string
		want error
	}{
		"the host name":   {},
		"the server URI":  {uri: f.srv.ServerURI()},
		"another URI":     {uri: "spiffe://credontest.invalid/other", want: credon.ErrServerIdentity},
		"no verification": {want: errors.New("refused by New")},
	} {
		t.Run(name, func(t *testing.T) {
			use := cfg
			if name == "no verification" {
				use = &tls.Config{Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true} //nolint:gosec // refused, on purpose
			}
			opts := []credon.Option{credon.WithTLS(use), credon.WithRequestKey(f.key), credon.WithRetries(0)}
			if c.uri != "" {
				opts = append(opts, credon.WithServerURI(c.uri))
			}
			cl, err := credon.New(f.srv.NetworkAddress(), opts...)
			if name == "no verification" {
				if err == nil {
					_ = cl.Close()
					t.Fatal("a configuration that verifies nothing was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cl.Close() }()
			_, err = cl.GetCredential(ctx(t), profile)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("%v; want %v", err, c.want)
			}
		})
	}
	if cfg.InsecureSkipVerify || cfg.VerifyConnection != nil {
		t.Fatal("WithTLS changed the application's configuration")
	}
}
