package rpc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"

	credonv1 "github.com/nnicora/credon/proto/v1"
)

// Transport sends one GetCredential request. Its errors are gRPC statuses (status.FromError reads them): the server's
// refusal, or UNAVAILABLE for a request that did not reach it.
type Transport interface {
	GetCredential(ctx context.Context, r *credonv1.GetCredentialRequest) (*credonv1.GetCredentialResponse, error)
	Close() error
}

// Config is where and how to connect.
type Config struct {
	// Socket is the unix socket's absolute path; empty for the network.
	Socket string
	// Address is the network listener's host:port; empty for the socket.
	Address string
	// ServerUID, on the socket, is the uid the listening process must run as; nil checks none.
	ServerUID *uint32
	// TLS is the network client's configuration (mutual TLS).
	TLS *tls.Config
	// HTTP selects the JSON API over HTTP/1.1 instead of gRPC.
	HTTP bool
	// Events records what each connection found definitive.
	Events *Events
}

// MaxMessage bounds a message either way: a request is under 200 bytes, an answer under MaxSealedLen and its keys.
const MaxMessage = 64 << 10

// The connections' parameters.
const (
	// maxBackoff is the longest gRPC waits between two attempts to connect (its default is two minutes): a sidecar
	// restarts in seconds.
	maxBackoff = 5 * time.Second
	// connectTimeout is what one attempt is given at least: on the network a TCP and a TLS handshake.
	connectTimeout = 10 * time.Second
	// keepaliveTime and keepaliveTimeout: a network connection with a call on it that is silent this long is pinged,
	// and closed when the ping goes unanswered, so a call does not hang on a peer that vanished.
	keepaliveTime    = 30 * time.Second
	keepaliveTimeout = 15 * time.Second
)

// Dial returns the transport cfg names. Nothing is connected until the first request.
func Dial(cfg Config) (Transport, error) {
	if (cfg.Socket == "") == (cfg.Address == "") {
		return nil, errors.New("credon: a transport is for a socket or a network address")
	}
	if cfg.Address != "" && cfg.TLS == nil {
		return nil, errors.New("credon: a network client speaks mutual TLS only")
	}
	if cfg.Events == nil {
		cfg.Events = &Events{}
	}
	if cfg.HTTP {
		return dialHTTP(cfg), nil
	}
	return dialGRPC(cfg)
}

type grpcTransport struct {
	conn *grpc.ClientConn
	c    credonv1.CredentialServiceClient
}

// dialGRPC is a client speaking gRPC. A call does not wait for a connection (gRPC's wait-for-ready is off): one that
// cannot be made fails the call UNAVAILABLE, and package credon decides whether to ask again.
func dialGRPC(cfg Config) (Transport, error) {
	b := backoff.DefaultConfig
	b.MaxDelay = maxBackoff
	opts := []grpc.DialOption{
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxMessage), grpc.MaxCallSendMsgSize(MaxMessage)),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: b, MinConnectTimeout: connectTimeout}),
	}
	target := "passthrough:///" + cfg.Address
	if cfg.Socket != "" {
		// On the socket the connection has no TLS ("insecure" is gRPC's name for that): the socket is local, the
		// answer is HPKE-sealed and signed, and credon authorizes by this process's kernel credentials.
		target = "passthrough:///credon"
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return socketDial(ctx, cfg.Socket, cfg.ServerUID, cfg.Events)
			}))
	} else {
		opts = append(opts,
			grpc.WithTransportCredentials(watchedCreds{TransportCredentials: credentials.NewTLS(cfg.TLS), events: cfg.Events}),
			grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: keepaliveTime, Timeout: keepaliveTimeout}))
	}
	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, fmt.Errorf("credon: %w", err)
	}
	return &grpcTransport{conn: conn, c: credonv1.NewCredentialServiceClient(conn)}, nil
}

func (g *grpcTransport) GetCredential(ctx context.Context, r *credonv1.GetCredentialRequest,
) (*credonv1.GetCredentialResponse, error) {
	return g.c.GetCredential(ctx, r)
}

func (g *grpcTransport) Close() error { return g.conn.Close() }
