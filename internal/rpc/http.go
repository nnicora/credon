package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/durationpb"

	spb "google.golang.org/genproto/googleapis/rpc/status"

	credonv1 "github.com/nnicora/credon/proto/v1"
)

// httpIdleTimeout is how long an idle connection is kept: under the server's own idle timeout, so the client drops
// a connection before credon does and a request is not written into one credon is closing.
const httpIdleTimeout = 90 * time.Second

// httpConnections bounds the client's connections, idle ones included.
const httpConnections = 4

// ErrClosed is a request on a transport that was closed.
var ErrClosed = errors.New("credon: the client is closed")

type httpTransport struct {
	client *http.Client
	tr     *http.Transport
	base   string // scheme and authority of every request URL
	closed atomic.Bool
}

// dialHTTP is a client speaking the JSON API over HTTP/1.1: on the socket in plaintext, on the network over mutual
// TLS offering http/1.1 alone (on the network listener ALPN h2 is the gRPC server). It never follows a redirect:
// credon answers none, and following one would send the request where a party that answered in credon's place names.
func dialHTTP(cfg Config) Transport {
	tr := &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		MaxIdleConns:        httpConnections,
		MaxIdleConnsPerHost: httpConnections,
		MaxConnsPerHost:     httpConnections,
		IdleConnTimeout:     httpIdleTimeout,
		// HTTP/1.1 only: a non-nil, empty TLSNextProto keeps the transport from upgrading to HTTP/2.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	base := "https://" + cfg.Address
	if cfg.Socket != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return socketDial(ctx, cfg.Socket, cfg.ServerUID, cfg.Events)
		}
		base = "http://credon" // not dialled (DialContext ignores it); it only has to be a valid host
	} else {
		tc := cfg.TLS.Clone()
		tc.NextProtos = []string{"http/1.1"}
		tr.DialTLSContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return tlsDial(ctx, tc, addr, cfg.Events)
		}
		// Nothing of this client is ever sent in plaintext TCP.
		tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("credon: a network client speaks TLS only")
		}
	}
	return &httpTransport{
		client: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		tr: tr, base: base,
	}
}

func (h *httpTransport) GetCredential(ctx context.Context, r *credonv1.GetCredentialRequest,
) (*credonv1.GetCredentialResponse, error) {
	if h.closed.Load() {
		return nil, ErrClosed
	}
	body, err := protojson.Marshal(r)
	if err != nil {
		return nil, err
	}
	u := h.base + "/v1/credential/" + url.PathEscape(r.GetProfile())
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	res, err := h.client.Do(hr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, MaxMessage+1))
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	if len(raw) > MaxMessage {
		return nil, status.Errorf(codes.ResourceExhausted, "credon: the answer is larger than %d bytes", MaxMessage)
	}
	switch {
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return nil, status.Errorf(codes.FailedPrecondition, "credon: the server answered HTTP %d, a redirect: credon "+
			"never redirects, so what answered at this address is not credon's API; the redirect was not followed",
			res.StatusCode)
	case res.StatusCode == http.StatusNotFound:
		return nil, status.Error(codes.Unimplemented, "credon: the server answered HTTP 404 for GetCredential's route: "+
			"it does not serve it")
	case res.StatusCode != http.StatusOK:
		return nil, httpStatus(res.StatusCode, raw)
	}
	out := &credonv1.GetCredentialResponse{}
	// An unknown field is dropped: this client never reads a field it does not have, and every field it reads is
	// covered by the answer's signature.
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, out); err != nil {
		return nil, status.Errorf(codes.Internal, "credon: the answer is not a GetCredentialResponse: %v", err)
	}
	return out, nil
}

// Close ends the transport's use: no request is sent afterwards, and the idle connections are closed.
func (h *httpTransport) Close() error {
	h.closed.Store(true)
	h.tr.CloseIdleConnections()
	return nil
}

// httpStatus reads the gateway's error body — a google.rpc.Status in JSON, details included — into a gRPC status.
// A 429 whose body could not be read is credon's busy answer (RESOURCE_EXHAUSTED with a RetryInfo of a second).
func httpStatus(httpCode int, raw []byte) error {
	var st spb.Status
	if (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &st) == nil && st.GetCode() != 0 {
		return status.FromProto(&st).Err()
	}
	var body struct {
		Code    int32  `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &body) == nil && body.Code != 0 {
		return status.Error(codes.Code(body.Code), body.Message) //nolint:gosec // a gRPC code, read back
	}
	msg := fmt.Sprintf("credon: the server answered HTTP %d", httpCode)
	switch httpCode {
	case http.StatusTooManyRequests:
		st, err := status.New(codes.ResourceExhausted, msg).WithDetails(&errdetails.RetryInfo{RetryDelay: durationpb.New(time.Second)})
		if err != nil {
			return status.Error(codes.Unavailable, msg)
		}
		return st.Err()
	case http.StatusBadRequest:
		return status.Error(codes.InvalidArgument, msg)
	case http.StatusForbidden:
		return status.Error(codes.PermissionDenied, msg)
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return status.Error(codes.Unavailable, msg)
	case http.StatusNotImplemented, http.StatusMethodNotAllowed:
		return status.Error(codes.Unimplemented, msg)
	}
	return status.Error(codes.Unknown, msg)
}
