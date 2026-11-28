package credon

import (
	"context"
	"errors"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/nnicora/credon/internal/rpc"
	"github.com/nnicora/credon/wire"
)

// The errors a Client's calls fail with. Test them with errors.Is: a call's error wraps one of them, with what the
// server or the connection said.
//
//   - ErrUnavailable: the request did not get an answer — credon is not reachable, is starting, is busy — or the
//     profile holds no current version (ErrNoCredential, which is also ErrUnavailable). The client asked again, as
//     WithRetries allows, before it failed.
//   - ErrPermissionDenied: credon refused the request — the profile is unknown, it does not list this caller, or the
//     request's signature did not verify (credon names no cause; its log does) — or refused this client's
//     certificate on the network.
//   - ErrServerIdentity: what answered is not the credon this client expects: the socket's peer runs as another
//     uid (WithServerUID), the server's certificate does not verify, or the answer is signed by an identity other
//     than the pinned one (WithIdentityFingerprint), or than the one this client learned on first use.
//   - ErrBadResponse: the answer does not verify, does not open, or is not a credential record.
//   - ErrUnsupported: the server does not serve GetCredential.
//   - ErrInvalidArgument: the request is not one credon can answer (a profile name that is not one).
//   - ErrClosed: the Client was closed.
var (
	ErrUnavailable      = errors.New("credon: unavailable")
	ErrNoCredential     = kindOf(ErrUnavailable, "credon: the profile holds no current credential")
	ErrPermissionDenied = errors.New("credon: permission denied")
	ErrServerIdentity   = errors.New("credon: the server is not the credon this client expects")
	ErrBadResponse      = errors.New("credon: the answer does not verify")
	ErrUnsupported      = errors.New("credon: the server does not serve GetCredential")
	ErrInvalidArgument  = errors.New("credon: invalid argument")
	ErrClosed           = errors.New("credon: the client is closed")
)

// kindError is a sentinel that is also its parent (ErrNoCredential is ErrUnavailable).
type kindError struct {
	parent error
	msg    string
}

func kindOf(parent error, msg string) error { return &kindError{parent: parent, msg: msg} }

func (k *kindError) Error() string        { return k.msg }
func (k *kindError) Is(target error) bool { return target == k.parent }

// callError is a call's failure: its kind (one of the sentinels), what was said, and the cause.
type callError struct {
	kind  error
	msg   string
	cause error
	// retry is whether the call may be asked again, and delay the least wait the server named (0: none).
	retry bool
	delay time.Duration
}

func (e *callError) Error() string {
	s := e.kind.Error()
	if e.msg != "" {
		s += ": " + e.msg
	}
	return s
}

func (e *callError) Is(target error) bool { return errors.Is(e.kind, target) }
func (e *callError) Unwrap() error        { return e.cause }

func fail(kind error, msg string, cause error) *callError {
	return &callError{kind: kind, msg: msg, cause: cause}
}

// classify turns a transport's failure into a call's: what the connection recorded while the call ran (rpc.Events)
// first, then the status.
func classify(ctx context.Context, err error, recorded rpc.Kind, recordedErr error) error {
	switch recorded {
	case rpc.KindIdentity:
		return fail(ErrServerIdentity, recordedErr.Error(), recordedErr)
	case rpc.KindRefused:
		return fail(ErrPermissionDenied, "credon refused this client's certificate in the TLS handshake ("+
			recordedErr.Error()+"): no profile lists its identity, or its chain does not verify against credon's "+
			"trust bundles (credon's log has the reason)", recordedErr)
	}
	if errors.Is(err, rpc.ErrClosed) {
		return ErrClosed
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	st, _ := status.FromError(err)
	reason, delay := details(st)
	switch st.Code() {
	case codes.PermissionDenied, codes.Unauthenticated:
		return fail(ErrPermissionDenied, st.Message(), err)
	case codes.InvalidArgument:
		return fail(ErrInvalidArgument, st.Message(), err)
	case codes.Unimplemented:
		return fail(ErrUnsupported, st.Message(), err)
	case codes.Unavailable:
		kind := ErrUnavailable
		if reason == wire.ReasonNoCredential {
			kind = ErrNoCredential
		}
		if delay == 0 && reason != "" {
			delay = reason.RetryDelay()
		}
		return &callError{kind: kind, msg: st.Message(), cause: err, retry: true, delay: delay}
	case codes.ResourceExhausted:
		// credon's busy answer carries a RetryInfo (or its reason); any other is a size refusal, which asking again
		// does not change.
		busy := reason == wire.ReasonBusy || delay > 0
		if busy && delay == 0 {
			delay = wire.ReasonBusy.RetryDelay()
		}
		return &callError{kind: ErrUnavailable, msg: st.Message(), cause: err, retry: busy, delay: delay}
	case codes.DeadlineExceeded, codes.Canceled:
		return &callError{kind: ErrUnavailable, msg: st.Message(), cause: err}
	}
	return fail(ErrUnavailable, st.Message(), err)
}

// details reads credon's ErrorInfo reason (in wire.Domain) and RetryInfo delay of a status.
func details(st *status.Status) (wire.Reason, time.Duration) {
	var reason wire.Reason
	var delay time.Duration
	for _, d := range st.Details() {
		switch d := d.(type) {
		case *errdetails.ErrorInfo:
			if d.GetDomain() == wire.Domain {
				reason = wire.Reason(d.GetReason())
			}
		case *errdetails.RetryInfo:
			if rd := d.GetRetryDelay(); rd != nil && rd.AsDuration() > 0 {
				delay = rd.AsDuration()
			}
		}
	}
	return reason, delay
}
