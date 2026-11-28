package wire

// reasons.go — credon's own refusals. A refusal is a gRPC status; the ones below carry an ErrorInfo in Domain with
// the reason, and a RetryInfo with the delay a client waits before it asks again.

import "time"

// Domain is the ErrorInfo domain of credon's refusals.
const Domain = "credon.v1"

// Reason is the ErrorInfo reason of one of credon's refusals.
type Reason string

// The reasons.
const (
	// ReasonNoCredential: the profile holds no current version — none was found yet, none is active yet, or credon
	// withdrew the one it had. UNAVAILABLE; ask again later.
	ReasonNoCredential Reason = "CREDON_NO_CREDENTIAL"
	// ReasonBusy: credon is at its limit of requests in flight. RESOURCE_EXHAUSTED; ask again later.
	ReasonBusy Reason = "CREDON_BUSY"
	// ReasonStarting: the process has not finished starting (its first discovery of every profile). UNAVAILABLE; ask
	// again later.
	ReasonStarting Reason = "CREDON_STARTING"
)

// gRPC status codes, by number (google.rpc.Code), so this package needs no gRPC import.
const (
	codeResourceExhausted uint32 = 8
	codeUnavailable       uint32 = 14
)

// Reasons are every reason, in a fixed order.
func Reasons() []Reason { return []Reason{ReasonNoCredential, ReasonBusy, ReasonStarting} }

// Code is the gRPC status code (google.rpc.Code) a refusal of reason r carries; 0 for a reason that is none of
// Reasons.
func (r Reason) Code() uint32 {
	switch r {
	case ReasonNoCredential, ReasonStarting:
		return codeUnavailable
	case ReasonBusy:
		return codeResourceExhausted
	}
	return 0
}

// Retryable reports whether a client asks again after a refusal of reason r: every reason of Reasons is transient.
func (r Reason) Retryable() bool { return r.Code() != 0 }

// RetryDelay is the delay credon's RetryInfo names for a refusal of reason r: how long a client waits before it asks
// again (a client may wait longer, never shorter).
func (r Reason) RetryDelay() time.Duration {
	switch r {
	case ReasonNoCredential:
		return 2 * time.Second
	case ReasonBusy, ReasonStarting:
		return time.Second
	}
	return 0
}
