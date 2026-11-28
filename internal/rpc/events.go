// Package rpc is the client's connection to credon: gRPC or the JSON API over HTTP/1.1, on the unix socket (with the
// server-uid check) or over mutual TLS. It sends one request and returns the answer or a gRPC status; what the status
// means to an application, and every check of the answer, is package credon's.
//
// A failure to connect says little by itself — a server not up yet, a reset, a timeout — so a connection that fails
// for a reason that IS definitive records it in Events: the process serving the socket is not the expected uid, the
// server's certificate does not verify (an identity failure), or the server refused this client's certificate with an
// authenticated TLS alert (a refusal). A call reads what was recorded while it ran (Events.Mark, Events.Since) and
// fails accordingly instead of as UNAVAILABLE.
package rpc

import (
	"sync"
)

// Kind is what a connection recorded.
type Kind int

const (
	// KindNone: nothing definitive.
	KindNone Kind = iota
	// KindIdentity: the server is not the one this client expects (its uid, its certificate).
	KindIdentity
	// KindRefused: the server refused this client's certificate (an authenticated TLS alert, refusal.go).
	KindRefused
)

// Events records the last definitive connection failure. Its zero value is ready to use.
type Events struct {
	mu   sync.Mutex
	seq  uint64
	kind Kind
	err  error
}

// Mark is the sequence a call reads Since against: what is recorded afterwards is the call's.
func (e *Events) Mark() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seq
}

// Since is what was recorded after mark: the last record, or KindNone. A connection that succeeds afterwards clears
// it (Clear), so a server fixed in the meantime is not reported as refused.
func (e *Events) Since(mark uint64) (Kind, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.seq == mark || e.kind == KindNone {
		return KindNone, nil
	}
	return e.kind, e.err
}

func (e *Events) record(kind Kind, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seq++
	e.kind, e.err = kind, err
}

// Clear records that a connection succeeded.
func (e *Events) Clear() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.kind != KindNone {
		e.seq++
		e.kind, e.err = KindNone, nil
	}
}
