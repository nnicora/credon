// Package conformance checks an implementation of credon/v1 against the protocol's vectors (spec.ConformanceV1):
// every digest, transcript, signature, fingerprint, info string, record encoding and refusal, and the opening of a
// sealed record, with the expected bytes. An implementation in another language is checked by wrapping it in an
// Implementation; Reference is the Go one (package wire), which the vectors are made from.
package conformance

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nnicora/credon/spec"
	"github.com/nnicora/credon/wire"
)

// Hex is bytes written as lower-case hex in the vectors.
type Hex []byte

// MarshalJSON writes h as a hex string.
func (h Hex) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }

// UnmarshalJSON reads a hex string.
func (h *Hex) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d, err := hex.DecodeString(s)
	if err != nil {
		return err
	}
	*h = d
	return nil
}

// Vectors are the conformance vectors.
type Vectors struct {
	Protocol            string               `json:"protocol"`
	TranscriptVersion   uint32               `json:"transcriptVersion"`
	Profiles            ProfileCases         `json:"profiles"`
	Digests             []DigestCase         `json:"digests"`
	RequestTranscripts  []RequestCase        `json:"requestTranscripts"`
	ResponseTranscripts []ResponseCase       `json:"responseTranscripts"`
	Signatures          []SignatureCase      `json:"signatures"`
	Fingerprints        []FingerprintCase    `json:"fingerprints"`
	CredentialInfos     []InfoCase           `json:"credentialInfos"`
	WeakKeys            []WeakKeyCase        `json:"weakKeys"`
	Records             []RecordCase         `json:"records"`
	RecordRefusals      []RecordRefusalCase  `json:"recordRefusals"`
	MarshalRefusals     []MarshalRefusalCase `json:"marshalRefusals"`
	Opens               []OpenCase           `json:"opens"`
	Reasons             []ReasonCase         `json:"reasons"`
}

// ProfileCases are names ValidProfile accepts and refuses.
type ProfileCases struct {
	Valid   []string `json:"valid"`
	Invalid []string `json:"invalid"`
}

// DigestCase is Digest over Fields.
type DigestCase struct {
	Name   string `json:"name"`
	Fields []Hex  `json:"fields"`
	Digest Hex    `json:"digest"`
}

// RequestCase is a request transcript.
type RequestCase struct {
	Name        string `json:"name"`
	Profile     string `json:"profile"`
	TimestampMS int64  `json:"timestampMs"`
	Nonce       Hex    `json:"nonce"`
	Recipient   Hex    `json:"recipient"`
	Transcript  Hex    `json:"transcript"`
}

// ResponseCase is a response transcript.
type ResponseCase struct {
	Name             string `json:"name"`
	Profile          string `json:"profile"`
	Nonce            Hex    `json:"nonce"`
	RequestSignature Hex    `json:"requestSignature"`
	Recipient        Hex    `json:"recipient"`
	Enc              Hex    `json:"enc"`
	Sealed           Hex    `json:"sealed"`
	Identity         Hex    `json:"identity"`
	Transcript       Hex    `json:"transcript"`
}

// SignatureCase is an Ed25519 signature by the key of Seed (RFC 8032) over Message (a transcript).
type SignatureCase struct {
	Name      string `json:"name"`
	Seed      Hex    `json:"seed"`
	PublicKey Hex    `json:"publicKey"`
	Message   Hex    `json:"message"`
	Signature Hex    `json:"signature"`
}

// FingerprintCase is an identity's fingerprint.
type FingerprintCase struct {
	Identity    Hex    `json:"identity"`
	Fingerprint string `json:"fingerprint"`
}

// InfoCase is a profile's credential info string.
type InfoCase struct {
	Profile string `json:"profile"`
	Info    Hex    `json:"info"`
}

// WeakKeyCase is an Ed25519 public key CheckPublicKey refuses.
type WeakKeyCase struct {
	Name string `json:"name"`
	Key  Hex    `json:"key"`
}

// Version is a credential version as the vectors write it (instants in Unix milliseconds, 0 for none).
type Version struct {
	Version         string `json:"version"`
	Username        string `json:"username"`
	Value           Hex    `json:"value"`
	ActiveFromMS    int64  `json:"activeFromMs"`
	ReadableUntilMS int64  `json:"readableUntilMs"`
}

// Credential is a credential as the vectors write it.
type Credential struct {
	Current  Version  `json:"current"`
	Previous *Version `json:"previous,omitempty"`
}

// RecordCase is a credential and its record: MarshalRecord makes Record, ParseRecord reads Credential back.
type RecordCase struct {
	Name       string     `json:"name"`
	Credential Credential `json:"credential"`
	Record     Hex        `json:"record"`
}

// RecordRefusalCase is a record ParseRecord refuses.
type RecordRefusalCase struct {
	Name   string `json:"name"`
	Record Hex    `json:"record"`
}

// MarshalRefusalCase is a credential MarshalRecord refuses.
type MarshalRefusalCase struct {
	Name       string     `json:"name"`
	Credential Credential `json:"credential"`
}

// OpenCase is a sealed record that opens, with the one-time key of RecipientPrivate (a P-256 scalar), to Record.
type OpenCase struct {
	Name             string `json:"name"`
	RecipientPrivate Hex    `json:"recipientPrivate"`
	Profile          string `json:"profile"`
	Enc              Hex    `json:"enc"`
	Sealed           Hex    `json:"sealed"`
	Record           Hex    `json:"record"`
}

// ReasonCase is a refusal reason, its gRPC code and whether a client asks again.
type ReasonCase struct {
	Reason    string `json:"reason"`
	Code      uint32 `json:"code"`
	Retryable bool   `json:"retryable"`
}

// Load reads the embedded vectors.
func Load() (*Vectors, error) {
	var v Vectors
	if err := json.Unmarshal(spec.ConformanceV1, &v); err != nil {
		return nil, fmt.Errorf("conformance: the vectors: %w", err)
	}
	return &v, nil
}

// Implementation is what the vectors check of an implementation of credon/v1.
type Implementation interface {
	ValidProfile(name string) bool
	Digest(fields [][]byte) []byte
	RequestTranscript(profile string, timestampMS int64, nonce, recipient []byte) []byte
	ResponseTranscript(profile string, nonce, requestSignature, recipient, enc, sealed, identity []byte) []byte
	// Sign is the Ed25519 signature by the key of seed over message.
	Sign(seed, message []byte) []byte
	Fingerprint(identity []byte) string
	CredentialInfo(profile string) []byte
	// CheckPublicKey refuses (an error) an Ed25519 public key that verifies forgeries.
	CheckPublicKey(key []byte) error
	MarshalRecord(c Credential) ([]byte, error)
	ParseRecord(record []byte) (Credential, error)
	// Open opens sealed (enc, sealed) with the one-time P-256 key of scalar, under profile's info string.
	Open(scalar []byte, profile string, enc, sealed []byte) ([]byte, error)
}

// Check runs every vector against impl and returns every failure (none: impl conforms).
func Check(v *Vectors, impl Implementation) []error {
	var errs []error
	failf := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if v.Protocol != wire.Protocol || v.TranscriptVersion != wire.TranscriptVersion {
		failf("the vectors are of %s version %d", v.Protocol, v.TranscriptVersion)
	}
	for _, p := range v.Profiles.Valid {
		if !impl.ValidProfile(p) {
			failf("profile %q: refused", p)
		}
	}
	for _, p := range v.Profiles.Invalid {
		if impl.ValidProfile(p) {
			failf("profile %q: accepted", p)
		}
	}
	for _, c := range v.Digests {
		fields := make([][]byte, len(c.Fields))
		for i, f := range c.Fields {
			fields[i] = f
		}
		if got := impl.Digest(fields); !bytes.Equal(got, c.Digest) {
			failf("digest %s: %x", c.Name, got)
		}
	}
	for _, c := range v.RequestTranscripts {
		if got := impl.RequestTranscript(c.Profile, c.TimestampMS, c.Nonce, c.Recipient); !bytes.Equal(got, c.Transcript) {
			failf("request transcript %s: %x", c.Name, got)
		}
	}
	for _, c := range v.ResponseTranscripts {
		got := impl.ResponseTranscript(c.Profile, c.Nonce, c.RequestSignature, c.Recipient, c.Enc, c.Sealed, c.Identity)
		if !bytes.Equal(got, c.Transcript) {
			failf("response transcript %s: %x", c.Name, got)
		}
	}
	for _, c := range v.Signatures {
		if got := impl.Sign(c.Seed, c.Message); !bytes.Equal(got, c.Signature) {
			failf("signature %s: %x", c.Name, got)
		}
	}
	for _, c := range v.Fingerprints {
		if got := impl.Fingerprint(c.Identity); got != c.Fingerprint {
			failf("fingerprint of %x: %s", []byte(c.Identity), got)
		}
	}
	for _, c := range v.CredentialInfos {
		if got := impl.CredentialInfo(c.Profile); !bytes.Equal(got, c.Info) {
			failf("credential info %q: %x", c.Profile, got)
		}
	}
	for _, c := range v.WeakKeys {
		if impl.CheckPublicKey(c.Key) == nil {
			failf("weak key %s: accepted", c.Name)
		}
	}
	for _, c := range v.Records {
		if got, err := impl.MarshalRecord(c.Credential); err != nil || !bytes.Equal(got, c.Record) {
			failf("record %s: marshalled %x, %v", c.Name, got, err)
		}
		if got, err := impl.ParseRecord(c.Record); err != nil || !equalCredential(got, c.Credential) {
			failf("record %s: parsed %+v, %v", c.Name, got, err)
		}
	}
	for _, c := range v.RecordRefusals {
		if _, err := impl.ParseRecord(c.Record); err == nil {
			failf("record refusal %s: parsed", c.Name)
		}
	}
	for _, c := range v.MarshalRefusals {
		if _, err := impl.MarshalRecord(c.Credential); err == nil {
			failf("marshal refusal %s: marshalled", c.Name)
		}
	}
	for _, c := range v.Opens {
		got, err := impl.Open(c.RecipientPrivate, c.Profile, c.Enc, c.Sealed)
		if err != nil || !bytes.Equal(got, c.Record) {
			failf("open %s: %x, %v", c.Name, got, err)
		}
		if _, err := impl.Open(c.RecipientPrivate, c.Profile+"x", c.Enc, c.Sealed); err == nil {
			failf("open %s: opened under another profile's info", c.Name)
		}
	}
	for _, c := range v.Reasons {
		r := wire.Reason(c.Reason)
		if r.Code() != c.Code || r.Retryable() != c.Retryable {
			failf("reason %s: code %d, retryable %v", c.Reason, r.Code(), r.Retryable())
		}
	}
	return errs
}

func equalCredential(a, b Credential) bool {
	eq := func(x, y Version) bool {
		return x.Version == y.Version && x.Username == y.Username && bytes.Equal(x.Value, y.Value) &&
			x.ActiveFromMS == y.ActiveFromMS && x.ReadableUntilMS == y.ReadableUntilMS
	}
	if !eq(a.Current, b.Current) || (a.Previous == nil) != (b.Previous == nil) {
		return false
	}
	return a.Previous == nil || eq(*a.Previous, *b.Previous)
}

// Reference is the Go implementation (package wire).
func Reference() Implementation { return reference{} }

type reference struct{}

func (reference) ValidProfile(name string) bool { return wire.ValidProfile(name) }

func (reference) Digest(fields [][]byte) []byte {
	d := wire.Digest(fields...)
	return d[:]
}

func (reference) RequestTranscript(profile string, ts int64, nonce, recipient []byte) []byte {
	return wire.RequestTranscript(profile, ts, nonce, recipient)
}

func (reference) ResponseTranscript(profile string, nonce, reqSig, recipient, enc, sealed, identity []byte) []byte {
	return wire.ResponseTranscript(profile, nonce, reqSig, recipient, enc, sealed, identity)
}

func (reference) Sign(seed, message []byte) []byte {
	if len(seed) != ed25519.SeedSize {
		return nil
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(seed), message)
}

func (reference) Fingerprint(identity []byte) string { return wire.Fingerprint(identity) }

func (reference) CredentialInfo(profile string) []byte { return wire.CredentialInfo(profile) }

func (reference) CheckPublicKey(key []byte) error { return wire.CheckPublicKey(key) }

func (reference) MarshalRecord(c Credential) ([]byte, error) { return wire.MarshalRecord(ToWire(c)) }

func (reference) ParseRecord(record []byte) (Credential, error) {
	c, err := wire.ParseRecord(record)
	if err != nil {
		return Credential{}, err
	}
	return FromWire(c), nil
}

func (reference) Open(scalar []byte, profile string, enc, sealed []byte) ([]byte, error) {
	if _, err := ecdh.P256().NewPrivateKey(scalar); err != nil {
		return nil, err
	}
	sk, err := wire.KEM().NewPrivateKey(scalar)
	if err != nil {
		return nil, err
	}
	return wire.Open(sk, wire.CredentialInfo(profile), enc, sealed)
}

// ToWire is c as package wire's Credential.
func ToWire(c Credential) wire.Credential {
	v := func(x Version) wire.CredentialVersion {
		return wire.CredentialVersion{Version: x.Version, Username: x.Username, Value: x.Value,
			ActiveFrom: instant(x.ActiveFromMS), ReadableUntil: instant(x.ReadableUntilMS)}
	}
	out := wire.Credential{Current: v(c.Current)}
	if c.Previous != nil {
		p := v(*c.Previous)
		out.Previous = &p
	}
	return out
}

// FromWire is package wire's Credential as the vectors write it.
func FromWire(c wire.Credential) Credential {
	v := func(x wire.CredentialVersion) Version {
		return Version{Version: x.Version, Username: x.Username, Value: x.Value, ActiveFromMS: millis(x.ActiveFrom),
			ReadableUntilMS: millis(x.ReadableUntil)}
	}
	out := Credential{Current: v(c.Current)}
	if c.Previous != nil {
		p := v(*c.Previous)
		out.Previous = &p
	}
	return out
}

func instant(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// ErrNonConforming is Run's error when an implementation fails a vector.
var ErrNonConforming = errors.New("conformance: the implementation does not conform to credon/v1")

// Run loads the vectors and checks impl: nil when it conforms, ErrNonConforming joined with every failure otherwise.
func Run(impl Implementation) error {
	v, err := Load()
	if err != nil {
		return err
	}
	if errs := Check(v, impl); len(errs) > 0 {
		return errors.Join(append([]error{ErrNonConforming}, errs...)...)
	}
	return nil
}
