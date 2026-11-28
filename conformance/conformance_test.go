package conformance_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nnicora/credon/conformance"
	"github.com/nnicora/credon/spec"
	"github.com/nnicora/credon/wire"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite spec/vectors/credon-conformance-v1.json")

const vectorsFile = "../spec/vectors/credon-conformance-v1.json"

func seed(label string) []byte {
	s := sha256.Sum256([]byte("credon conformance " + label))
	return s[:]
}

// generate is the vectors, from fixed inputs, by the reference. The HPKE seals are not deterministic, so the opens of
// existing vectors are kept (and checked by Check); a missing one is made anew.
func generate(t *testing.T, existing *conformance.Vectors) *conformance.Vectors {
	t.Helper()
	ref := conformance.Reference()
	nonce := bytes.Repeat([]byte{0x5a}, wire.NonceLen)
	scalar := seed("recipient")
	sk, err := wire.KEM().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	recipient := sk.PublicKey().Bytes()
	identity := []byte(ed25519.NewKeyFromSeed(seed("identity"))[ed25519.SeedSize:])
	callerSeed := seed("caller")
	caller := []byte(ed25519.NewKeyFromSeed(callerSeed)[ed25519.SeedSize:])

	v := &conformance.Vectors{Protocol: wire.Protocol, TranscriptVersion: wire.TranscriptVersion}
	v.Profiles = conformance.ProfileCases{
		Valid:   []string{"orders-db", "a", "0", "db.primary_1", strings.Repeat("z", wire.MaxProfileLen)},
		Invalid: []string{"", "-a", ".a", "Orders", "a|b", "a b", "a/b", strings.Repeat("z", wire.MaxProfileLen+1)},
	}
	for _, d := range []struct {
		name   string
		fields [][]byte
	}{
		{"no field", nil},
		{"one empty field", [][]byte{{}}},
		{"two fields", [][]byte{[]byte("ab"), []byte("c")}},
		{"two fields, moved boundary", [][]byte{[]byte("a"), []byte("bc")}},
		{"the recipient", [][]byte{recipient}},
	} {
		fields := make([]conformance.Hex, len(d.fields))
		for i, f := range d.fields {
			fields[i] = f
		}
		v.Digests = append(v.Digests, conformance.DigestCase{Name: d.name, Fields: fields, Digest: ref.Digest(d.fields)})
	}
	req := ref.RequestTranscript("orders-db", 1764320400000, nonce, recipient)
	v.RequestTranscripts = []conformance.RequestCase{
		{Name: "orders-db", Profile: "orders-db", TimestampMS: 1764320400000, Nonce: nonce, Recipient: recipient,
			Transcript: req},
		{Name: "a one-letter profile, timestamp 0", Profile: "a", TimestampMS: 0, Nonce: nonce, Recipient: recipient,
			Transcript: ref.RequestTranscript("a", 0, nonce, recipient)},
	}
	reqSig := ref.Sign(callerSeed, req)
	v.Signatures = []conformance.SignatureCase{{Name: "the orders-db request, by the caller", Seed: callerSeed,
		PublicKey: caller, Message: req, Signature: reqSig}}
	enc := bytes.Repeat([]byte{0x04}, wire.EncLen)
	sealed := bytes.Repeat([]byte{0xc3}, wire.RecordBlock+16)
	resp := ref.ResponseTranscript("orders-db", nonce, reqSig, recipient, enc, sealed, identity)
	v.ResponseTranscripts = []conformance.ResponseCase{{Name: "orders-db", Profile: "orders-db", Nonce: nonce,
		RequestSignature: reqSig, Recipient: recipient, Enc: enc, Sealed: sealed, Identity: identity, Transcript: resp}}
	v.Signatures = append(v.Signatures, conformance.SignatureCase{Name: "the orders-db response, by the identity",
		Seed: seed("identity"), PublicKey: identity, Message: resp, Signature: ref.Sign(seed("identity"), resp)})
	v.Fingerprints = []conformance.FingerprintCase{
		{Identity: identity, Fingerprint: ref.Fingerprint(identity)},
		{Identity: caller, Fingerprint: ref.Fingerprint(caller)},
	}
	v.CredentialInfos = []conformance.InfoCase{{Profile: "orders-db", Info: ref.CredentialInfo("orders-db")},
		{Profile: "a", Info: ref.CredentialInfo("a")}}
	basePoint := append([]byte{0x58}, bytes.Repeat([]byte{0x66}, 31)...)
	v.WeakKeys = []conformance.WeakKeyCase{
		{Name: "the identity point", Key: append([]byte{1}, make([]byte, 31)...)},
		{Name: "all zero (small order)", Key: make([]byte, 32)},
		{Name: "a non-canonical y (p + 1)", Key: append([]byte{0xee}, append(bytes.Repeat([]byte{0xff}, 30), 0x7f)...)},
		{Name: "31 bytes", Key: basePoint[:31]},
	}

	one := conformance.Credential{Current: conformance.Version{Version: "orders-db.0001", Username: "orders_app",
		Value: []byte("s3cret"), ActiveFromMS: 1764320400000}}
	two := conformance.Credential{
		Current: conformance.Version{Version: "orders-db.0002", Username: "orders_app_b", Value: []byte("n3w-Secret"),
			ActiveFromMS: 1764320400000},
		Previous: &conformance.Version{Version: "orders-db.0001", Username: "orders_app_a", Value: []byte("0ld-Secret"),
			ActiveFromMS: 1764234000000, ReadableUntilMS: 1764324000000},
	}
	long := conformance.Credential{Current: conformance.Version{Version: "v", Value: bytes.Repeat([]byte("x"), 600)}}
	for _, r := range []struct {
		name string
		c    conformance.Credential
	}{{"one version", one}, {"current and previous", two}, {"two blocks, no login", long}} {
		rec, err := ref.MarshalRecord(r.c)
		if err != nil {
			t.Fatal(err)
		}
		v.Records = append(v.Records, conformance.RecordCase{Name: r.name, Credential: r.c, Record: rec})
	}
	good := v.Records[0].Record
	mutate := func(f func(b []byte) []byte) conformance.Hex { return f(append([]byte(nil), good...)) }
	v.RecordRefusals = []conformance.RecordRefusalCase{
		{Name: "empty", Record: []byte{}},
		{Name: "not whole blocks", Record: good[:len(good)-1]},
		{Name: "unknown version byte", Record: mutate(func(b []byte) []byte { b[0] = 2; return b })},
		{Name: "zero versions", Record: mutate(func(b []byte) []byte { b[1] = 0; return b })},
		{Name: "three versions", Record: mutate(func(b []byte) []byte { b[1] = 3; return b })},
		{Name: "padding not zero", Record: mutate(func(b []byte) []byte { b[len(b)-1] = 1; return b })},
		{Name: "a length past the end", Record: mutate(func(b []byte) []byte { b[2], b[3] = 0xff, 0xff; return b })},
		{Name: "a version id over its bound", Record: mutate(func(b []byte) []byte { b[5] = wire.MaxVersionLen + 1; return b })},
	}
	v.MarshalRefusals = []conformance.MarshalRefusalCase{
		{Name: "no version id", Credential: conformance.Credential{Current: conformance.Version{Value: []byte("s")}}},
		{Name: "no value", Credential: conformance.Credential{Current: conformance.Version{Version: "v"}}},
		{Name: "a value over its bound", Credential: conformance.Credential{Current: conformance.Version{Version: "v",
			Value: make([]byte, wire.MaxValueLen+1)}}},
	}
	if existing != nil && len(existing.Opens) > 0 {
		v.Opens = existing.Opens
	} else {
		pk, err := wire.ParseRecipientKey(recipient)
		if err != nil {
			t.Fatal(err)
		}
		rec := v.Records[1].Record
		enc, sealed, err := wire.Seal(pk, wire.CredentialInfo("orders-db"), rec)
		if err != nil {
			t.Fatal(err)
		}
		v.Opens = []conformance.OpenCase{{Name: "current and previous, for orders-db", RecipientPrivate: scalar,
			Profile: "orders-db", Enc: enc, Sealed: sealed, Record: rec}}
	}
	for _, r := range wire.Reasons() {
		v.Reasons = append(v.Reasons, conformance.ReasonCase{Reason: string(r), Code: r.Code(), Retryable: r.Retryable()})
	}
	return v
}

func encode(t *testing.T, v *conformance.Vectors) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestTheVectorsAreWhatTheReferenceComputes(t *testing.T) {
	var existing *conformance.Vectors
	if len(spec.ConformanceV1) > 0 {
		v, err := conformance.Load()
		if err != nil && !*updateVectors {
			t.Fatal(err)
		}
		existing = v
	}
	want := encode(t, generate(t, existing))
	if *updateVectors {
		if err := os.MkdirAll(filepath.Dir(vectorsFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsFile, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(spec.ConformanceV1, want) {
		t.Fatal("spec/vectors/credon-conformance-v1.json is not what the reference computes (make update-vectors, " +
			"then review the diff)")
	}
}

func TestTheVectorsPassTheReference(t *testing.T) {
	if err := conformance.Run(conformance.Reference()); err != nil {
		t.Fatal(err)
	}
}

// broken is the reference with one thing wrong.
type broken struct {
	conformance.Implementation

	what string
}

func (b broken) RequestTranscript(profile string, ts int64, nonce, recipient []byte) []byte {
	if b.what == "request" {
		ts++
	}
	return b.Implementation.RequestTranscript(profile, ts, nonce, recipient)
}

func (b broken) CheckPublicKey(key []byte) error {
	if b.what == "weak" {
		return nil
	}
	return b.Implementation.CheckPublicKey(key)
}

func (b broken) ParseRecord(record []byte) (conformance.Credential, error) {
	if b.what == "padding" && len(record) > 0 {
		r := append([]byte(nil), record...)
		for i := len(r) - 1; i >= 0 && r[i] != 0; i-- {
			r[i] = 0
		}
		return b.Implementation.ParseRecord(r)
	}
	return b.Implementation.ParseRecord(record)
}

func TestTheVectorsCatchABrokenImplementation(t *testing.T) {
	for _, what := range []string{"request", "weak", "padding"} {
		err := conformance.Run(broken{Implementation: conformance.Reference(), what: what})
		if !errors.Is(err, conformance.ErrNonConforming) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
