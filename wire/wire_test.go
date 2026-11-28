package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidProfile(t *testing.T) {
	for _, ok := range []string{"orders-db", "a", "0", "db.primary_1", strings.Repeat("a", MaxProfileLen)} {
		if !ValidProfile(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-a", ".a", "_a", "Orders", "a|b", "a b", "a\x00", "a/b", strings.Repeat("a", MaxProfileLen+1)} {
		if ValidProfile(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestTheTranscriptsBindEveryField(t *testing.T) {
	recipient := bytes.Repeat([]byte{4}, PublicKeyLen)
	nonce := bytes.Repeat([]byte{7}, NonceLen)
	base := RequestTranscript("orders-db", 1764288000000, nonce, recipient)
	if !bytes.HasPrefix(base, append([]byte{0, 0, 0, byte(len(LabelRequest))}, LabelRequest...)) {
		t.Fatalf("the request transcript does not open with its label: %x", base[:32])
	}
	for name, other := range map[string][]byte{
		"profile":   RequestTranscript("orders-dc", 1764288000000, nonce, recipient),
		"timestamp": RequestTranscript("orders-db", 1764288000001, nonce, recipient),
		"nonce":     RequestTranscript("orders-db", 1764288000000, bytes.Repeat([]byte{8}, NonceLen), recipient),
		"recipient": RequestTranscript("orders-db", 1764288000000, nonce, bytes.Repeat([]byte{5}, PublicKeyLen)),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("the request transcript does not bind the %s", name)
		}
	}

	id, _, _ := ed25519.GenerateKey(nil)
	id2, _, _ := ed25519.GenerateKey(nil)
	sig := bytes.Repeat([]byte{1}, SignatureLen)
	enc, sealed := bytes.Repeat([]byte{2}, EncLen), []byte("sealed")
	resp := ResponseTranscript("orders-db", nonce, sig, recipient, enc, sealed, id)
	for name, other := range map[string][]byte{
		"profile":   ResponseTranscript("orders-dc", nonce, sig, recipient, enc, sealed, id),
		"nonce":     ResponseTranscript("orders-db", bytes.Repeat([]byte{8}, NonceLen), sig, recipient, enc, sealed, id),
		"signature": ResponseTranscript("orders-db", nonce, bytes.Repeat([]byte{3}, SignatureLen), recipient, enc, sealed, id),
		"recipient": ResponseTranscript("orders-db", nonce, sig, bytes.Repeat([]byte{5}, PublicKeyLen), enc, sealed, id),
		"enc":       ResponseTranscript("orders-db", nonce, sig, recipient, bytes.Repeat([]byte{9}, EncLen), sealed, id),
		"sealed":    ResponseTranscript("orders-db", nonce, sig, recipient, enc, []byte("sealee"), id),
		"identity":  ResponseTranscript("orders-db", nonce, sig, recipient, enc, sealed, id2),
	} {
		if bytes.Equal(resp, other) {
			t.Errorf("the response transcript does not bind the %s", name)
		}
	}
	if bytes.Equal(base[:20], resp[:20]) {
		t.Fatal("a request and a response transcript open alike")
	}
	// Field boundaries are in the encoding: moving a byte from one field to the next changes the digest.
	if Digest([]byte("ab"), []byte("c")) == Digest([]byte("a"), []byte("bc")) {
		t.Fatal("the digest does not length-prefix its fields")
	}
}

func TestTheFingerprint(t *testing.T) {
	pub := ed25519.PublicKey(bytes.Repeat([]byte{0x11}, IdentityKeyLen))
	fp := Fingerprint(pub)
	want := sha256.Sum256(append(append([]byte{0, 0, 0, byte(len(LabelIdentity))}, LabelIdentity...),
		append([]byte{0, 0, 0, IdentityKeyLen}, pub...)...))
	if fp != FingerprintPrefix+hex.EncodeToString(want[:]) || !ValidFingerprint(fp) {
		t.Fatalf("fingerprint %s", fp)
	}
	if !MatchesFingerprint(pub, fp) || MatchesFingerprint(pub, strings.ToUpper(fp)) {
		t.Fatal("MatchesFingerprint")
	}
	for _, bad := range []string{"", fp[:len(fp)-1], strings.ToUpper(fp), "sha512:" + fp[7:], fp[:len(fp)-1] + "g"} {
		if ValidFingerprint(bad) {
			t.Errorf("%q is valid", bad)
		}
	}
}

func TestSignaturesAndWeakKeys(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transcript")
	sig := SignRequest(priv, msg)
	if err := VerifyRequest(pub, msg, sig); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(VerifyRequest(pub, []byte("other"), sig), ErrAuth) || !errors.Is(VerifyResponse(pub, msg, sig[:63]), ErrAuth) {
		t.Fatal("a wrong signature verified")
	}
	// The identity point verifies R = B, S = 1 over every message under a cofactorless check: refused as a key.
	identity := append([]byte{1}, make([]byte, 31)...)
	forged := append(append([]byte(nil), basePoint()...), append([]byte{1}, make([]byte, 31)...)...)
	if ed25519.Verify(identity, msg, forged) && !errors.Is(VerifyResponse(identity, msg, forged), ErrAuth) {
		t.Fatal("a forgery under the identity point verified")
	}
	for name, k := range map[string][]byte{"identity": identity, "zero": make([]byte, 32), "short": pub[:31]} {
		if CheckPublicKey(k) == nil {
			t.Errorf("%s key accepted", name)
		}
	}

	privPEM, pubPEM, err := MarshalKeyPair(priv)
	if err != nil {
		t.Fatal(err)
	}
	gotPriv, err := ParsePrivateKey(privPEM)
	if err != nil || !gotPriv.Equal(priv) {
		t.Fatalf("private key round trip: %v", err)
	}
	gotPub, err := ParsePublicKey(pubPEM)
	if err != nil || !gotPub.Equal(pub) {
		t.Fatalf("public key round trip: %v", err)
	}
	if _, err := ParsePublicKey(append(pubPEM, pubPEM...)); err == nil {
		t.Fatal("two PEM blocks parsed")
	}
	if _, err := ParsePrivateKey(pubPEM); err == nil {
		t.Fatal("a public key parsed as a private key")
	}
}

// basePoint is the Ed25519 base point's encoding.
func basePoint() []byte {
	b, _ := hex.DecodeString("5866666666666666666666666666666666666666666666666666666666666666")
	return b
}

func TestTheSealOpensOnlyUnderItsInfo(t *testing.T) {
	sk, err := NewOneTimeKey()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParseRecipientKey(sk.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	enc, ct, err := Seal(pk, CredentialInfo("orders-db"), []byte("record"))
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != EncLen {
		t.Fatalf("enc is %d bytes", len(enc))
	}
	if pt, err := Open(sk, CredentialInfo("orders-db"), enc, ct); err != nil || string(pt) != "record" {
		t.Fatalf("open: %q %v", pt, err)
	}
	other, _ := NewOneTimeKey()
	for name, open := range map[string]func() ([]byte, error){
		"another profile": func() ([]byte, error) { return Open(sk, CredentialInfo("orders-dc"), enc, ct) },
		"another key":     func() ([]byte, error) { return Open(other, CredentialInfo("orders-db"), enc, ct) },
		"a modified ct": func() ([]byte, error) {
			return Open(sk, CredentialInfo("orders-db"), enc, append(append([]byte(nil), ct[:len(ct)-1]...), ct[len(ct)-1]^1))
		},
		"a short enc": func() ([]byte, error) { return Open(sk, CredentialInfo("orders-db"), enc[:64], ct) },
	} {
		if _, err := open(); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseRecipientKey(make([]byte, PublicKeyLen)); err == nil {
		t.Fatal("a zero point parsed")
	}
	info := CredentialInfo("p")
	if !bytes.Equal(info, append([]byte(LabelCredential+"|p"), 0, 0, 0, 4, 0, 0, 0, byte(TranscriptVersion))) {
		t.Fatalf("info %q", info)
	}
}

func TestARecordRoundTripsAndHidesItsLength(t *testing.T) {
	at := time.UnixMilli(1764288000000).UTC()
	prev := &CredentialVersion{Version: "db.000000000001", Username: "orders_app_a", Value: []byte("old-secret"),
		ActiveFrom: at.Add(-time.Hour), ReadableUntil: at.Add(24 * time.Hour)}
	in := Credential{
		Current: CredentialVersion{Version: "db.000000000002", Username: "orders_app_b", Value: []byte("new-secret-value"),
			ActiveFrom: at},
		Previous: prev,
	}
	b, err := MarshalRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != RecordBlock {
		t.Fatalf("a short record is %d bytes; want one block of %d", len(b), RecordBlock)
	}
	out, err := ParseRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Current.Version != in.Current.Version || out.Current.Username != in.Current.Username ||
		!bytes.Equal(out.Current.Value, in.Current.Value) || !out.Current.ActiveFrom.Equal(at) ||
		!out.Current.ReadableUntil.IsZero() {
		t.Fatalf("current: %+v", out.Current)
	}
	if out.Previous == nil || !bytes.Equal(out.Previous.Value, prev.Value) || !out.Previous.ReadableUntil.Equal(prev.ReadableUntil) {
		t.Fatalf("previous: %+v", out.Previous)
	}
	// Parsing copies: zeroing the opened plaintext leaves the values.
	clear(b)
	if string(out.Current.Value) != "new-secret-value" {
		t.Fatal("the parsed value aliases the record")
	}
	out.Zero()
	if string(out.Current.Value) == "new-secret-value" || string(out.Previous.Value) == "old-secret" {
		t.Fatal("Zero left a value")
	}

	// Every field at its bound: the record is a multiple of the block and within MaxRecordLen.
	full := CredentialVersion{Version: strings.Repeat("v", MaxVersionLen), Username: strings.Repeat("u", MaxUsernameLen),
		Value: bytes.Repeat([]byte("x"), MaxValueLen)}
	lb, err := MarshalRecord(Credential{Current: full, Previous: &full})
	if err != nil || len(lb)%RecordBlock != 0 || len(lb) != MaxRecordLen {
		t.Fatalf("the longest record: %d bytes (MaxRecordLen %d), %v", len(lb), MaxRecordLen, err)
	}
	if _, err := ParseRecord(lb); err != nil {
		t.Fatal(err)
	}
}

func TestARecordOfAnotherShapeIsRefused(t *testing.T) {
	good, err := MarshalRecord(Credential{Current: CredentialVersion{Version: "v", Value: []byte("s")}})
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	for name, b := range map[string][]byte{
		"empty":            nil,
		"not whole blocks": good[:len(good)-1],
		"too long":         make([]byte, MaxRecordLen+RecordBlock),
		"unknown version":  mutate(func(b []byte) []byte { b[0] = 9; return b }),
		"zero versions":    mutate(func(b []byte) []byte { b[1] = 0; return b }),
		"three versions":   mutate(func(b []byte) []byte { b[1] = 3; return b }),
		"dirty padding":    mutate(func(b []byte) []byte { b[len(b)-1] = 1; return b }),
		"length past end":  mutate(func(b []byte) []byte { b[2], b[3], b[4], b[5] = 0xFF, 0xFF, 0xFF, 0xFF; return b }),
		"empty value":      mutate(func(b []byte) []byte { b[2+4+1+4+3] = 0; return b }),
	} {
		if _, err := ParseRecord(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	for name, c := range map[string]Credential{
		"no version id":  {Current: CredentialVersion{Value: []byte("s")}},
		"no value":       {Current: CredentialVersion{Version: "v"}},
		"value too long": {Current: CredentialVersion{Version: "v", Value: make([]byte, MaxValueLen+1)}},
		"user too long":  {Current: CredentialVersion{Version: "v", Username: strings.Repeat("u", MaxUsernameLen+1), Value: []byte("s")}},
		"bad previous":   {Current: CredentialVersion{Version: "v", Value: []byte("s")}, Previous: &CredentialVersion{Version: "p"}},
	} {
		if _, err := MarshalRecord(c); err == nil {
			t.Errorf("%s: marshalled", name)
		}
	}
}

func TestTheReasons(t *testing.T) {
	for _, r := range Reasons() {
		if !r.Retryable() || r.Code() == 0 || r.RetryDelay() <= 0 || !strings.HasPrefix(string(r), "CREDON_") {
			t.Errorf("%s: code %d, retryable %v, delay %v", r, r.Code(), r.Retryable(), r.RetryDelay())
		}
	}
	if Reason("CREDON_OTHER").Retryable() {
		t.Fatal("an unknown reason is retryable")
	}
}
