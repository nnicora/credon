// Package wire is credon's protocol, credon/v1: what a GetCredential request signs, what its answer is sealed under
// and signed over, the credential record the answer carries, and the identity fingerprint a client pins. credon's
// server and every client implement it; an application uses the client package (github.com/nnicora/credon) and never
// this one.
//
// # Encodings
//
// Every transcript, digest and info string is built from length-prefixed fields: lp(x) is x's length as 4 bytes,
// big-endian, followed by x. No two different field lists encode the same, so nothing signed or hashed as one thing is
// ever taken for another, and every label names what it opens:
//
//	credon/v1|request     a request transcript (RequestTranscript), signed by the caller's request key
//	credon/v1|response    a response transcript (ResponseTranscript), signed by credon's identity key
//	credon/v1|digest      a digest of payload fields (Digest)
//	credon/v1|credential  the HPKE info string a credential record is sealed under (CredentialInfo)
//	credon/v1|identity    an identity fingerprint (Fingerprint)
//
// The transcript version (TranscriptVersion) follows the label in each transcript and info string. It is not
// negotiated and travels in no message: a change of layout is a new version, and nothing of one version verifies or
// opens under another.
//
// # Keys
//
// A caller signs with an Ed25519 request key (RFC 8032, pure). credon signs every answer with its deployment's Ed25519
// identity key, which a client pins by fingerprint. The credential record is sealed with HPKE (RFC 9180,
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM) to a P-256 key the client makes for that one request
// (NewOneTimeKey). Every Ed25519 public key is checked before use (CheckPublicKey): a small-order key verifies
// signatures nobody made.
package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"filippo.io/edwards25519"
)

// Protocol is the protocol's name, the namespace of every label.
const Protocol = "credon/v1"

// TranscriptVersion is the layout version every transcript and info string binds.
const TranscriptVersion uint32 = 1

// The labels (the package doc's table).
const (
	LabelRequest    = Protocol + "|request"
	LabelResponse   = Protocol + "|response"
	LabelDigest     = Protocol + "|digest"
	LabelCredential = Protocol + "|credential"
	LabelIdentity   = Protocol + "|identity"
)

// OpGetCredential is the operation a GetCredential request and its answer are signed under.
const OpGetCredential = "get-credential"

// Lengths on the wire.
const (
	// NonceLen is the length of a request's request_nonce: 128 random bits, new for every request.
	NonceLen = 16
	// SignatureLen is the length of every Ed25519 signature.
	SignatureLen = ed25519.SignatureSize
	// IdentityKeyLen is the length of an Ed25519 public key: a request key, the identity key.
	IdentityKeyLen = ed25519.PublicKeySize
	// MaxProfileLen bounds a profile name.
	MaxProfileLen = 64
)

// FingerprintPrefix opens every fingerprint.
const FingerprintPrefix = "sha256:"

// ErrAuth is what VerifyRequest and VerifyResponse answer for any signature that does not verify. It names no cause,
// on purpose.
var ErrAuth = errors.New("credon: the signature does not verify")

// ValidProfile reports whether name is a profile name: 1 to MaxProfileLen bytes of a-z, 0-9, ".", "_" and "-",
// starting with a letter or a digit. No profile name holds "|" or a 0x00 byte, so the info string's context ends where
// the version's length begins (CredentialInfo).
func ValidProfile(name string) bool {
	if name == "" || len(name) > MaxProfileLen {
		return false
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// transcript is a length-prefixed encoding (the package doc's lp).
type transcript []byte

func (t transcript) add(b []byte) transcript {
	t = binary.BigEndian.AppendUint32(t, uint32(len(b))) //nolint:gosec // every field is bounded far below 4 GiB
	return append(t, b...)
}

func (t transcript) addString(s string) transcript { return t.add([]byte(s)) }

// addUint32 adds v as a field: lp of its 4 bytes, big-endian.
func (t transcript) addUint32(v uint32) transcript {
	return t.add(binary.BigEndian.AppendUint32(nil, v))
}

// addUint64 adds v as a field: lp of its 8 bytes, big-endian.
func (t transcript) addUint64(v uint64) transcript {
	return t.add(binary.BigEndian.AppendUint64(nil, v))
}

// Digest is the SHA-256 of lp(LabelDigest) and lp of each field: what a transcript commits to a payload with.
func Digest(fields ...[]byte) [sha256.Size]byte {
	t := transcript(nil).addString(LabelDigest)
	for _, f := range fields {
		t = t.add(f)
	}
	return sha256.Sum256(t)
}

// RequestTranscript is what a caller's request key signs, for a GetCredential of profile made at timestampMS
// (milliseconds since the Unix epoch) with nonce, asking for the record to be sealed to recipient (the one-time
// public key, as sent):
//
//	lp(LabelRequest) lp(TranscriptVersion) lp(profile) lp(OpGetCredential) lp(timestampMS: 8 bytes) lp(nonce)
//	lp(Digest(recipient))
//
// The signature binds the recipient key, so no party that relays the request can have the answer sealed to a key of
// its own.
func RequestTranscript(profile string, timestampMS int64, nonce, recipient []byte) []byte {
	d := Digest(recipient)
	return transcript(nil).addString(LabelRequest).addUint32(TranscriptVersion).addString(profile).
		addString(OpGetCredential).addUint64(uint64(timestampMS)).add(nonce).add(d[:]) //nolint:gosec // reinterpreted, not converted
}

// ResponseTranscript is what credon's identity key signs, for its answer to a request of profile with nonce and the
// request signature requestSignature, sealed to recipient as enc and sealed:
//
//	lp(LabelResponse) lp(TranscriptVersion) lp(profile) lp(OpGetCredential) lp(nonce)
//	lp(SHA-256(requestSignature)) lp(Digest(recipient, enc, sealed)) lp(Fingerprint(identity))
//
// The request's nonce and signature tie the answer to the one request it answers; the identity's fingerprint ties it
// to the key that signs it.
func ResponseTranscript(profile string, nonce, requestSignature, recipient, enc, sealed []byte,
	identity ed25519.PublicKey,
) []byte {
	sig := sha256.Sum256(requestSignature)
	d := Digest(recipient, enc, sealed)
	return transcript(nil).addString(LabelResponse).addUint32(TranscriptVersion).addString(profile).
		addString(OpGetCredential).add(nonce).add(sig[:]).add(d[:]).addString(Fingerprint(identity))
}

// Fingerprint is the string a client pins credon's identity by: FingerprintPrefix and the lower-case hex SHA-256 of
// lp(LabelIdentity) lp(identity).
func Fingerprint(identity ed25519.PublicKey) string {
	sum := sha256.Sum256(transcript(nil).addString(LabelIdentity).add(identity))
	return FingerprintPrefix + hex.EncodeToString(sum[:])
}

// ValidFingerprint reports whether s is written as Fingerprint writes one.
func ValidFingerprint(s string) bool {
	h, ok := strings.CutPrefix(s, FingerprintPrefix)
	if !ok || len(h) != 2*sha256.Size || strings.ToLower(h) != h {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

// MatchesFingerprint reports whether identity is the one fp names, in constant time.
func MatchesFingerprint(identity ed25519.PublicKey, fp string) bool {
	return subtle.ConstantTimeCompare([]byte(Fingerprint(identity)), []byte(fp)) == 1
}

// NewNonce is a request nonce: NonceLen random bytes.
func NewNonce() []byte {
	b := make([]byte, NonceLen)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return b
}

// TimestampMS is t as a request's timestamp_ms.
func TimestampMS(t time.Time) int64 { return t.UnixMilli() }

// SignRequest signs a request transcript with the caller's request key.
func SignRequest(key ed25519.PrivateKey, transcript []byte) []byte {
	return ed25519.Sign(key, transcript)
}

// VerifyRequest checks a request signature. Any failure is ErrAuth.
func VerifyRequest(pub ed25519.PublicKey, transcript, signature []byte) error {
	return verify(pub, transcript, signature)
}

// SignResponse signs a response transcript with credon's identity key.
func SignResponse(key ed25519.PrivateKey, transcript []byte) []byte {
	return ed25519.Sign(key, transcript)
}

// VerifyResponse checks a response signature. Any failure is ErrAuth.
func VerifyResponse(pub ed25519.PublicKey, transcript, signature []byte) error {
	return verify(pub, transcript, signature)
}

func verify(pub ed25519.PublicKey, msg, sig []byte) error {
	if CheckPublicKey(pub) != nil || len(sig) != SignatureLen || !ed25519.Verify(pub, msg, sig) {
		return ErrAuth
	}
	return nil
}

// ErrWeakKey is CheckPublicKey's refusal.
var ErrWeakKey = errors.New("credon: not a usable Ed25519 public key: its 32 bytes are not the canonical encoding " +
	"of a point, or the point is of small order (such a key verifies signatures nobody made)")

// CheckPublicKey refuses an Ed25519 public key that verifies forgeries. ed25519.Verify is cofactorless and accepts a
// small-order public key: with the identity point (01 00…00) the signature R = B, S = 1 verifies over every message.
// So a key must decode to a point, re-encode to the same 32 bytes (one encoding per key), and [8]A must not be the
// identity. Every key ed25519.GenerateKey makes passes.
func CheckPublicKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrWeakKey
	}
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil || subtle.ConstantTimeCompare(p.Bytes(), pub) != 1 {
		return ErrWeakKey
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ErrWeakKey
	}
	return nil
}

// ParsePublicKey reads an Ed25519 public key — a request key, an identity key — from one PEM "PUBLIC KEY" block
// (PKIX) and nothing else, and checks it (CheckPublicKey).
func ParsePublicKey(pemBytes []byte) (ed25519.PublicKey, error) {
	der, err := onePEM(pemBytes, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("credon: public key: %w", err)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("credon: the key is an Ed25519 key, not %T", k)
	}
	if err := CheckPublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// ParsePrivateKey reads an Ed25519 private key from one PEM "PRIVATE KEY" block (PKCS #8) and nothing else. The
// caller wipes pemBytes; the key returned is on the heap.
func ParsePrivateKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	der, err := onePEM(pemBytes, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("credon: private key: not a PKCS #8 private key")
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("credon: the key is an Ed25519 key, not %T", k)
	}
	return priv, nil
}

// MarshalKeyPair encodes an Ed25519 key pair as the key files hold it: the private key as PEM PKCS #8, the public
// key as PEM PKIX. The caller wipes privPEM.
func MarshalKeyPair(priv ed25519.PrivateKey) (privPEM, pubPEM []byte, err error) {
	p8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	defer clear(p8)
	pkix, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}), nil
}

// onePEM returns the DER of the only PEM block in b, which must be of type typ, with nothing but whitespace around it.
func onePEM(b []byte, typ string) ([]byte, error) {
	block, rest := pem.Decode(b)
	if block == nil || block.Type != typ || len(block.Headers) != 0 {
		return nil, fmt.Errorf("credon: expected one PEM %q block", typ)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("credon: expected one PEM %q block and nothing after it", typ)
	}
	return block.Bytes, nil
}
