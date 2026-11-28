package wire

// hpke.go — the seal of a credential record to the client's one-time key: HPKE (RFC 9180) base mode,
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, from the standard library (crypto/hpke).

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
)

const (
	// PublicKeyLen is the length of a serialized one-time public key: an uncompressed P-256 point.
	PublicKeyLen = 65
	// EncLen is the length of an encapsulated key.
	EncLen = 65
)

// ErrOpen is what Open answers for any payload it cannot open: a wrong key, a wrong info string, a modified enc or
// ciphertext. It names no cause, on purpose.
var ErrOpen = errors.New("credon: the sealed credential could not be opened")

// KEM is the suite's KEM.
func KEM() hpke.KEM { return hpke.DHKEM(ecdh.P256()) }

// KDF is the suite's KDF.
func KDF() hpke.KDF { return hpke.HKDFSHA256() }

// AEAD is the suite's AEAD.
func AEAD() hpke.AEAD { return hpke.AES256GCM() }

// CredentialInfo is the HPKE info string a credential record of profile is sealed under:
//
//	"credon/v1|credential|<profile>" lp(TranscriptVersion: 4 bytes)
//
// No profile name holds a 0x00 byte (ValidProfile), so the context string ends where the version's length begins:
// one info string names one profile under one transcript version, and a record sealed for one profile does not open
// as another's.
func CredentialInfo(profile string) []byte {
	b := make([]byte, 0, len(LabelCredential)+1+len(profile)+8)
	b = append(append(append(b, LabelCredential...), '|'), profile...)
	return transcript(b).addUint32(TranscriptVersion)
}

// NewOneTimeKey generates the key pair a client sends the public half of with a request. It is for one request: make
// a new one for the next.
func NewOneTimeKey() (hpke.PrivateKey, error) { return KEM().GenerateKey() }

// ParseRecipientKey reads a serialized one-time public key.
func ParseRecipientKey(b []byte) (hpke.PublicKey, error) {
	if len(b) != PublicKeyLen {
		return nil, fmt.Errorf("credon: a recipient public key is %d bytes, not %d", PublicKeyLen, len(b))
	}
	pk, err := KEM().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("credon: not a P-256 public key: %w", err)
	}
	return pk, nil
}

// Seal seals plaintext to pk under info and returns the encapsulated key and the ciphertext.
func Seal(pk hpke.PublicKey, info, plaintext []byte) (enc, ciphertext []byte, err error) {
	if pk == nil || pk.KEM().ID() != KEM().ID() {
		return nil, nil, errors.New("credon: the public key is not of the suite's KEM")
	}
	enc, sender, err := hpke.NewSender(pk, KDF(), AEAD(), info)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err = sender.Seal(nil, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return enc, ciphertext, nil
}

// Open opens a payload sealed to sk under info. Any failure is ErrOpen.
func Open(sk hpke.PrivateKey, info, enc, ciphertext []byte) ([]byte, error) {
	if sk == nil || sk.KEM().ID() != KEM().ID() || len(enc) != EncLen {
		return nil, ErrOpen
	}
	recipient, err := hpke.NewRecipient(enc, sk, KDF(), AEAD(), info)
	if err != nil {
		return nil, ErrOpen
	}
	plaintext, err := recipient.Open(nil, ciphertext)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}
