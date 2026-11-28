package wire

// record.go — the credential record: what a GetCredential answer seals to the caller's one-time key (CredentialInfo).
//
// A profile follows a password that a KMS rotates: the current version and, while it is still readable, the version
// it replaced, so a caller can keep a connection it opened with the old value until the target stops accepting it.
// The record carries both, each with the login it is for, and is padded to a multiple of RecordBlock bytes so the
// sealed answer does not tell the password's length.
//
//	version byte (1)
//	count byte (1 or 2: the current version, then the previous one)
//	per version:
//	    lp(version id)  lp(username)  lp(value)
//	    activeFrom    8 bytes, big-endian, Unix milliseconds: the instant the version became the current one
//	    readableUntil 8 bytes, big-endian, Unix milliseconds: until when it is served as the previous one (0: no end
//	                  is known — the current version, or a previous one the KMS has not ended)
//	zero bytes up to the next multiple of RecordBlock
//
// ParseRecord refuses any other layout: an unknown version byte, a count other than 1 or 2, a field over its bound,
// trailing bytes that are not zero padding, or a length that is not a multiple of the block.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	// recordVersion is the layout's version byte.
	recordVersion byte = 1
	// RecordBlock is the padding block: a record's length is a multiple of it.
	RecordBlock = 512
	// MaxValueLen bounds a credential's value.
	MaxValueLen = 4096
	// MaxUsernameLen bounds the login a credential is for.
	MaxUsernameLen = 256
	// MaxVersionLen bounds a credential version's id.
	MaxVersionLen = 64
	// versionOverhead is a version's encoding beyond its three fields: their lengths and the two instants.
	versionOverhead = 4 + 4 + 4 + 8 + 8
	// MaxRecordLen bounds a record: two versions with every field at its bound, padded.
	MaxRecordLen = (2 + 2*(versionOverhead+MaxVersionLen+MaxUsernameLen+MaxValueLen) + RecordBlock - 1) /
		RecordBlock * RecordBlock
	// MaxSealedLen bounds a sealed record: the record and the AEAD's tag.
	MaxSealedLen = MaxRecordLen + 16
)

// CredentialVersion is one version of a credential.
type CredentialVersion struct {
	// Version is the version's id in the profile (not secret).
	Version string
	// Username is the login the value is for; empty when the KMS records none.
	Username string
	// Value is the secret. Its holder zeroes it when done (Zero).
	Value []byte
	// ActiveFrom is when the version became the current one.
	ActiveFrom time.Time
	// ReadableUntil is, for the previous version, until when it is served; zero when no end is known.
	ReadableUntil time.Time
}

// Zero overwrites the value.
func (v *CredentialVersion) Zero() {
	if v == nil {
		return
	}
	clear(v.Value)
}

// Credential is a profile's credential: the current version and, during a rotation's overlap, the previous one.
type Credential struct {
	Current  CredentialVersion
	Previous *CredentialVersion
}

// Zero overwrites every value c holds.
func (c *Credential) Zero() {
	if c == nil {
		return
	}
	c.Current.Zero()
	c.Previous.Zero()
}

func (v CredentialVersion) check(which string) error {
	switch {
	case v.Version == "" || len(v.Version) > MaxVersionLen:
		return fmt.Errorf("credon: the %s credential's version id is 1 to %d bytes", which, MaxVersionLen)
	case len(v.Username) > MaxUsernameLen:
		return fmt.Errorf("credon: the %s credential's username is at most %d bytes", which, MaxUsernameLen)
	case len(v.Value) == 0 || len(v.Value) > MaxValueLen:
		return fmt.Errorf("credon: the %s credential's value is 1 to %d bytes", which, MaxValueLen)
	}
	return nil
}

// MarshalRecord encodes c, padded. The caller zeroes the result once it is sealed.
func MarshalRecord(c Credential) ([]byte, error) {
	if err := c.Current.check("current"); err != nil {
		return nil, err
	}
	versions := []CredentialVersion{c.Current}
	if c.Previous != nil {
		if err := c.Previous.check("previous"); err != nil {
			return nil, err
		}
		versions = append(versions, *c.Previous)
	}
	size := 2
	for _, v := range versions {
		size += versionOverhead + len(v.Version) + len(v.Username) + len(v.Value)
	}
	padded := (size + RecordBlock - 1) / RecordBlock * RecordBlock
	out := make([]byte, 0, padded)
	out = append(out, recordVersion, byte(len(versions)))
	for _, v := range versions {
		out = appendLP(out, []byte(v.Version))
		out = appendLP(out, []byte(v.Username))
		out = appendLP(out, v.Value)
		out = binary.BigEndian.AppendUint64(out, unixMilli(v.ActiveFrom))
		out = binary.BigEndian.AppendUint64(out, unixMilli(v.ReadableUntil))
	}
	return out[:padded], nil
}

// ParseRecord decodes a record MarshalRecord made. The values are copied out of b, so the caller may zero b at once.
func ParseRecord(b []byte) (Credential, error) {
	if len(b) == 0 || len(b)%RecordBlock != 0 || len(b) > MaxRecordLen {
		return Credential{}, errors.New("credon: a credential record is a whole number of blocks, at most " +
			"MaxRecordLen bytes")
	}
	if b[0] != recordVersion {
		return Credential{}, fmt.Errorf("credon: credential record version %d is not one this client reads", b[0])
	}
	count := int(b[1])
	if count != 1 && count != 2 {
		return Credential{}, fmt.Errorf("credon: a credential record holds 1 or 2 versions, not %d", count)
	}
	rest := b[2:]
	versions := make([]CredentialVersion, 0, count)
	for range count {
		var f [3][]byte
		var err error
		for i, bound := range []int{MaxVersionLen, MaxUsernameLen, MaxValueLen} {
			if f[i], rest, err = takeLP(rest, bound); err != nil {
				zeroAll(versions)
				return Credential{}, err
			}
		}
		if len(rest) < 16 {
			zeroAll(versions)
			return Credential{}, errors.New("credon: a credential record ends inside a version")
		}
		v := CredentialVersion{Version: string(f[0]), Username: string(f[1]), Value: append([]byte(nil), f[2]...),
			ActiveFrom:    fromUnixMilli(binary.BigEndian.Uint64(rest[:8])),
			ReadableUntil: fromUnixMilli(binary.BigEndian.Uint64(rest[8:16]))}
		rest = rest[16:]
		versions = append(versions, v)
		if err := v.check("received"); err != nil {
			zeroAll(versions)
			return Credential{}, err
		}
	}
	for _, c := range rest {
		if c != 0 {
			zeroAll(versions)
			return Credential{}, errors.New("credon: a credential record's padding is not zero")
		}
	}
	c := Credential{Current: versions[0]}
	if count == 2 {
		c.Previous = &versions[1]
	}
	return c, nil
}

func zeroAll(vs []CredentialVersion) {
	for i := range vs {
		vs[i].Zero()
	}
}

func appendLP(out, b []byte) []byte {
	out = binary.BigEndian.AppendUint32(out, uint32(len(b))) //nolint:gosec // bounded by the field limits
	return append(out, b...)
}

func takeLP(b []byte, bound int) (field, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("credon: a credential record ends inside a length")
	}
	n := binary.BigEndian.Uint32(b[:4])
	if int64(n) > int64(bound) || int64(n) > int64(len(b)-4) {
		return nil, nil, errors.New("credon: a credential record field is longer than its bound or the record")
	}
	return b[4 : 4+n], b[4+n:], nil
}

func unixMilli(t time.Time) uint64 {
	if t.IsZero() || t.UnixMilli() < 0 {
		return 0
	}
	return uint64(t.UnixMilli())
}

func fromUnixMilli(ms uint64) time.Time {
	if ms == 0 || ms > 1<<62 {
		return time.Time{}
	}
	return time.UnixMilli(int64(ms)).UTC() //nolint:gosec // bounded above
}
