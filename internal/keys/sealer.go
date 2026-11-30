// Package keys manages the trust domains' signing material: generation,
// envelope encryption at rest, the rotation lifecycle, X.509-SVID issuance
// and an in-memory keyring of unsealed keys.
package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const sealVersion = 1

// kekIDLen is the length of the KEK fingerprint stored with each sealed key.
const kekIDLen = 4

// Sealer encrypts private keys with AES-256-GCM under a key encryption key
// (KEK). The associated data binds each ciphertext to its tenant, kind and
// key ID, so a sealed key copied to another row fails to open.
//
// Each ciphertext records a fingerprint of the KEK that sealed it. New keys
// are sealed with the primary KEK; previous KEKs only open existing keys.
// Signing keys rotate on their own schedule, so after a KEK rotation the
// previous KEK can be removed once every key it sealed has expired.
type Sealer struct {
	primary [kekIDLen]byte
	aeads   map[[kekIDLen]byte]cipher.AEAD
}

// NewSealer returns a sealer that seals with primary and also opens keys
// sealed with any of previous. Every KEK is 32 bytes.
func NewSealer(primary []byte, previous ...[]byte) (*Sealer, error) {
	s := &Sealer{aeads: map[[kekIDLen]byte]cipher.AEAD{}}
	for i, kek := range append([][]byte{primary}, previous...) {
		if len(kek) != 32 {
			return nil, fmt.Errorf("keys: key encryption key must be 32 bytes, got %d", len(kek))
		}
		block, err := aes.NewCipher(kek)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		id := KEKID(kek)
		if _, dup := s.aeads[id]; dup {
			return nil, errors.New("keys: duplicate key encryption key")
		}
		s.aeads[id] = aead
		if i == 0 {
			s.primary = id
		}
	}
	return s, nil
}

// KEKID returns the fingerprint that identifies a KEK in sealed keys. It is
// a truncated hash, so it reveals nothing useful about the KEK.
func KEKID(kek []byte) [kekIDLen]byte {
	sum := sha256.Sum256(append([]byte("spiffebroker/kek-id/v1|"), kek...))
	return [kekIDLen]byte(sum[:kekIDLen])
}

// ParseKEK decodes a 32-byte key given as hex or (raw or padded, standard or
// URL-safe) base64.
func ParseKEK(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("keys: key encryption key must be 32 bytes, hex or base64 encoded (openssl rand -hex 32)")
}

// Seal encrypts plaintext with the primary KEK. The output is
// version || KEK ID || nonce || ciphertext.
func (s *Sealer) Seal(plaintext, aad []byte) []byte {
	aead := s.aeads[s.primary]
	header := 1 + kekIDLen
	out := make([]byte, header+aead.NonceSize(), header+aead.NonceSize()+len(plaintext)+aead.Overhead())
	out[0] = sealVersion
	copy(out[1:header], s.primary[:])
	if _, err := rand.Read(out[header:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	// The nonce is the random bytes just read into out.
	return aead.Seal(out, out[header:], plaintext, aad) //nolint:gosec // G407: the nonce comes from crypto/rand.
}

// Open decrypts the output of Seal.
func (s *Sealer) Open(sealed, aad []byte) ([]byte, error) {
	header := 1 + kekIDLen
	if len(sealed) < header || sealed[0] != sealVersion {
		return nil, errors.New("keys: malformed sealed key")
	}
	aead, ok := s.aeads[[kekIDLen]byte(sealed[1:header])]
	if !ok {
		return nil, errors.New("keys: sealed with an unknown key encryption key")
	}
	n := aead.NonceSize()
	if len(sealed) < header+n+aead.Overhead() {
		return nil, errors.New("keys: malformed sealed key")
	}
	pt, err := aead.Open(nil, sealed[header:header+n], sealed[header+n:], aad)
	if err != nil {
		return nil, errors.New("keys: sealed key does not open with this key encryption key and binding")
	}
	return pt, nil
}

// SealedWithPrimary reports whether sealed was sealed with the primary KEK.
func (s *Sealer) SealedWithPrimary(sealed []byte) bool {
	return len(sealed) > kekIDLen && [kekIDLen]byte(sealed[1:1+kekIDLen]) == s.primary
}
