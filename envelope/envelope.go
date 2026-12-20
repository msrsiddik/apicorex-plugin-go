// Package envelope seals secrets a service keeps in its own database.
//
// Each value gets its own random data key. The value is sealed under the data
// key, and the data key is sealed ("wrapped") under a master key that never
// enters the database: it comes from the service's secret settings, which
// Core keeps sealed in its own store, or from the environment. A copy of the
// database alone opens nothing.
//
// Rotation is re-wrapping. Set the new master key, keep the old one in the
// previous-keys setting, and run Rewrap over the stored values: only the
// small wrapped data key changes, the sealed value is left as it is. When
// nothing is left under the old key, drop it.
//
// Every value is sealed for a context — the table, the tenant, the row, the
// field — passed as associated data to both layers. A sealed value copied to
// another row, or another tenant's row, does not open there.
//
// The stored form is text:
//
//	env1.<key id>.<wrapped data key>.<sealed value>
//
// key id is 8 hex characters naming the master key; the two parts after it
// are unpadded base64url of nonce || ciphertext, AES-256-GCM both.
package envelope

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

// Prefix starts every sealed value. IsSealed looks for it.
const Prefix = "env1."

const (
	keySize  = 32
	labelDEK = "apicorex-envelope/v1|dek|"
	labelVal = "apicorex-envelope/v1|value|"
)

var (
	// ErrNoKey is a Seal or Open on a nil Keyring: no master key is set.
	ErrNoKey = errors.New("envelope: no master key is set")
	// ErrUnknownKey is a value sealed under a master key this Keyring does not
	// hold — a key dropped too early, or a value from another deployment.
	ErrUnknownKey = errors.New("envelope: sealed under a master key that is not set")
	// ErrOpen is a value that does not open: altered, or sealed for another
	// context.
	ErrOpen = errors.New("envelope: the value does not open (altered, or sealed for another place)")
	// ErrFormat is text that is not a sealed value.
	ErrFormat = errors.New("envelope: not a sealed value")
)

type masterKey struct {
	id   string
	aead cipher.AEAD
}

// Keyring is the current master key, which seals, and earlier ones kept only
// to open and re-wrap what they sealed. A nil *Keyring is valid and seals
// nothing: every call says ErrNoKey.
type Keyring struct {
	current masterKey
	byID    map[string]masterKey
}

// New builds a Keyring from 32-byte keys. previous may repeat current; that is
// ignored.
func New(current []byte, previous ...[]byte) (*Keyring, error) {
	cur, err := newMaster(current)
	if err != nil {
		return nil, err
	}
	k := &Keyring{current: cur, byID: map[string]masterKey{cur.id: cur}}
	for i, p := range previous {
		m, err := newMaster(p)
		if err != nil {
			return nil, fmt.Errorf("previous key %d: %w", i+1, err)
		}
		if _, dup := k.byID[m.id]; !dup {
			k.byID[m.id] = m
		}
	}
	return k, nil
}

// FromSettings builds a Keyring from setting text: current is one key,
// previous a comma-separated list. An empty current with no previous is no
// Keyring (nil, nil) — the caller decides whether that may start. Anything
// malformed is an error, so a typo stops the service rather than sealing
// under a key nobody meant.
func FromSettings(current, previous string) (*Keyring, error) {
	current = strings.TrimSpace(current)
	var prev [][]byte
	for _, p := range strings.Split(previous, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		b, err := ParseKey(p)
		if err != nil {
			return nil, fmt.Errorf("previous master key: %w", err)
		}
		prev = append(prev, b)
	}
	if current == "" {
		if len(prev) > 0 {
			return nil, errors.New("envelope: previous master keys are set but the current one is not")
		}
		return nil, nil
	}
	cur, err := ParseKey(current)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	return New(cur, prev...)
}

// ParseKey reads a master key written as base64 (standard or URL, padded or
// not) or as 64 hex characters. It must be 32 bytes.
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) == 2*keySize {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != keySize {
				return nil, fmt.Errorf("envelope: a master key is 32 bytes, this one is %d", len(b))
			}
			return b, nil
		}
	}
	return nil, errors.New("envelope: a master key is 32 bytes in base64 or hex")
}

// GenerateKey returns a fresh master key in base64, for setting up.
func GenerateKey() (string, error) {
	b := make([]byte, keySize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func newMaster(key []byte) (masterKey, error) {
	if len(key) != keySize {
		return masterKey{}, fmt.Errorf("envelope: a master key is 32 bytes, this one is %d", len(key))
	}
	aead, err := newAEAD(key)
	if err != nil {
		return masterKey{}, err
	}
	sum := sha256.Sum256(append([]byte("apicorex-envelope/key-id|"), key...))
	return masterKey{id: hex.EncodeToString(sum[:4]), aead: aead}, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// KeyID names the current master key, for logs and the console.
func (k *Keyring) KeyID() string {
	if k == nil {
		return ""
	}
	return k.current.id
}

// IsSealed says whether text looks like a sealed value (it may still not
// open). Stored values written before sealing began do not.
func IsSealed(text string) bool { return strings.HasPrefix(text, Prefix) }

// Seal seals plain for context under a fresh data key wrapped by the current
// master key.
func (k *Keyring) Seal(plain []byte, context string) (string, error) {
	if k == nil {
		return "", ErrNoKey
	}
	dek := make([]byte, keySize)
	if _, err := rand.Read(dek); err != nil {
		return "", err
	}
	wrapped, err := sealWith(k.current.aead, dek, labelDEK+context)
	if err != nil {
		return "", err
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return "", err
	}
	body, err := sealWith(aead, plain, labelVal+context)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	return Prefix + k.current.id + "." + enc.EncodeToString(wrapped) + "." + enc.EncodeToString(body), nil
}

// Open opens a value sealed for context, under the current or a previous
// master key.
func (k *Keyring) Open(sealed, context string) ([]byte, error) {
	if k == nil {
		return nil, ErrNoKey
	}
	id, wrapped, body, err := parse(sealed)
	if err != nil {
		return nil, err
	}
	m, ok := k.byID[id]
	if !ok {
		return nil, ErrUnknownKey
	}
	dek, err := m.aead.Open(nil, wrapped[:m.aead.NonceSize()], wrapped[m.aead.NonceSize():], []byte(labelDEK+context))
	if err != nil || len(dek) != keySize {
		return nil, ErrOpen
	}
	aead, err := newAEAD(dek)
	if err != nil {
		return nil, ErrOpen
	}
	if len(body) < aead.NonceSize() {
		return nil, ErrFormat
	}
	plain, err := aead.Open(nil, body[:aead.NonceSize()], body[aead.NonceSize():], []byte(labelVal+context))
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// IsCurrent says whether sealed is under the current master key — false for
// one Rewrap would change, and for anything not sealed at all.
func (k *Keyring) IsCurrent(sealed string) bool {
	if k == nil {
		return false
	}
	id, _, _, err := parse(sealed)
	return err == nil && id == k.current.id
}

// Rewrap moves a value sealed under a previous master key to the current one.
// Only the wrapped data key changes. changed is false, and sealed comes back
// as it was, when it is already current. The value is checked to open first,
// so a value altered or sealed for another context is an error, not carried
// forward.
func (k *Keyring) Rewrap(sealed, context string) (out string, changed bool, err error) {
	if k == nil {
		return "", false, ErrNoKey
	}
	if k.IsCurrent(sealed) {
		if _, err := k.Open(sealed, context); err != nil {
			return "", false, err
		}
		return sealed, false, nil
	}
	id, wrapped, body, err := parse(sealed)
	if err != nil {
		return "", false, err
	}
	m, ok := k.byID[id]
	if !ok {
		return "", false, ErrUnknownKey
	}
	n := m.aead.NonceSize()
	dek, err := m.aead.Open(nil, wrapped[:n], wrapped[n:], []byte(labelDEK+context))
	if err != nil {
		return "", false, ErrOpen
	}
	aead, err := newAEAD(dek)
	if err != nil || len(body) < aead.NonceSize() {
		return "", false, ErrOpen
	}
	if _, err := aead.Open(nil, body[:aead.NonceSize()], body[aead.NonceSize():], []byte(labelVal+context)); err != nil {
		return "", false, ErrOpen
	}
	rewrapped, err := sealWith(k.current.aead, dek, labelDEK+context)
	if err != nil {
		return "", false, err
	}
	enc := base64.RawURLEncoding
	return Prefix + k.current.id + "." + enc.EncodeToString(rewrapped) + "." + enc.EncodeToString(body), true, nil
}

func sealWith(aead cipher.AEAD, plain []byte, ad string) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, []byte(ad)), nil
}

// parse splits a sealed value. The wrapped key part is always nonce (12) +
// key (32) + tag (16).
func parse(sealed string) (id string, wrapped, body []byte, err error) {
	if !IsSealed(sealed) {
		return "", nil, nil, ErrFormat
	}
	parts := strings.Split(sealed[len(Prefix):], ".")
	if len(parts) != 3 || len(parts[0]) != 8 {
		return "", nil, nil, ErrFormat
	}
	// Strict: one sealed value has one spelling, so an altered character is
	// never quietly decoded to the same bytes.
	enc := base64.RawURLEncoding.Strict()
	if wrapped, err = enc.DecodeString(parts[1]); err != nil || len(wrapped) != 12+keySize+16 {
		return "", nil, nil, ErrFormat
	}
	if body, err = enc.DecodeString(parts[2]); err != nil {
		return "", nil, nil, ErrFormat
	}
	return parts[0], wrapped, body, nil
}
