// Package vault holds the per-user encryption of diary data: a random data
// key (DEK) per user, wrapped with a passphrase the server never stores;
// AES-GCM envelopes for rows and photo files; the DEK travelling through a
// request context; and the key wrapping used by sessions (a cookie holds
// the wrapping key) and share links (the token in the URL does).
package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Key is a 32-byte AES-256 key.
type Key []byte

// KeyLen is the length of a Key.
const KeyLen = 32

// ErrWrongKey means a passphrase, recovery key or wrapping key did not fit.
var ErrWrongKey = errors.New("vault: wrong key")

// NewKey draws a random key.
func NewKey() (Key, error) {
	k := make(Key, KeyLen)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

func gcm(k Key) (cipher.AEAD, error) {
	if len(k) != KeyLen {
		return nil, errors.New("vault: bad key length")
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext under k with a random nonce; aad is checked on
// Open but not stored. It panics on a bad key, which is a programming error.
func Seal(k Key, plaintext, aad []byte) []byte {
	g, err := gcm(k)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return g.Seal(nonce, nonce, plaintext, aad)
}

// Open decrypts a Seal output.
func Open(k Key, blob, aad []byte) ([]byte, error) {
	g, err := gcm(k)
	if err != nil {
		return nil, err
	}
	if len(blob) < g.NonceSize() {
		return nil, ErrWrongKey
	}
	out, err := g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], aad)
	if err != nil {
		return nil, ErrWrongKey
	}
	return out, nil
}

// AAD binds an envelope to its owner so rows cannot be moved between users.
func AAD(userID int64) []byte {
	return []byte("user:" + strconv.FormatInt(userID, 10))
}

// Argon2id parameters for turning a passphrase into a wrapping key. They
// are stored with each wrapped key, so they can change later.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 2
)

// WrapPassphrase wraps dek with a key derived from the passphrase. The
// result ("v1$t=3,m=65536,p=2$salt$blob") is what gets stored.
func WrapPassphrase(dek Key, passphrase string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	kek := Argon2([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, KeyLen)
	return fmt.Sprintf("v1$t=%d,m=%d,p=%d$%s$%s", argonTime, argonMemory, argonThreads,
		base64.RawURLEncoding.EncodeToString(salt), base64.RawURLEncoding.EncodeToString(Seal(kek, dek, []byte("dek")))), nil
}

// UnwrapPassphrase recovers the dek from a WrapPassphrase result, or
// returns ErrWrongKey.
func UnwrapPassphrase(wrapped, passphrase string) (Key, error) {
	parts := strings.Split(wrapped, "$")
	if len(parts) != 4 || parts[0] != "v1" {
		return nil, errors.New("vault: unknown wrapping format")
	}
	var t, m uint32
	var p uint8
	for _, kv := range strings.Split(parts[1], ",") {
		k, v, _ := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil, errors.New("vault: bad wrapping parameters")
		}
		switch k {
		case "t":
			t = uint32(n)
		case "m":
			m = uint32(n)
		case "p":
			p = uint8(n)
		}
	}
	if t == 0 || m == 0 || p == 0 {
		return nil, errors.New("vault: bad wrapping parameters")
	}
	salt, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("vault: bad salt")
	}
	blob, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, errors.New("vault: bad blob")
	}
	kek := Argon2([]byte(passphrase), salt, t, m, p, KeyLen)
	dek, err := Open(kek, blob, []byte("dek"))
	if err != nil {
		return nil, ErrWrongKey
	}
	return Key(dek), nil
}

// WrapKey wraps dek under another key (a session's cookie key, a share
// token's key).
func WrapKey(dek, kek Key) []byte {
	return Seal(kek, dek, []byte("dek"))
}

// UnwrapKey undoes WrapKey.
func UnwrapKey(kek Key, blob []byte) (Key, error) {
	dek, err := Open(kek, blob, []byte("dek"))
	if err != nil {
		return nil, err
	}
	if len(dek) != KeyLen {
		return nil, ErrWrongKey
	}
	return Key(dek), nil
}

// FromToken derives the wrapping key of a share link from its token, so
// the database row (which keeps only a hash of the token) cannot unwrap
// the owner's key on its own.
func FromToken(token string) Key {
	k, err := hkdf.Key(sha256.New, []byte(token), nil, "fooddiary share link", KeyLen)
	if err != nil {
		panic(err)
	}
	return Key(k)
}

// TokenHash is how a share token is stored when its link carries a key.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte("share:" + token))
	return hex.EncodeToString(sum[:])
}

// Encode is a key as url-safe text (base64url, 43 characters), for cookies
// and recovery codes; Decode reads it back and is false for anything else.
func Encode(k Key) string {
	return base64.RawURLEncoding.EncodeToString(k)
}

// Decode undoes Encode.
func Decode(s string) (Key, bool) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != KeyLen {
		return nil, false
	}
	return Key(b), true
}

// Recovery is the key itself in a form a person can write down or scan.
func Recovery(dek Key) string { return Encode(dek) }

// ParseRecovery reads a Recovery string; ok is false for anything else.
func ParseRecovery(s string) (Key, bool) { return Decode(s) }

// Check is a small ciphertext stored next to the wrapped key, so a recovery
// key can be verified without a passphrase.
func Check(dek Key) []byte {
	return Seal(dek, []byte("fooddiary"), []byte("check"))
}

// Verify reports whether dek is the key Check was made with.
func Verify(dek Key, check []byte) bool {
	if len(dek) != KeyLen || check == nil {
		return false
	}
	out, err := Open(dek, check, []byte("check"))
	return err == nil && string(out) == "fooddiary"
}

type ctxKey struct{}

// WithKey attaches the unlocked key of the request's user to the context;
// the diary package reads and writes envelopes with it.
func WithKey(ctx context.Context, k Key) context.Context {
	if k == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, k)
}

// KeyFrom returns the key attached to the context, or nil when the user is
// not encrypted or the request is locked.
func KeyFrom(ctx context.Context) Key {
	k, _ := ctx.Value(ctxKey{}).(Key)
	return k
}

// WithoutKey returns a context without a key, for writing plaintext.
func WithoutKey(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKey{}, Key(nil))
}

// Key pairs let one member hand their data key to another: the owner wraps
// the key to the viewer's X25519 public key, and only the viewer's private
// key (itself sealed with the viewer's data key) unwraps it.

// GenerateKeyPair makes an X25519 key pair.
func GenerateKeyPair() (pub, priv []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.PublicKey().Bytes(), k.Bytes(), nil
}

// WrapToPublic wraps dek for the holder of the private key matching pub:
// an ephemeral X25519 key agrees on a secret, HKDF turns it into a key,
// and the result is the ephemeral public key followed by the sealed dek.
func WrapToPublic(pub []byte, dek Key) ([]byte, error) {
	curve := ecdh.X25519()
	theirs, err := curve.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(theirs)
	if err != nil {
		return nil, err
	}
	kek, err := hkdf.Key(sha256.New, shared, eph.PublicKey().Bytes(), "fooddiary grant", KeyLen)
	if err != nil {
		return nil, err
	}
	return append(eph.PublicKey().Bytes(), Seal(Key(kek), dek, []byte("grant"))...), nil
}

// UnwrapWithPrivate undoes WrapToPublic with the recipient's private key.
func UnwrapWithPrivate(priv, blob []byte) (Key, error) {
	curve := ecdh.X25519()
	if len(blob) < 32 {
		return nil, ErrWrongKey
	}
	mine, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	eph, err := curve.NewPublicKey(blob[:32])
	if err != nil {
		return nil, err
	}
	shared, err := mine.ECDH(eph)
	if err != nil {
		return nil, err
	}
	kek, err := hkdf.Key(sha256.New, shared, blob[:32], "fooddiary grant", KeyLen)
	if err != nil {
		return nil, err
	}
	dek, err := Open(Key(kek), blob[32:], []byte("grant"))
	if err != nil {
		return nil, err
	}
	if len(dek) != KeyLen {
		return nil, ErrWrongKey
	}
	return Key(dek), nil
}

// SealToPublic seals a message for the holder of the private key matching
// pub, who need not be there: what arrives for an encrypted diary while it
// is locked is kept this way. An ephemeral X25519 key agrees on a secret,
// HKDF turns it into a key under the label, and the result is the
// ephemeral public key followed by the sealed message. The label names
// what the message is, so a blob sealed as one thing never opens as
// another.
func SealToPublic(pub, plaintext []byte, label string) ([]byte, error) {
	curve := ecdh.X25519()
	theirs, err := curve.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(theirs)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, shared, eph.PublicKey().Bytes(), "fooddiary "+label, KeyLen)
	if err != nil {
		return nil, err
	}
	return append(eph.PublicKey().Bytes(), Seal(Key(key), plaintext, []byte(label))...), nil
}

// OpenWithPrivate undoes SealToPublic with the recipient's private key and
// the same label.
func OpenWithPrivate(priv, blob []byte, label string) ([]byte, error) {
	curve := ecdh.X25519()
	if len(blob) < 32 {
		return nil, ErrWrongKey
	}
	mine, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	eph, err := curve.NewPublicKey(blob[:32])
	if err != nil {
		return nil, err
	}
	shared, err := mine.ECDH(eph)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, shared, blob[:32], "fooddiary "+label, KeyLen)
	if err != nil {
		return nil, err
	}
	return Open(Key(key), blob[32:], []byte(label))
}

// SealPrivate stores a private key under the member's data key; OpenPrivate
// reads it back.
func SealPrivate(dek Key, priv []byte) []byte { return Seal(dek, priv, []byte("privkey")) }

// OpenPrivate undoes SealPrivate.
func OpenPrivate(dek Key, blob []byte) ([]byte, error) { return Open(dek, blob, []byte("privkey")) }

// argonSlots bounds how many Argon2 derivations run at once. Each takes
// 64 MiB by design; without a bound, a burst of sign-ins (which need no
// account) asked for as many times that at once and the server ran out of
// memory. The rest wait their turn.
var argonSlots = make(chan struct{}, 4)

// Argon2 is argon2id with the derivations of the whole server (password
// hashes and passphrases) taking turns in a few slots.
func Argon2(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey(password, salt, time, memory, threads, keyLen)
}
