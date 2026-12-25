package vault

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	blob := Seal(k, []byte("hello"), AAD(7))
	out, err := Open(k, blob, AAD(7))
	if err != nil || string(out) != "hello" {
		t.Fatalf("open: %v %q", err, out)
	}
	if _, err := Open(k, blob, AAD(8)); err == nil {
		t.Error("other user's aad accepted")
	}
	other, _ := NewKey()
	if _, err := Open(other, blob, AAD(7)); err == nil {
		t.Error("other key accepted")
	}
	if _, err := Open(k, blob[:5], AAD(7)); err == nil {
		t.Error("truncated blob accepted")
	}
	if string(Seal(k, []byte("a"), nil)) == string(Seal(k, []byte("a"), nil)) {
		t.Error("nonces repeat")
	}
}

func TestPassphraseWrapping(t *testing.T) {
	dek, _ := NewKey()
	w, err := WrapPassphrase(dek, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapPassphrase(w, "correct horse battery staple")
	if err != nil || string(got) != string(dek) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := UnwrapPassphrase(w, "wrong"); err != ErrWrongKey {
		t.Errorf("wrong passphrase: %v", err)
	}
	if _, err := UnwrapPassphrase("v9$x$y$z", "x"); err == nil {
		t.Error("bad format accepted")
	}
}

func TestKeyWrappingAndTokens(t *testing.T) {
	dek, _ := NewKey()
	kek, _ := NewKey()
	got, err := UnwrapKey(kek, WrapKey(dek, kek))
	if err != nil || string(got) != string(dek) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := UnwrapKey(dek, WrapKey(dek, kek)); err == nil {
		t.Error("wrong kek accepted")
	}
	a, b := FromToken("abc"), FromToken("abd")
	if len(a) != KeyLen || string(a) == string(b) || string(a) != string(FromToken("abc")) {
		t.Error("token keys are not stable and distinct")
	}
	if TokenHash("abc") == TokenHash("abd") || len(TokenHash("abc")) != 64 {
		t.Error("token hash")
	}
	rec := Recovery(dek)
	if len(rec) != 43 {
		t.Errorf("recovery length %d", len(rec))
	}
	if k, ok := ParseRecovery(" " + rec + "=\n"); !ok || string(k) != string(dek) {
		t.Error("recovery round trip")
	}
	if _, ok := ParseRecovery("too short"); ok {
		t.Error("short recovery accepted")
	}
	if !Verify(dek, Check(dek)) || Verify(kek, Check(dek)) {
		t.Error("check")
	}
}

func TestContext(t *testing.T) {
	ctx := context.Background()
	if KeyFrom(ctx) != nil {
		t.Error("key from empty context")
	}
	k, _ := NewKey()
	ctx = WithKey(ctx, k)
	if string(KeyFrom(ctx)) != string(k) {
		t.Error("key not carried")
	}
	if KeyFrom(WithoutKey(ctx)) != nil {
		t.Error("WithoutKey kept the key")
	}
	if WithKey(context.Background(), nil) != context.Background() {
		t.Error("nil key changed the context")
	}
}

func TestKeyPairs(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil || len(pub) != 32 || len(priv) != 32 {
		t.Fatalf("key pair: %v %d %d", err, len(pub), len(priv))
	}
	dek, _ := NewKey()
	blob, err := WrapToPublic(pub, dek)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapWithPrivate(priv, blob)
	if err != nil || string(got) != string(dek) {
		t.Fatalf("unwrap: %v", err)
	}
	_, otherPriv, _ := GenerateKeyPair()
	if _, err := UnwrapWithPrivate(otherPriv, blob); err == nil {
		t.Error("another private key opened the grant")
	}
	if _, err := UnwrapWithPrivate(priv, blob[:40]); err == nil {
		t.Error("a truncated blob opened")
	}
	sealed := SealPrivate(dek, priv)
	if back, err := OpenPrivate(dek, sealed); err != nil || string(back) != string(priv) {
		t.Fatalf("private key round trip: %v", err)
	}
}

// A message sealed to a public key opens only with its private key and
// under the label it was sealed with.
func TestSealToPublic(t *testing.T) {
	pub, priv, _ := GenerateKeyPair()
	msg := []byte(`{"weights": [{"date": "2026-10-19", "kg": 78.4}]}`)
	blob, err := SealToPublic(pub, msg, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "78.4") {
		t.Error("the sealed message should not show what it holds")
	}
	if got, err := OpenWithPrivate(priv, blob, "inbox"); err != nil || string(got) != string(msg) {
		t.Fatalf("open: %q %v", got, err)
	}
	again, _ := SealToPublic(pub, msg, "inbox")
	if string(again) == string(blob) {
		t.Error("sealing twice should give two blobs")
	}
	_, otherPriv, _ := GenerateKeyPair()
	if _, err := OpenWithPrivate(otherPriv, blob, "inbox"); err == nil {
		t.Error("another private key must not open it")
	}
	if _, err := OpenWithPrivate(priv, blob, "grant"); err == nil {
		t.Error("another label must not open it")
	}
	if _, err := OpenWithPrivate(priv, blob[:20], "inbox"); err == nil {
		t.Error("a cut blob must not open")
	}
	// A wrapped data key is no inbox message, and the other way round.
	dek, _ := NewKey()
	wrapped, _ := WrapToPublic(pub, dek)
	if _, err := OpenWithPrivate(priv, wrapped, "inbox"); err == nil {
		t.Error("a wrapped key must not open as a message")
	}
}

// TestVectors opens what an earlier version of this package sealed
// (testdata/vectors.json, made once and never made again): the formats and
// the labels inside the encryption are what every encrypted diary, share
// link and grant in every database was written with, so a change that
// still passes the tests above but fails here would leave them unreadable.
// A deliberate change of format needs a new version beside the old one,
// and new vectors beside these.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(name string) []byte {
		t.Helper()
		b, err := hex.DecodeString(v[name])
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %v", name, err)
		}
		return b
	}
	dek, kek := Key(unhex("dek")), Key(unhex("kek"))

	// A row's envelope, bound to its owner.
	if out, err := Open(dek, unhex("sealed"), AAD(42)); err != nil || string(out) != v["plaintext"] {
		t.Errorf("the sealed row: %q %v", out, err)
	}
	if _, err := Open(dek, unhex("sealed"), AAD(43)); err == nil {
		t.Error("the row opens for another member")
	}
	// The data key under the passphrase (Argon2id, its parameters in the text).
	if got, err := UnwrapPassphrase(v["wrapped_passphrase"], v["passphrase"]); err != nil || !bytes.Equal(got, dek) {
		t.Errorf("the key under the passphrase: %v", err)
	}
	if _, err := UnwrapPassphrase(v["wrapped_passphrase"], "wrong"); !errors.Is(err, ErrWrongKey) {
		t.Errorf("a wrong passphrase: %v", err)
	}
	// Under another key: a session's cookie key, a share link's.
	if got, err := UnwrapKey(kek, unhex("wrapped_key")); err != nil || !bytes.Equal(got, dek) {
		t.Errorf("the key under a key: %v", err)
	}
	// A share link's key and stored hash come from its token alone.
	if hex.EncodeToString(FromToken(v["token"])) != v["token_key"] || TokenHash(v["token"]) != v["token_hash"] {
		t.Error("a share token gives another key or hash than it did")
	}
	// The recovery key is the data key, written out; the check proves it.
	if got, ok := ParseRecovery(v["recovery"]); !ok || !bytes.Equal(got, dek) || Recovery(dek) != v["recovery"] {
		t.Error("the recovery key")
	}
	if !Verify(dek, unhex("check")) || Verify(kek, unhex("check")) {
		t.Error("the check of the data key")
	}
	// To a member's public key: the data key of a diary shared with them,
	// a message kept for a locked diary under its label, and their private
	// key under their own data key.
	priv := unhex("private")
	if got, err := UnwrapWithPrivate(priv, unhex("wrapped_to_public")); err != nil || !bytes.Equal(got, dek) {
		t.Errorf("the key wrapped to a public key: %v", err)
	}
	if out, err := OpenWithPrivate(priv, unhex("sealed_to_public"), v["message_label"]); err != nil || string(out) != v["message"] {
		t.Errorf("the message sealed to a public key: %q %v", out, err)
	}
	if _, err := OpenWithPrivate(priv, unhex("sealed_to_public"), "another"); err == nil {
		t.Error("a message opens under another label")
	}
	if got, err := OpenPrivate(dek, unhex("sealed_private")); err != nil || !bytes.Equal(got, priv) {
		t.Errorf("the private key under the data key: %v", err)
	}
}
