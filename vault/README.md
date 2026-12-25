# How a diary is encrypted

This is the package Sanagio seals an encrypted diary with, and this page
says what it does in words. The code is [vault.go](vault.go); nothing here
should say more than the code does, and where the two differ the code is
right and this page has a mistake.

Encryption is optional and per member: a member switches it on under
Settings and chooses a passphrase.

## The keys

- **The data key.** 32 random bytes, made when a member switches
  encryption on. Everything of theirs is sealed with it. It is never
  stored as it is.
- **The passphrase** wraps the data key. Argon2id (3 passes, 64 MiB, 2
  threads, a random salt of 16 bytes) turns the passphrase into a key,
  and AES-256-GCM seals the data key under it. What is stored is
  `v1$t=3,m=65536,p=2$<salt>$<sealed key>`: the parameters travel with
  it, so they can be raised later. The passphrase itself is not stored
  anywhere.
- **The recovery key** is the data key itself, written as 43 characters
  (base64url), shown to the member once to write down or scan. Beside
  the wrapped key the server keeps a small check (a fixed word sealed
  under the data key), so that a recovery key can be told from a wrong
  one without the passphrase.

## What is sealed, and how

Every sealed value is AES-256-GCM with a fresh random nonce of 12 bytes,
stored in front of the ciphertext. A row of the diary is bound to its
owner: the member's id is authenticated with it (`user:<id>`), so a row
copied to another member's diary does not open there.

The diary seals what a member wrote and what says something about them:
descriptions, amounts, notes, symptoms, medication, photos, the helper's
texts. It keeps in plain text what it needs to find and order rows
without the key: dates, times, which meal a line belongs to, its place in
the list, and ids. Which columns those are is the diary's doing and not
this package's.

## While a device is unlocked

Unlocking unwraps the data key with the passphrase. The server then wraps
it again under a random key that goes to the browser as a cookie, and
keeps only that wrapped copy with the session. Each request brings the
cookie, the two halves are joined, and the key lives in memory for that
request. A database or a backup alone holds no key that opens anything;
neither does the cookie alone. Locking or signing out drops both.

## Sharing

- **A share link** to a day or a month of an encrypted diary carries its
  own key in the link: HKDF-SHA256 turns the link's token into a key that
  wraps the data key. The database keeps the wrapped key and only a hash
  of the token, so the row alone opens nothing.
- **Sharing with another member** goes to that member's public key
  (X25519). The owner's data key is sealed for it: an ephemeral key
  agrees on a secret, HKDF-SHA256 (the ephemeral public key as salt)
  turns it into a key, and the result is the ephemeral public key
  followed by the sealed data key. A member's private key is itself
  sealed under their own data key. The same construction, under a label
  that says what the message is, keeps what arrives for a diary while it
  is locked.

## What this does not protect against

- **It is not end-to-end encryption.** While a diary is unlocked, the
  server works with its plain text: it has to, to show a page. The
  encryption protects what is stored, against someone who gets hold of
  the database, a backup or an export, and against the people who run
  the service reading stored diaries. It does not protect against a
  server that was changed to keep keys or text while a member is using
  it.
- **Dates, times and structure are not sealed** (above): someone with
  the database sees that a member logged a lunch on a day, not what it
  was.
- **This repository shows the design, not what runs.** That the hosted
  service runs this code is something we say, not something a
  repository can prove.
- **A weak passphrase** is still a weak passphrase. Argon2id makes each
  guess slow; it does not make a short one long.

## The word "fooddiary"

The labels inside the key derivations and the check say `fooddiary`, the
diary's working name. They stay: changing one would leave every encrypted
diary unreadable.

## Test vectors

[testdata/vectors.json](testdata/vectors.json) holds one example of every
format above, made once by this package: a sealed row, the data key under
a passphrase, under another key and to a public key, a share token's key
and hash, the recovery key and its check. `TestVectors` opens them; an
implementation in another language can be held against the same file.

```sh
go test ./vault
```
