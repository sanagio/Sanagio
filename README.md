<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/mark-light-green.svg">
    <img src=".github/assets/mark-green.svg" width="44" height="44" align="absmiddle" alt="">
  </picture>
  Sanagio
</h1>

<p align="center">
  <strong>A food and symptom diary.</strong><br>
  Log what you eat. See what it does.
</p>

<p align="center">
  <a href="https://sanagio.com">Website</a> ·
  <a href="https://sanagio.com/site/features">Features</a> ·
  <a href="https://sanagio.com/site/security">Security</a> ·
  <a href="https://github.com/sanagio/sanagio/issues">Issues</a> ·
  <a href="https://github.com/sanagio/sanagio/discussions">Discussions</a>
</p>

<p align="center">
  <a href="https://pkg.go.dev/github.com/sanagio/sanagio/vault"><img src="https://pkg.go.dev/badge/github.com/sanagio/sanagio/vault.svg" alt="Go reference"></a>
  <a href="https://github.com/sanagio/sanagio/tags"><img src="https://img.shields.io/github/v/tag/sanagio/sanagio?label=vault&color=2f6f4e" alt="Latest version of the vault package"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-Apache--2.0-2f6f4e" alt="Licence: Apache 2.0"></a>
</p>

Sanagio is a food and symptom diary: what you eat and drink, how you feel,
how you slept, and what the two have to do with each other. You write a
meal down, photograph it or say it; the diary keeps the days and shows
which foods tend to come before which complaints. It runs as a hosted
service at [sanagio.com](https://sanagio.com), with an
[Android app](https://github.com/sanagio/sanagio-android) and a web app
for everything else.

This repository is the public side of it. It holds two things:

- **The place to talk to us.** Report a bug or ask for something under
  [Issues](../../issues); ask a question, share how you use the diary or
  discuss an idea under [Discussions](../../discussions).
- **The code of the diary's encryption** ([vault/](vault/)), so that
  anyone can read how an encrypted diary is sealed, and check it.

The diary's own code is not in this repository and is not open source.
The Android app's code is public as well, in
[sanagio/sanagio-android](https://github.com/sanagio/sanagio-android).

| You want to | Go to |
|---|---|
| See what the diary does | [sanagio.com](https://sanagio.com), [its features](https://sanagio.com/site/features) |
| Know how your data is kept | [Security](https://sanagio.com/site/security), [privacy policy](https://sanagio.com/site/privacy) |
| Get the Android app | [Install](https://sanagio.com/site/install), or the [releases](https://github.com/sanagio/sanagio-android/releases/latest) of its repository |
| Report a bug | [Issues](../../issues/new/choose) |
| Ask a question or talk an idea through | [Discussions](../../discussions) |
| Report a security problem | [SECURITY.md](SECURITY.md), not a public issue |
| Read how a diary is encrypted | [vault/README.md](vault/README.md) |
| Read the Android app's code | [sanagio/sanagio-android](https://github.com/sanagio/sanagio-android) |

## Reporting a bug

Open an [issue](../../issues/new/choose) and say what you did, what you
expected and what happened instead, and on which device and browser (or
which version of the Android app: Settings > About shows it).

Please leave out anything from your diary that you would not want others
to read: issues and discussions are public. A screenshot of a day page
shows what you ate and how you felt.

## Reporting a security problem

Not in a public issue. See [SECURITY.md](SECURITY.md).

## The encryption

A member can encrypt their diary with a passphrase. What the diary stores
of them is then sealed with a key that the server holds only while one of
their devices is unlocked; backups, exports and the people who run the
service cannot read it, and nobody can bring it back when both the
passphrase and the recovery key are lost.

[vault/README.md](vault/README.md) says how that works and what it does
not protect against; [vault/vault.go](vault/vault.go) is the code, about
four hundred lines on Go's standard library and `golang.org/x/crypto`.

As a Go package it is `github.com/sanagio/sanagio/vault`
([reference](https://pkg.go.dev/github.com/sanagio/sanagio/vault)):

```go
key, err := vault.NewKey() // the data key of one member
if err != nil {
	return err
}

// What is stored of the key: wrapped under the member's passphrase.
wrapped, err := vault.WrapPassphrase(key, "a passphrase of the member's")
if err != nil {
	return err
}

// One sealed value, bound to the member it belongs to.
sealed := vault.Seal(key, []byte("oat porridge with pear"), vault.AAD(42))

// Later, with the passphrase again.
key, err = vault.UnwrapPassphrase(wrapped, "a passphrase of the member's")
if err != nil {
	return err // a wrong passphrase ends here
}
plain, err := vault.Open(key, sealed, vault.AAD(42))
```

## Licence

The code and the texts in this repository are under the Apache License
2.0 ([LICENSE](LICENSE)).

The name Sanagio and its mark (the pictures under
[.github/assets](.github/assets)) are not part of that: they are ours and
stand here only to show whose repository this is.
