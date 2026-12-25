# Sanagio

Sanagio is a food and symptom diary: what you eat and drink, how you feel,
how you slept, and what the two have to do with each other. It runs as a
hosted service, with an Android app and a web app for everything else.

This repository is the public side of it. It holds two things:

- **The place to talk to us.** Report a bug or ask for something under
  [Issues](../../issues); ask a question, share how you use the diary or
  discuss an idea under [Discussions](../../discussions).
- **The code of the diary's encryption** ([vault/](vault/)), so that
  anyone can read how an encrypted diary is sealed, and check it.

The diary's own code is not in this repository and is not open source.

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
As a Go package it is `github.com/sanagio/sanagio/vault`.

## Licence

What is in this repository is under the Apache License 2.0
([LICENSE](LICENSE)).
