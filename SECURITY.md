# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately — **do not open a public issue**.

1. Email: `security@whitemagic.dev`
2. Or open a GitHub Security Advisory on `lbailey94/whitemagic-crystal`

Include:
- Description of the vulnerability
- Steps to reproduce
- Affected version (`whitemagic-crystal` package or commit SHA)
- Potential impact and suggested fix (if known)

We aim to acknowledge reports within 48 hours and provide a detailed response within 7 days.

## Key Responsibility & Threat Model

- `whitemagic-crystal` performs client-side authenticated encryption (`AES-256-GCM` or `ChaCha20-Poly1305`) before envelopes are stored or uploaded.
- Plaintext protection, encryption key custody, and Ed25519 signing seed separation are the caller's responsibility. Lost encryption keys cannot be recovered by the library or by a hosted gateway.
- Do not place secrets in public envelope metadata (such as tags or tenant labels).
- Store credential files (`--token-file`) and key files with restrictive permissions (`0600` or stricter on POSIX).
- Rollback and erasure-resurrection detection (`verify_set`) require an independently retained, current signed commitment and caller-pinned public key.
