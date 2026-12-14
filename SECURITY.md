# Security Policy

## Reporting a vulnerability

**Do not report security vulnerabilities in public GitHub issues, pull requests, or discussions.**

Please use GitHub's Private Vulnerability Reporting for `WillBeebe/comlink` (under the **Security → Advisories → Report a vulnerability** tab) to share:
- Affected component (`cmd/comlink`, `cmd/comlink-exchange`, `cmd/comlink-cluster`, `exchange/`, `internal/...`, or `python/comlink_adapter`)
- Reproduction steps or proof-of-concept with synthetic keys/fixtures
- Impact assessment and any suggested mitigation

## Security boundaries & non-claims

- Comlink provides endpoint-to-endpoint X25519 + HKDF-SHA256 + AES-256-GCM encryption for speech payloads over answered Nexum circuits; the exchange reads routing envelope metadata (`from`, `to`, `call`, `kind`, `seq`, `meter`) and forwards ciphertext without storing speech on disk.
- Comlink does **not** claim metadata anonymity against the exchange operator, post-quantum confidentiality, or secrecy against compromised endpoints.
- Unsigned release binaries on macOS may require local operator approval until code signing and notarization are enabled.
