// Package forum implements a local, offline-verifiable agent service directory.
//
// # Trust Boundary
//
// Forum verifies signed service listings against operator-pinned Ed25519 public
// keys supplied through a separate [TrustConfig], enforces per-peer monotonic
// revisions and listing expiry, and ranks matching peers deterministically by
// exact capability, budget, and availability.
//
// Forum NEVER authorizes work through discovery. Discovery responses return
// advisory candidates only ([SearchResult.AdvisoryOnly] is always true and
// [SearchResult.AuthorizationGranted] is always false). Decisions about whether
// a peer may execute work, access resources, or spend budget belong strictly to
// downstream policy negotiation and cryptographic lease engines.
package forum
