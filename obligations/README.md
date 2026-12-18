# Carry an obligation across a Comlink call

A creditor delegates work. The worker delivers, the creditor confirms, and a referee finds a failure. A replacement worker process needs to recover the priority, the broken duty and the creditor's capacity charge. A later repair should close the duty while preserving the failure. [The restart test](store_test.go) exercises that sequence across four fresh calls, including two duplicate deliveries.

The Go package `github.com/WillBeebe/comlink/obligations` carries signed entries from `github.com/WillBeebe/nexum/v3/obligation`. It is opt-in. The exchange needs no new message type, database or access to the ledger. The endpoints send encrypted `say` packets over a dedicated accepted circuit. Neither phone needs any member's signing key.

## Replicate one approved range

Both applications independently approve a Nexum `Spec` (nonce, policy commitment, ordered member keys and optional referee), an exclusive base and an inclusive head. Keep the approvals outside this transfer. A base of `""` starts at genesis. For a longer ledger, approve intermediate heads, then use each acknowledged head as the next base.

Verify admitted phone credentials, dial and answer locally. Derive each session key with `circuit.Key`. Serialize state changes and finish the receipt exchange before sending more packets on this circuit.

```go
// Sender. Supply the full history through head, even for a suffix.
packets, want, sent, err := obligations.Seal(
    aState, aKey, aPhone, aSpec, history, base, head)
if err != nil { return err }
// Keep want locally. Deliver only the packets, consecutively.

// Receiver. Use the receiver's own approvals and a private local directory.
store, err := obligation.Open(dir, bSpec)
if err != nil { return err }
ack, received, err := obligations.Receive(
    bState, bKey, bPhone, packets, bSpec, approvedBase, approvedHead, store)
if err != nil { return err }
// Retain received. Send ack back over the same call.

// Sender. Check the exact acknowledgment against the original expectation.
final, err := obligations.OpenReceipt(sent, aKey, ack, want)
if err != nil { return err }
// Retain final and checkpoint the confirmed range.
```

`Receive` authenticates the other phone, checks the complete batch and verifies the local prefix and proposed extension. A missing base, rewind or competing branch fails with `ErrPrefix`. Every overlapping entry must match, including the signed node and the accompanying action. A duplicate adds no entries.

When Nexum provides `Store.ApplySuffix`, a direct `*obligation.Store` checks the pinned ledger, replays the existing prefix once and verifies each new entry under the same directory lock. Custom stores, wrappers and earlier Nexum releases keep the full-history verification and compare-and-swap path. A change between load and commit fails the comparison, even on a retry.

The Nexum store on Linux and macOS verifies the old prefix under lock and durably admits only an extension or an exact retry. Custom stores must implement the same contract. Keep trusted checkpoints independently to detect a rollback of the whole storage directory. On restart, call `store.Load()` and then `obligation.Verify(bSpec, entries, approvedHead)` against the current independent pin before acting on the projected duties, costs and relationships.

## Receipts and recovery

Only a successful durable commit permits a receipt. It binds the call, direction, ledger, range, counts, sequence and exact signed ciphertext transcript. It records the peer's acknowledgment. It grants no authority to accept work, approve evidence or waive an obligation, and cannot prove how a remote peer maintains its disk.

On an error, each operation returns its original circuit state. Missing confirmation leaves delivery uncertain. Storage may already have committed when an acknowledgment fails. Reload and compare with the trusted checkpoint. For a retry, establish a fresh call and seal fresh packets for the same approved range. Replaying old packets against an advanced circuit fails. If the recipient has moved beyond the target, reconcile checkpoints before proceeding.

## Bounds and privacy

One batch carries at most 4,096 entries, 192 packets and 8 MiB of framed plaintext. Each signed entry fits on one canonical JSON line of at most 20 KiB. Each packet carries at most 64 KiB of plaintext. Bound transport buffers **before** decoding envelopes, for example to 96 KiB per compact JSON circuit packet. Each range advances the replica atomically. The complete history is bounded by Nexum's `decision.MaxNodes`.

The recipient learns the signed actions, priority, participant IDs and commitments. Review the disclosure policy for the whole range. Use fresh private salts for guessable terms and evidence. Keep openings, private journals, signing keys and local receipt expectations off the wire. Call metadata and traffic sizes remain visible to the exchange.

Run `go test -race -count=1 ./obligations` from the repository root. The tests use temporary stores, generated identities and in-process encrypted circuits.
