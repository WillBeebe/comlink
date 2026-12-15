# Replicate a decision graph

A caller can send a set of signed Nexum decision nodes across an answered encrypted Comlink circuit. An endpoint can relay another author's nodes. The receiving application chooses the ledger, author keys and exact ordered IDs independently. An accepted call by itself gives no signer permission.

The [Nexum ledger](https://github.com/WillBeebe/nexum/tree/26c1217aab15edd142831c87903b5ed222e65636/decision) stores commitments. Keep private decisions, salts, original evidence and private keys with their owners. Even a commitment can disclose relationships or allow guessing if its content lacks a random salt. Check disclosure policy for every author and dependency before including a node.

## Call flow

1. Start a call with admitted credentials. Both peers verify the dial and answer locally and derive the session key with `circuit.Key`. Serialize state transitions at each endpoint. Keep the latest local state for replay protection.
2. Authorize an ordered list of distinct node IDs at both endpoints. `Graph.Closure` or `Graph.Missing` can help plan dependencies. Check the complete list before sending. Review dependencies that cross a scope boundary.
3. Send the packets returned by `Seal` consecutively in one direction. Store the returned state. On the other side call `Open` once for the complete batch, using the expected peer number and the receiver's own ID list and graph.
4. On success the receiver has verified every node against its local graph and merged the set atomically. Save the resulting state and persist any required application checkpoint before confirming. Return the packet from `SealReceipt` over the same call. The sender uses `OpenReceipt` with its original local receipt.

```go
// Sender
packets, want, sent, err := decisions.Seal(aState, aKey, aPhone, source, approved)
if err != nil { return err }

// Receiver, after delivery of all packets
got, opened, err := decisions.Open(bState, bKey, expectedNumber, packets, expected, replica)
if err != nil { return err }
ack, confirmed, err := decisions.SealReceipt(opened, bKey, bPhone, got)
if err != nil { return err }

// Sender, after delivery of the confirmation
final, err := decisions.OpenReceipt(sent, aKey, ack, want)
if err != nil { return err }
// Retain final at the sender and confirmed at the receiver.
```

The manifest commits to the complete ordered list, including nodes the receiver already held. The transcript commits to all signed ciphertext packets in order. A matching confirmation identifies the responding endpoint and the exact transfer. It conveys no judgment about the contents, permanence or authorization of the underlying work. Missing confirmation leaves delivery uncertain.

## Bounds and failures

Each batch has at most 4,096 nodes, 192 packets and 8 MiB of framed plaintext. Each packet stays within the circuit's 64 KiB plaintext limit. One canonical JSON node occupies one line and never spans packets. Bound transport buffers **before** decoding envelopes. For example, limit individual compact JSON circuit packets to 96 KiB and stop after the approved batch size.

Any rejected operation returns its original circuit state. An invalid tail, replay, unexpected node, unknown author, missing parent or fork leaves the receiving graph unchanged. On `decision.ErrMissing`, verify the absent dependencies independently and retry the original packet set against the unchanged receiving state if the live transport permits it. Otherwise negotiate a new call with freshly derived keys. A fresh packet can carry a previously merged node without moving an author head backwards. Keep independent trusted checkpoints to detect a stale graph after restarting a process.

Run the simulated endpoint exercise and the negative tests from the repository root.

```sh
go test -race -v ./decisions
```
