# Full-duplex audio

A `media.Mux` holds one live room in memory. The host admits people and
assigns opaque participant IDs. Each duplex participant uses the same ID
for subscribing and publishing. Four participants produce four signed
streams and twelve directed deliveries per frame interval. No participant
receives its own stream.

1. Create a fresh room with `media.New(roomID, 8)` for up to 160 ms of
   queued audio per listener and speaker. Call `Subscribe` for each listener.
2. Agree on the room ID, a fresh track ID, the source public key and sample
   rate over your authenticated control channel. Register the source with
   `Register(id, pub, nex.AudioTrack{Room: roomID, Track: trackID, Rate: 24000})`.
3. Call `nex.SignAudioFrame` with the speaker key and an increasing sequence
   starting at zero. Use one 20 ms frame of little-endian mono PCM16 at
   16, 24 or 48 kHz. The last frame can be short. Rotate the track before
   starting a new sequence or reaching `nex.MaxPacketStreamPackets`.
4. Call `Publish` once per signed packet. Each listener drains `Read(listener,
   source)` independently. Read returns in arrival order. Use the signed
   sequence to place samples on that source's timeline, discard late audio,
   and mix the tracks at the listener. The receiver tolerates gaps and
   reordering within a 64-frame replay window. `Dropped` counts queue
   overflows for a single listener and speaker pair.
5. On departure call `Unregister` and `Unsubscribe`. There is no stored
   recording or backfill. The limits are 64 sources, 64 listeners, and
   1–256 frames per queue.

## Across an encrypted circuit

Both endpoints must opt in to the audio format. Establish an accepted
Nexum circuit and derive its session key with `circuit.Key`. The circuit
owner signs its own frames. Use `SealFrames` to send one to eight frames
in a single encrypted `say` packet and `OpenFrames` at the remote endpoint.
The plaintext is `comlink-audio-v1` followed by LF and one compact
LF-terminated signed packet in JSON per frame. The exchange sees an
ordinary encrypted circuit message. Speech stays out of the receipt head.

Use a reliable ordered circuit transport. Serialize state transitions at
each endpoint, including sends, and keep the returned state on success.
Both parties can send concurrently. Call `Publish` on the receiving mux
to enforce the room, track, rate and replay window. A failed circuit
transition or undecodable batch leaves state unchanged. Abort a broken
circuit when ordered delivery cannot be restored. There is no automatic
text handset negotiation, admission service, or network listener here.

## Lossless packed audio

When both peers opt in, use `SealPackedFrames` and `OpenPackedFrames` in
place of the JSON functions. Each encrypted `say` carries 1–16 signed frames
from one stream. Send one frame for low latency. Waiting for a full batch
adds up to 300 ms to the first frame. Each frame starts with fresh predictor
state, so dropping earlier audio never prevents decoding a later frame.
Apply the same `Publish` checks after opening. The two wire formats use
distinct prefixes and require explicit selection at both endpoints.

The packed plaintext begins with `comlink-pcm-v1`, LF, a one-byte count and
the 32-byte stream ID. Each frame has the following fields in order. All
integers in the header are big-endian.

| Field | Bytes | Encoding |
| --- | ---: | --- |
| Sequence | 4 | Unsigned Nexum packet index |
| UTC timestamp | 8 + 4 | Signed Unix seconds and unsigned nanoseconds within the second |
| Original and stored lengths | 2 + 2 | Unsigned byte counts |
| Signature | 64 | Original Ed25519 packet signature |
| Samples | Stored length | Raw PCM16LE when the lengths match, otherwise Rice blocks |

The receiver derives the author from the verified circuit sender, restores
the live audio packet fields and genesis hash, hashes the decoded PCM, then
verifies every original signature before returning any frames. Raw fallback
caps the encrypted body at 32,140 bytes for 16 full 48 kHz frames. Packet
length remains visible to the exchange and varies with the audio.

Rice blocks hold 32 samples each, with a possibly shorter final block.
The high nibble of each block header selects a fixed predictor of order
0–3. For the last three samples `a, b, c` (newest first, initially zero),
the predictions are `0`, `a`, `2a-b` and `3(a-b)+c`. Subtract modulo 2¹⁶
and zigzag the signed residual so `0, -1, 1, -2` map to `0, 1, 2, 3`.
The low nibble gives the Rice parameter `k`. For each unsigned code `u`,
write `u >> k` zero bits, one bit, then the low `k` bits of `u`. Pack
least-significant bit first and pad each block with zero bits to the next
byte boundary. Predictor history continues across blocks within a frame.

Use `go test -v -run TestPackedRoundTrip ./media` to measure encrypted body
sizes for silence, synthetic voiced tones and broadband noise. Run
`go test -run '^$' -bench=PackedPCM -benchmem ./media` to time the codec.

Run `go test -race ./media` for full-duplex keys, source binding, replay,
queue isolation and concurrent delivery tests. Run
`go test -run '^$' -bench=Mux -benchmem ./media` for four senders, four
active listeners and one stalled listener.
