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

Run `go test -race ./media` for full-duplex keys, source binding, replay,
queue isolation and concurrent delivery tests. Run
`go test -run '^$' -bench=Mux -benchmem ./media` for four senders, four
active listeners and one stalled listener.
