package events

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
)

func sampleRecord() Record {
	return Record{
		Attrs:            map[string]string{"mode": "local", "label": "café"},
		Metrics:          map[string]int64{"latency_ms": 12, "delta": -1},
		Component:        "comlink",
		Kind:             "lifecycle",
		Action:           "answer",
		Outcome:          "ok",
		CodifyTarget:     "protocol_policy",
		SubjectDigest:    strings.Repeat("a", 64),
		PolicyDigest:     strings.Repeat("0f", 32),
		PrevDigest:       GenesisPrev,
		Origin:           "handset/v1",
		Seq:              7,
		ObservedAtUnixMs: 1700000000123,
		Count:            1,
	}
}

func newTestIdentity(t *testing.T) nex.Identity {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity: %v", err)
	}
	return id
}

func TestSignVerifyAndTamperRejection(t *testing.T) {
	id := newTestIdentity(t)
	other := newTestIdentity(t)
	rec := sampleRecord()

	env, err := Sign(id, rec)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if env.Schema != Schema {
		t.Fatalf("Schema = %q, want %q", env.Schema, Schema)
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Mutating caller's input maps after Sign must not corrupt env.
	rec.Attrs["mode"] = "mutated"
	rec.Metrics["delta"] = 999
	if err := env.Verify(); err != nil {
		t.Fatalf("Verify after caller map mutation: %v", err)
	}

	d, err := env.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if !isLowerHex64(d) {
		t.Fatalf("Digest = %q, want 64-hex", d)
	}
	wantDigest, err := nex.TryHash(env)
	if err != nil || d != wantDigest {
		t.Fatalf("Digest = %q, want %q (err=%v)", d, wantDigest, err)
	}

	// Golden domain signature parity with nex-example/v1/<Domain>/<nex.Hash(r)>.
	wantSig := ed25519.Sign(id.Signing, []byte("nex-example/v1/nexum/codifiable-event/v1/"+nex.Hash(env.Record)))
	if !bytes.Equal(env.Signature, wantSig) {
		t.Fatalf("signature mismatch vs golden domain preimage:\ngot:  %x\nwant: %x", env.Signature, wantSig)
	}

	// Tamper: action
	badAction := env
	badAction.Record = cloneRecord(env.Record)
	badAction.Record.Action = "hangup"
	if err := badAction.Verify(); err == nil {
		t.Fatal("Verify accepted tampered action")
	}

	// Tamper: attr value
	badAttr := env
	badAttr.Record = cloneRecord(env.Record)
	badAttr.Record.Attrs["mode"] = "remote"
	if err := badAttr.Verify(); err == nil {
		t.Fatal("Verify accepted tampered attr")
	}

	// Tamper: signature bit
	badSig := env
	badSig.Signature = bytes.Clone(env.Signature)
	badSig.Signature[0] ^= 0x01
	if err := badSig.Verify(); err == nil {
		t.Fatal("Verify accepted tampered signature")
	}

	// Tamper: short signature
	shortSig := env
	shortSig.Signature = env.Signature[:16]
	if err := shortSig.Verify(); err == nil {
		t.Fatal("Verify accepted short signature")
	}

	// Tamper: schema
	badSchema := env
	badSchema.Schema = "nexum/event/v2"
	if err := badSchema.Verify(); err == nil {
		t.Fatal("Verify accepted wrong schema")
	}

	// Tamper: swapped author
	otherPub, err := other.Public()
	if err != nil {
		t.Fatal(err)
	}
	badAuthor := env
	badAuthor.Author = otherPub
	if err := badAuthor.Verify(); err == nil {
		t.Fatal("Verify accepted swapped author")
	}

	// Invalid identity on Sign must fail cleanly without panicking.
	if _, err := Sign(nex.Identity{}, sampleRecord()); err == nil {
		t.Fatal("Sign accepted empty identity")
	}

	// Record fitting inside MaxEnvelopeBytes whose signed Envelope exceeds it must fail Sign.
	borderAttrs := make(map[string]string, 11)
	for i := 0; i < 10; i++ {
		borderAttrs[string(rune('a'+i))] = strings.Repeat("\x01", MaxValueLen) // ~1540 bytes each -> ~15400
	}
	borderAttrs["k"] = strings.Repeat("\x01", 120) // ~725 bytes -> ~16125; envelope adds ~280+ bytes -> > 16384
	borderRec := Record{Component: "comlink", Kind: "k", Action: "a", Attrs: borderAttrs}
	if err := borderRec.Validate(); err != nil {
		t.Fatalf("borderRec unexpectedly failed Record.Validate: %v", err)
	}
	if _, err := Sign(id, borderRec); err == nil {
		t.Fatal("Sign accepted envelope exceeding MaxEnvelopeBytes")
	}

	// Verify frozen JSON field order for Record.
	recJSON, err := json.Marshal(sampleRecord())
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{
		`"attrs":`, `"metrics":`, `"component":`, `"kind":`, `"action":`,
		`"outcome":`, `"codify_target":`, `"subject_digest":`, `"policy_digest":`,
		`"prev_digest":`, `"origin":`, `"seq":`, `"observed_at_unix_ms":`, `"count":`,
	}
	prevIdx := -1
	for _, key := range wantOrder {
		idx := bytes.Index(recJSON, []byte(key))
		if idx <= prevIdx {
			t.Fatalf("Record JSON key %s out of order in %s", key, recJSON)
		}
		prevIdx = idx
	}
}

func TestWireRoundTripAndErrors(t *testing.T) {
	id := newTestIdentity(t)
	env, err := Sign(id, sampleRecord())
	if err != nil {
		t.Fatal(err)
	}
	wire, err := MarshalWire(env)
	if err != nil {
		t.Fatalf("MarshalWire: %v", err)
	}
	if !bytes.HasPrefix(wire, []byte(WirePrefix)) {
		t.Fatalf("wire missing prefix %q", WirePrefix)
	}
	if len(wire) > len(WirePrefix)+MaxEnvelopeBytes {
		t.Fatalf("wire len %d exceeds cap", len(wire))
	}

	got, err := UnmarshalWire(wire)
	if err != nil {
		t.Fatalf("UnmarshalWire: %v", err)
	}
	if !reflect.DeepEqual(got, env) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, env)
	}

	// Bad prefix
	if _, err := UnmarshalWire(wire[len(WirePrefix):]); err == nil {
		t.Fatal("UnmarshalWire accepted missing prefix")
	}
	if _, err := UnmarshalWire([]byte("wrong/prefix\n{}")); err == nil {
		t.Fatal("UnmarshalWire accepted wrong prefix")
	}

	// Empty body
	if _, err := UnmarshalWire([]byte(WirePrefix)); err == nil {
		t.Fatal("UnmarshalWire accepted empty body")
	}

	// Trailing garbage
	for _, trail := range []string{" {}", " null", " 1", " garbage"} {
		if _, err := UnmarshalWire(append(bytes.Clone(wire), []byte(trail)...)); err == nil {
			t.Fatalf("UnmarshalWire accepted trailing %q", trail)
		}
	}

	// Unknown field at top level
	body := wire[len(WirePrefix):]
	unknownTop := bytes.Replace(body, []byte(`"schema":`), []byte(`"extra":1,"schema":`), 1)
	if _, err := UnmarshalWire(append([]byte(WirePrefix), unknownTop...)); err == nil {
		t.Fatal("UnmarshalWire accepted unknown top-level field")
	}

	// Unknown field inside record
	unknownRec := bytes.Replace(body, []byte(`"component":`), []byte(`"text":"secret","component":`), 1)
	if _, err := UnmarshalWire(append([]byte(WirePrefix), unknownRec...)); err == nil {
		t.Fatal("UnmarshalWire accepted unknown record field")
	}

	// Oversized wire payload
	oversized := append([]byte(WirePrefix), bytes.Repeat([]byte(" "), MaxEnvelopeBytes+1)...)
	if _, err := UnmarshalWire(oversized); err == nil {
		t.Fatal("UnmarshalWire accepted oversized payload")
	}

	// MarshalWire rejects tampered envelope
	tampered := env
	tampered.Signature = bytes.Clone(env.Signature)
	tampered.Signature[0] ^= 0xff
	if _, err := MarshalWire(tampered); err == nil {
		t.Fatal("MarshalWire accepted invalid envelope")
	}
}

func TestFariTextTokensRoundTripAndErrors(t *testing.T) {
	id := newTestIdentity(t)
	env, err := Sign(id, sampleRecord())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := EncodeFariTextTokens(env)
	if err != nil {
		t.Fatalf("EncodeFariTextTokens: %v", err)
	}
	if len(tokens) != len(raw) {
		t.Fatalf("token count = %d, want %d", len(tokens), len(raw))
	}
	for i, tok := range tokens {
		want := FariTextBase + uint16(raw[i])
		if tok != want {
			t.Fatalf("token[%d] = 0x%04x, want 0x%04x", i, tok, want)
		}
	}
	got, err := DecodeFariTextTokens(tokens)
	if err != nil {
		t.Fatalf("DecodeFariTextTokens: %v", err)
	}
	if !reflect.DeepEqual(got, env) {
		t.Fatalf("token round-trip mismatch:\ngot:  %+v\nwant: %+v", got, env)
	}

	// Empty
	if _, err := DecodeFariTextTokens(nil); err == nil {
		t.Fatal("DecodeFariTextTokens accepted empty slice")
	}
	// Oversized
	big := make([]uint16, MaxEnvelopeBytes+1)
	for i := range big {
		big[i] = FariTextBase + ' '
	}
	if _, err := DecodeFariTextTokens(big); err == nil {
		t.Fatal("DecodeFariTextTokens accepted oversized slice")
	}
	// Out-of-range tokens
	for _, bad := range []uint16{0x0000, FariTextBase - 1, FariTextBase + 0x100, 0xffff} {
		corrupt := append([]uint16(nil), tokens...)
		corrupt[0] = bad
		if _, err := DecodeFariTextTokens(corrupt); err == nil {
			t.Fatalf("DecodeFariTextTokens accepted out-of-range token 0x%04x", bad)
		}
	}
	// Trailing garbage in token stream
	trailing := append(append([]uint16(nil), tokens...), FariTextBase+'{', FariTextBase+'}')
	if _, err := DecodeFariTextTokens(trailing); err == nil {
		t.Fatal("DecodeFariTextTokens accepted trailing JSON value")
	}
	// WirePrefix-prefixed bytes are not valid token payloads (compact JSON only)
	prefixed := make([]uint16, 0, len(WirePrefix)+len(tokens))
	for i := 0; i < len(WirePrefix); i++ {
		prefixed = append(prefixed, FariTextBase+uint16(WirePrefix[i]))
	}
	prefixed = append(prefixed, tokens...)
	if _, err := DecodeFariTextTokens(prefixed); err == nil {
		t.Fatal("DecodeFariTextTokens accepted WirePrefix-prefixed payload")
	}
	// Encode rejects invalid envelope
	bad := env
	bad.Schema = ""
	if _, err := EncodeFariTextTokens(bad); err == nil {
		t.Fatal("EncodeFariTextTokens accepted invalid envelope")
	}
}

func TestRecordValidationFailures(t *testing.T) {
	tooManyAttrs := make(map[string]string, MaxAttrs+1)
	for i := 0; i <= MaxAttrs; i++ {
		tooManyAttrs[string(rune('a'+i))] = "v"
	}
	tooManyMetrics := make(map[string]int64, MaxMetrics+1)
	for i := 0; i <= MaxMetrics; i++ {
		tooManyMetrics[string(rune('a'+i))] = int64(i)
	}
	escapedHugeAttrs := make(map[string]string, MaxAttrs)
	for i := 0; i < MaxAttrs; i++ {
		// Each \x01 escapes to 6 bytes (\u0001), exceeding MaxEnvelopeBytes across 16 attrs.
		escapedHugeAttrs[string(rune('a'+i))] = strings.Repeat("\x01", MaxValueLen)
	}

	cases := []struct {
		name   string
		mutate func(*Record)
	}{
		{"empty_component", func(r *Record) { r.Component = "" }},
		{"uppercase_component", func(r *Record) { r.Component = "Comlink" }},
		{"leading_dash_component", func(r *Record) { r.Component = "-comlink" }},
		{"long_component", func(r *Record) { r.Component = strings.Repeat("a", MaxTokenLen+1) }},
		{"empty_kind", func(r *Record) { r.Kind = "" }},
		{"space_kind", func(r *Record) { r.Kind = "life cycle" }},
		{"empty_action", func(r *Record) { r.Action = "" }},
		{"newline_action", func(r *Record) { r.Action = "answer\n" }},
		{"bad_outcome", func(r *Record) { r.Outcome = "OK!" }},
		{"bad_codify_target", func(r *Record) { r.CodifyTarget = "_policy" }},
		{"bad_origin", func(r *Record) { r.Origin = "bad origin" }},
		{"short_subject_digest", func(r *Record) { r.SubjectDigest = "abcd" }},
		{"upper_subject_digest", func(r *Record) { r.SubjectDigest = strings.Repeat("A", 64) }},
		{"nonhex_policy_digest", func(r *Record) { r.PolicyDigest = strings.Repeat("g", 64) }},
		{"bad_prev_digest", func(r *Record) { r.PrevDigest = "not-genesis" }},
		{"too_many_attrs", func(r *Record) { r.Attrs = tooManyAttrs }},
		{"bad_attr_key", func(r *Record) { r.Attrs = map[string]string{"BadKey": "v"} }},
		{"empty_attr_key", func(r *Record) { r.Attrs = map[string]string{"": "v"} }},
		{"long_attr_value", func(r *Record) { r.Attrs = map[string]string{"k": strings.Repeat("x", MaxValueLen+1)} }},
		{"invalid_utf8_attr_value", func(r *Record) { r.Attrs = map[string]string{"k": string([]byte{0xff, 0xfe})} }},
		{"nul_attr_value", func(r *Record) { r.Attrs = map[string]string{"k": "a\x00b"} }},
		{"cr_attr_value", func(r *Record) { r.Attrs = map[string]string{"k": "a\rb"} }},
		{"lf_attr_value", func(r *Record) { r.Attrs = map[string]string{"k": "a\nb"} }},
		{"too_many_metrics", func(r *Record) { r.Metrics = tooManyMetrics }},
		{"bad_metric_key", func(r *Record) { r.Metrics = map[string]int64{"-bad": 1} }},
		{"negative_observed_at", func(r *Record) { r.ObservedAtUnixMs = -1 }},
		{"negative_count", func(r *Record) { r.Count = -1 }},
		{"oversized_escaped_record", func(r *Record) { r.Attrs = escapedHugeAttrs }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleRecord()
			tc.mutate(&r)
			if err := r.Validate(); err == nil {
				t.Fatalf("Validate succeeded for %s", tc.name)
			}
		})
	}

	// Minimal valid record (zero optional fields and zero timestamps/count).
	minRec := Record{Component: "a", Kind: "0", Action: "x_y.z:1/2-3"}
	if err := minRec.Validate(); err != nil {
		t.Fatalf("minimal record failed validation: %v", err)
	}
	// 64-hex PrevDigest is also valid.
	minRec.PrevDigest = strings.Repeat("9a", 32)
	if err := minRec.Validate(); err != nil {
		t.Fatalf("hex prev_digest failed validation: %v", err)
	}
}

func TestSanitizeAndObserverFunc(t *testing.T) {
	if got := SanitizeToken("  Comlink.Handset/Answer!  "); got != "comlink.handset/answer" {
		t.Fatalf("SanitizeToken = %q", got)
	}
	if got := SanitizeToken("___---foo   bar___"); got != "foo_bar" {
		t.Fatalf("SanitizeToken = %q", got)
	}
	if got := SanitizeToken("!!!"); got != "" {
		t.Fatalf("SanitizeToken(!!!) = %q, want empty", got)
	}
	if got := SanitizeToken(strings.Repeat("A", MaxTokenLen+20)); len(got) != MaxTokenLen {
		t.Fatalf("SanitizeToken len = %d, want %d", len(got), MaxTokenLen)
	}

	val := SanitizeValue("hello\r\nworld\x00\n" + string([]byte{0xff}) + "!")
	if val != "hello world !" {
		t.Fatalf("SanitizeValue = %q", val)
	}
	// Multi-byte UTF-8 boundary truncation.
	utf8Heavy := strings.Repeat("a", MaxValueLen-1) + "é"
	trunc := SanitizeValue(utf8Heavy)
	if len(trunc) > MaxValueLen || !utf8.ValidString(trunc) || trunc != strings.Repeat("a", MaxValueLen-1) {
		t.Fatalf("SanitizeValue utf8 boundary = %q (len=%d)", trunc, len(trunc))
	}

	var nilObs ObserverFunc
	nilObs.ObserveEvent(Record{Component: "c", Kind: "k", Action: "a"})

	var seen Record
	var obs Observer = ObserverFunc(func(r Record) { seen = r })
	obs.ObserveEvent(Record{Component: "c", Kind: "k", Action: "a"})
	if seen.Action != "a" {
		t.Fatalf("ObserverFunc did not deliver record: %+v", seen)
	}
}
