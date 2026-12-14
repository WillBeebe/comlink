package exchange

import (
	"context"
	"errors"
	"testing"

	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestPacketResultOutcomeContract(t *testing.T) {
	dial := circuit.Packet{Call: "call-1", Seq: 1, Type: "dial"}
	_, out, err := packetResult(dial, []byte(`{"id":"call-1","phase":"ringing"}`), nil)
	env, ok := out.(delivery.Envelope)
	if err != nil || !ok || env.Outcome != delivery.SwitchAccepted || env.Call != "call-1" || env.Seq != 1 {
		t.Fatalf("dial ack %+v %v", out, err)
	}
	_, out, err = packetResult(circuit.Packet{Call: "call-1", Seq: 2, Type: "say"}, []byte(`{"id":"call-1","phase":"accepted"}`), nil)
	env, ok = out.(delivery.Envelope)
	if err != nil || !ok || env.Outcome != delivery.SwitchAccepted {
		t.Fatalf("say ack %+v %v", out, err)
	}
	res, out, err := packetResult(circuit.Packet{Call: "call-1", Seq: 2, Type: "say"}, []byte(`{"id":"other","phase":"accepted"}`), nil)
	env, ok = out.(delivery.Envelope)
	if err != nil || res == nil || !res.IsError || !ok || env.Outcome != delivery.Unknown {
		t.Fatalf("mismatched call %+v %v", out, err)
	}
	res, out, err = packetResult(dial, nil, errors.New("not a circuit participant"))
	env, ok = out.(delivery.Envelope)
	if err != nil || res == nil || !res.IsError || !ok || env.Outcome != delivery.Refused || env.Reason != "not a circuit participant" {
		t.Fatalf("refused %+v %v", out, err)
	}
	res, out, err = packetResult(dial, nil, context.Canceled)
	env, ok = out.(delivery.Envelope)
	if err != nil || res == nil || !res.IsError || !ok || env.Outcome != delivery.Unknown {
		t.Fatalf("canceled %+v %v", out, err)
	}
	if matchingSwitchAck([]byte(`{"id":"call-1","phase":"ringing"}`), circuit.Packet{Call: "call-1", Type: "say"}) {
		t.Fatal("say accepted a ringing ack")
	}
	if !matchingSwitchAck([]byte(`{"id":"call-1","phase":"accepted"}`), circuit.Packet{Call: "call-1", Type: "agree"}) {
		t.Fatal("agree rejected an accepted ack")
	}
	if matchingSwitchAck([]byte(`{"id":"call-1","phase":"ringing"}`), circuit.Packet{Call: "call-1", Type: "agree"}) {
		t.Fatal("agree accepted a ringing ack")
	}
}
