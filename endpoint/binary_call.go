package endpoint

import (
	"context"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/nex"
)

// BinaryCall binds submissions to one answered call and one binary v2 channel.
// Ready reports current availability. SendData checks again on each frame.
// The caller still owns the phone and must authorize application operations.
type BinaryCall = interface {
	Ready() bool
	SendData(context.Context, []byte) (delivery.Envelope, error)
}

type binaryCall struct {
	phone *Phone
	id    string
	peer  string
	live  *liveCall
	dc    *callDataChannel
}

// BindBinaryCall checks an independently trusted remote handset owner.
// Set enable only after negotiating binary v2 with the peer. Otherwise the
// channel must already be enabled. A hangup or disable retires this binding,
// even if a later call or channel reuses the same ID.
func (p *Phone) BindBinaryCall(call string, peer nex.Public, enable bool) (BinaryCall, error) {
	if p == nil || call == "" || peer.Validate() != nil {
		return nil, circuit.ErrInvalid
	}
	id := peer.ID()
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.calls[call]
	got, _, err := p.acceptedPeerLocked(c)
	if err != nil || got.ID() != id || !p.Connected() {
		return nil, circuit.ErrInvalid
	}
	if enable {
		p.enableBinaryLocked(call, c)
	}
	if c.dc == nil {
		return nil, ErrDataChannelClosed
	}
	return &binaryCall{phone: p, id: call, peer: id, live: c, dc: c.dc}, nil
}

func (b *binaryCall) Ready() bool {
	p := b.phone
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.Connected() || p.calls[b.id] != b.live || b.live.dc != b.dc {
		return false
	}
	got, _, err := p.acceptedPeerLocked(b.live)
	return err == nil && got.ID() == b.peer
}

func (b *binaryCall) SendData(ctx context.Context, payload []byte) (delivery.Envelope, error) {
	if !b.Ready() {
		env := delivery.Local(delivery.CallClosed, b.id, 0, ErrDataChannelClosed)
		return env, delivery.Wrap(env, ErrDataChannelClosed)
	}
	return b.phone.sendDataV2(ctx, b.id, b.live, b.dc, payload)
}
