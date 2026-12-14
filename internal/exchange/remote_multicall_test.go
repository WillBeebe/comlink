package exchange_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestRemoteSwitchMultiCall128AndClosure(t *testing.T) {
	switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
	if switchPath == "" || codec == "" {
		t.Skip("real OTP/codec required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	t.Setenv("COMLINK_AGENT_RPS", "1024")
	t.Setenv("COMLINK_SWITCH_RPS", "4096")

	issuer, _ := circuit.NewIdentity()
	pub, _ := issuer.Public()
	roots := map[string]string{"mcall001": base64.StdEncoding.EncodeToString(pub.Signing)}

	var evMu sync.Mutex
	closedCalls := map[string]int{}
	closedRoutes := map[string]ownership.Route{}
	sayDelivered := map[string]int{}

	backend, err := exchange.NewRemoteSwitch(ctx, switchPath, codec, roots, func(_ context.Context, ep exchange.RemoteEndpoint, raw json.RawMessage) error {
		var event struct {
			Type   string         `json:"type"`
			Call   string         `json:"call"`
			Packet circuit.Packet `json:"packet"`
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			return err
		}
		evMu.Lock()
		defer evMu.Unlock()
		if event.Type == "closed" {
			if _, ok := ep.Calls[event.Call]; !ok {
				return fmt.Errorf("closed event missing call %s in ep.Calls=%v", event.Call, ep.Calls)
			}
			closedCalls[ep.Number+":"+event.Call]++
			closedRoutes[ep.Number+":"+event.Call] = ep.Route
		} else if event.Type == "say" {
			if _, ok := ep.Calls[event.Packet.Call]; !ok {
				return fmt.Errorf("say event missing call %s in ep.Calls=%v", event.Packet.Call, ep.Calls)
			}
			sayDelivered[ep.Number+":"+event.Packet.Call]++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	type party struct {
		id   circuit.Identity
		cred circuit.Credential
	}
	makeParty := func(idx int) party {
		id, _ := circuit.NewIdentity()
		p, _ := id.Public()
		num := fmt.Sprintf("mcall001%0120d", idx)
		cred, _ := circuit.Mint(issuer, num, p)
		return party{id: id, cred: cred}
	}

	hub := makeParty(0)
	const maxCalls = 128
	peers := make([]party, maxCalls)
	for i := range maxCalls {
		peers[i] = makeParty(i + 1)
	}

	type livePair struct {
		callID string
		peer   party
		route  ownership.Route
		state  circuit.State
		hubKey []byte
	}
	pairs := make([]livePair, maxCalls)

	var wg sync.WaitGroup
	errs := make(chan error, maxCalls)
	for i := range maxCalls {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			peer := peers[idx]
			route := ownership.Route{Partition: ownership.CircuitPartition(peer.cred.Number), Owner: "worker", Epoch: 1}
			hubEphem, _ := circuit.Ephemeral()
			peerEphem, _ := circuit.Ephemeral()
			dial := circuit.Packet{
				Kind: "comlink.circuit", Epoch: circuit.SessionEpoch("hub-session"),
				Call: circuit.RandomID(), From: hub.cred.Number, To: peer.cred.Number,
				Type: "dial", Seq: 1, Key: hubEphem.PublicKey().Bytes(),
			}
			dial.Sign(hub.id)
			permits := []ownership.Permit{
				{Owner: "home", Number: hub.cred.Number, Generation: 1, Route: route, PacketHash: dial.Hash(), Caller: dial.From, Callee: dial.To, MaxCalls: maxCalls},
				{Owner: "home", Number: peer.cred.Number, Generation: 1, Route: route, PacketHash: dial.Hash(), Caller: dial.From, Callee: dial.To, MaxCalls: 1},
			}
			if _, err := backend.Process(ctx, "home", ownership.Forward{Route: route, Credential: hub.cred, Recipient: peer.cred, Packet: dial, Permits: permits}); err != nil {
				errs <- fmt.Errorf("dial %d: %w", idx, err)
				return
			}
			state, err := circuit.Open(hub.cred, peer.cred, dial)
			if err != nil {
				errs <- err
				return
			}
			ans := circuit.Packet{
				Kind: "comlink.circuit", Epoch: dial.Epoch, Call: dial.Call,
				From: peer.cred.Number, To: hub.cred.Number, Type: "answer",
				Seq: 1, Previous: state.Head, Key: peerEphem.PublicKey().Bytes(),
			}
			ans.Sign(peer.id)
			ansPermits := []ownership.Permit{
				{Owner: "home", Number: peer.cred.Number, Generation: 1, Route: route, PacketHash: ans.Hash(), Caller: dial.From, Callee: dial.To, MaxCalls: 1},
				{Owner: "home", Number: hub.cred.Number, Generation: 1, Route: route, PacketHash: ans.Hash(), Caller: dial.From, Callee: dial.To, MaxCalls: maxCalls},
			}
			if _, err := backend.Process(ctx, "home", ownership.Forward{Route: route, Credential: peer.cred, Recipient: hub.cred, Packet: ans, Permits: ansPermits}); err != nil {
				errs <- fmt.Errorf("answer %d: %w", idx, err)
				return
			}
			state, err = circuit.Apply(state, ans)
			if err != nil {
				errs <- err
				return
			}
			key, err := circuit.Key(hubEphem, peerEphem.PublicKey().Bytes(), state)
			if err != nil {
				errs <- err
				return
			}
			pairs[idx] = livePair{callID: dial.Call, peer: peer, route: route, state: state, hubKey: key}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// 129th concurrent call on hub must fail with ErrFenced.
	extraPeer := makeParty(maxCalls + 1)
	extraRoute := ownership.Route{Partition: ownership.CircuitPartition(extraPeer.cred.Number), Owner: "worker", Epoch: 1}
	extraEphem, _ := circuit.Ephemeral()
	overDial := circuit.Packet{
		Kind: "comlink.circuit", Epoch: circuit.SessionEpoch("hub-session"),
		Call: circuit.RandomID(), From: hub.cred.Number, To: extraPeer.cred.Number,
		Type: "dial", Seq: 1, Key: extraEphem.PublicKey().Bytes(),
	}
	overDial.Sign(hub.id)
	overPermits := []ownership.Permit{
		{Owner: "home", Number: hub.cred.Number, Generation: 1, Route: extraRoute, PacketHash: overDial.Hash(), Caller: overDial.From, Callee: overDial.To, MaxCalls: maxCalls},
		{Owner: "home", Number: extraPeer.cred.Number, Generation: 1, Route: extraRoute, PacketHash: overDial.Hash(), Caller: overDial.From, Callee: overDial.To, MaxCalls: 1},
	}
	if _, err := backend.Process(ctx, "home", ownership.Forward{Route: extraRoute, Credential: hub.cred, Recipient: extraPeer.cred, Packet: overDial, Permits: overPermits}); err == nil {
		t.Fatal("129th concurrent call on RemoteSwitch succeeded")
	}

	// Send say across concurrent calls and ensure per-call routes & delivery succeed.
	for _, idx := range []int{0, 63, 127} {
		lp := pairs[idx]
		say := circuit.Packet{
			Kind: "comlink.circuit", Epoch: lp.state.Dial.Epoch, Call: lp.callID,
			From: hub.cred.Number, To: lp.peer.cred.Number, Type: "say", Seq: 2, Previous: lp.state.Head,
		}
		if err := circuit.Seal(lp.hubKey, []byte("multicall say"), &say, hub.id); err != nil {
			t.Fatal(err)
		}
		permits := []ownership.Permit{
			{Owner: "home", Number: hub.cred.Number, Generation: 1, Route: lp.route, PacketHash: say.Hash(), Caller: hub.cred.Number, Callee: lp.peer.cred.Number, MaxCalls: maxCalls},
			{Owner: "home", Number: lp.peer.cred.Number, Generation: 1, Route: lp.route, PacketHash: say.Hash(), Caller: hub.cred.Number, Callee: lp.peer.cred.Number, MaxCalls: 1},
		}
		if _, err := backend.Process(ctx, "home", ownership.Forward{Route: lp.route, Credential: hub.cred, Recipient: lp.peer.cred, Packet: say, Permits: permits}); err != nil {
			t.Fatalf("say on call %d failed: %v", idx, err)
		}
		lp.state, _ = circuit.Apply(lp.state, say)
		pairs[idx] = lp
	}

	// Hangup call 0 while keeping calls 1..127 live; verify closed event delivers for call 0.
	lp0 := pairs[0]
	hang0 := circuit.Packet{
		Kind: "comlink.circuit", Epoch: lp0.state.Dial.Epoch, Call: lp0.callID,
		From: hub.cred.Number, To: lp0.peer.cred.Number, Type: "hangup", Seq: 3, Previous: lp0.state.Head,
	}
	hang0.Sign(hub.id)
	hangPermits := []ownership.Permit{
		{Owner: "home", Number: hub.cred.Number, Generation: 1, Route: lp0.route, PacketHash: hang0.Hash(), Caller: hub.cred.Number, Callee: lp0.peer.cred.Number, MaxCalls: maxCalls},
		{Owner: "home", Number: lp0.peer.cred.Number, Generation: 1, Route: lp0.route, PacketHash: hang0.Hash(), Caller: hub.cred.Number, Callee: lp0.peer.cred.Number, MaxCalls: 1},
	}
	if _, err := backend.Process(ctx, "home", ownership.Forward{Route: lp0.route, Credential: hub.cred, Recipient: lp0.peer.cred, Packet: hang0, Permits: hangPermits}); err != nil {
		t.Fatalf("hangup call 0 failed: %v", err)
	}

	var sayAndCloseOK bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		evMu.Lock()
		cHub := closedCalls[hub.cred.Number+":"+lp0.callID]
		cPeer := closedCalls[lp0.peer.cred.Number+":"+lp0.callID]
		s0 := sayDelivered[peers[0].cred.Number+":"+pairs[0].callID]
		s63 := sayDelivered[peers[63].cred.Number+":"+pairs[63].callID]
		s127 := sayDelivered[peers[127].cred.Number+":"+pairs[127].callID]
		r0 := closedRoutes[hub.cred.Number+":"+lp0.callID]
		evMu.Unlock()
		if cHub >= 1 && cPeer >= 1 && s0 == 1 && s63 == 1 && s127 == 1 && r0 == lp0.route {
			sayAndCloseOK = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sayAndCloseOK {
		t.Fatalf("timed out waiting for say deliveries and hangup closed event on call 0")
	}

	// Verify call 127 still works after call 0 hung up.
	lp127 := pairs[127]
	say2 := circuit.Packet{
		Kind: "comlink.circuit", Epoch: lp127.state.Dial.Epoch, Call: lp127.callID,
		From: hub.cred.Number, To: lp127.peer.cred.Number, Type: "say", Seq: 3, Previous: lp127.state.Head,
	}
	if err := circuit.Seal(lp127.hubKey, []byte("still live after call 0 hangup"), &say2, hub.id); err != nil {
		t.Fatal(err)
	}
	permits127 := []ownership.Permit{
		{Owner: "home", Number: hub.cred.Number, Generation: 1, Route: lp127.route, PacketHash: say2.Hash(), Caller: hub.cred.Number, Callee: lp127.peer.cred.Number, MaxCalls: maxCalls},
		{Owner: "home", Number: lp127.peer.cred.Number, Generation: 1, Route: lp127.route, PacketHash: say2.Hash(), Caller: hub.cred.Number, Callee: lp127.peer.cred.Number, MaxCalls: 1},
	}
	if _, err := backend.Process(ctx, "home", ownership.Forward{Route: lp127.route, Credential: hub.cred, Recipient: lp127.peer.cred, Packet: say2, Permits: permits127}); err != nil {
		t.Fatalf("concurrent call 127 broke after call 0 hangup: %v", err)
	}

	// Invalidate hub: must emit "closed" for all remaining 127 active calls BEFORE deleting sessions.
	if err := backend.Invalidate(ctx, ownership.Invalidation{Owner: "home", Number: hub.cred.Number, Minimum: 2}); err != nil {
		t.Fatalf("Invalidate failed: %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		evMu.Lock()
		allClosed := true
		for i := range maxCalls {
			if closedCalls[hub.cred.Number+":"+pairs[i].callID] == 0 {
				allClosed = false
				break
			}
		}
		evMu.Unlock()
		if allClosed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	evMu.Lock()
	for i := range maxCalls {
		if closedCalls[hub.cred.Number+":"+pairs[i].callID] == 0 {
			evMu.Unlock()
			t.Fatalf("missing closed emission for call %d (%s) after Invalidate", i, pairs[i].callID)
		}
	}
	evMu.Unlock()

	// Verify DiscardPartition cleanly closes remaining peer registrations in a partition.
	if err := backend.DiscardPartition(ctx, pairs[1].route.Partition); err != nil {
		t.Fatalf("DiscardPartition failed: %v", err)
	}
}
