package exchange_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/comlink/internal/ownership"
	"github.com/WillBeebe/nexum/v3/circuit"
)

// Exercise the OTP adapter directly; paired grant authentication is covered by
// the public routing fixture. A canceled operation must finish session fencing
// without poisoning another partition on the same worker.
func TestRemoteDeadlineAndDeliveryFailureStayWithinCircuit(t *testing.T) {
	for _, mode := range []string{"deadline", "delivery"} {
		t.Run(mode, func(t *testing.T) {
			switchPath, codec := os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC")
			if switchPath == "" || codec == "" {
				t.Skip("real OTP/codec required")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			issuer, _ := circuit.NewIdentity()
			pub, _ := issuer.Public()
			entered, release := make(chan struct{}), make(chan struct{})
			var inject atomic.Bool
			inject.Store(true)
			backend, err := exchange.NewRemoteSwitch(ctx, switchPath, codec, map[string]string{"failure0": base64.StdEncoding.EncodeToString(pub.Signing)}, func(_ context.Context, _ exchange.RemoteEndpoint, raw json.RawMessage) error {
				var event struct {
					Type string `json:"type"`
				}
				json.Unmarshal(raw, &event)
				if event.Type == "ring" && inject.Swap(false) {
					if mode == "deadline" {
						close(entered)
						<-release
					}
					return errors.New("synthetic delivery failure")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			frame := func(pair int) ownership.Forward {
				a, _ := circuit.NewIdentity()
				b, _ := circuit.NewIdentity()
				ap, _ := a.Public()
				bp, _ := b.Public()
				ac, _ := circuit.Mint(issuer, fmt.Sprintf("failure0%0120d", pair*2), ap)
				bc, _ := circuit.Mint(issuer, fmt.Sprintf("failure0%0120d", pair*2+1), bp)
				key, _ := circuit.Ephemeral()
				packet := circuit.Packet{Kind: "comlink.circuit", Epoch: circuit.SessionEpoch("synthetic"), Call: circuit.RandomID(), From: ac.Number, To: bc.Number, Type: "dial", Seq: 1, Key: key.PublicKey().Bytes()}
				packet.Sign(a)
				route := ownership.Route{Partition: ownership.CircuitPartition(ac.Number), Owner: "worker", Epoch: 1}
				permits := []ownership.Permit{{Owner: "home", Number: ac.Number, Generation: 1, Caller: ac.Number, Callee: bc.Number}, {Owner: "home", Number: bc.Number, Generation: 1, Caller: ac.Number, Callee: bc.Number}}
				return ownership.Forward{Route: route, Credential: ac, Recipient: bc, Packet: packet, Permits: permits}
			}
			op, stop := context.WithCancel(ctx)
			defer stop()
			failed := frame(1)
			done := make(chan error, 1)
			go func() { _, e := backend.Process(op, "home", failed); done <- e }()
			if mode == "deadline" {
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				stop()
				select {
				case e := <-done:
					t.Fatal("released fence before callback/OTP disconnect", e)
				case <-time.After(30 * time.Millisecond):
				}
				close(release)
			}
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("failed delivery accepted")
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if err = backend.Ready(ctx); err != nil {
				t.Fatal("unrelated partitions poisoned", err)
			}
			if _, err = backend.Process(ctx, "home", frame(2)); err != nil {
				t.Fatal("unrelated circuit failed", err)
			}
		})
	}
}
