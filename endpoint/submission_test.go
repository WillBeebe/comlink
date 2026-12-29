package endpoint

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/delivery"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/nexum/v3/circuit"
)

type submissionRig struct {
	ctx              context.Context
	a, b             *Phone
	aEvents, bEvents chan Event
	url, token       string
}

func newSubmissionRig(t *testing.T, wrap func(http.Handler) http.Handler) *submissionRig {
	t.Helper()
	codec, switchPath := os.Getenv("COMLINK_TEST_CODEC"), os.Getenv("COMLINK_TEST_SWITCH")
	if codec == "" || switchPath == "" {
		t.Skip("COMLINK_TEST_CODEC and COMLINK_TEST_SWITCH required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	identities := newReceiveRig(t)
	g, err := exchange.New(ctx, switchPath, codec, identities.caller.Config.Roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	r := &submissionRig{ctx: ctx, token: circuit.RandomID(), aEvents: make(chan Event, 32), bEvents: make(chan Event, 32)}
	handler := g.Handler(r.token)
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	r.url = server.URL + "/mcp"
	r.a, err = Connect(ctx, identities.caller.Config, r.url, r.token, "", func(e Event) { r.aEvents <- e })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.a.Close)
	r.b, err = Connect(ctx, identities.callee.Config, r.url, r.token, "", func(e Event) { r.bEvents <- e })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.b.Close)
	return r
}

func (r *submissionRig) wait(t *testing.T, events <-chan Event, kind, id string) Event {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case event := <-events:
			if event.Type == kind && (id == "" || event.Call == id) {
				return event
			}
		case <-deadline.C:
			t.Fatalf("missing %s after failed submission", kind)
		case <-r.ctx.Done():
			t.Fatal("submission test exceeded its deadline")
		}
	}
}

// This injects one HTTP refusal; the real OTP admission suite tests the token
// buckets. Circuit establishment, encrypted submission and peer teardown are
// real, without assuming the test machine can generate a particular rate.
func TestSubmissionInjectedAdmissionRefusalClosesBothEndpoints(t *testing.T) {
	var injected atomic.Bool
	refusedPacket := make(chan circuit.Packet, 1)
	r := newSubmissionRig(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodPost {
				next.ServeHTTP(w, request)
				return
			}
			raw, err := io.ReadAll(request.Body)
			if err != nil {
				http.Error(w, "test request unavailable", http.StatusBadRequest)
				return
			}
			_ = request.Body.Close()
			request.Body = io.NopCloser(bytes.NewReader(raw))
			var call struct {
				Params struct {
					Name      string `json:"name"`
					Arguments struct {
						Packet circuit.Packet `json:"packet"`
					} `json:"arguments"`
				} `json:"params"`
			}
			if json.Unmarshal(raw, &call) == nil && call.Params.Name == "say" && injected.CompareAndSwap(false, true) {
				refusedPacket <- call.Params.Arguments.Packet
				http.Error(w, "injected admission refusal", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, request)
		})
	})
	id, err := r.a.Dial(r.ctx, r.b.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	r.wait(t, r.bEvents, "ring", id)
	if err := r.b.Act(r.ctx, id, "answer", ""); err != nil {
		t.Fatal(err)
	}
	r.wait(t, r.aEvents, "answer", id)
	r.a.mu.Lock()
	state := r.a.calls[id].State
	key := r.a.calls[id].Key
	r.a.mu.Unlock()
	if env, err := r.a.ActSubmission(r.ctx, id, "say", "valid encrypted speech subject to admission"); err == nil || env.Outcome != delivery.Refused {
		t.Fatalf("injected admission refusal reported %v %v", env, err)
	}
	select {
	case packet := <-refusedPacket:
		if _, err := circuit.Apply(state, packet); err != nil {
			t.Fatal("injected refusal did not intercept a valid signed speech packet")
		}
	default:
		t.Fatal("valid speech did not reach the injected admission refusal")
	}
	if r.a.Connected() {
		t.Fatal("failed submission retained a usable local session")
	}
	for _, b := range key {
		if b != 0 {
			t.Fatal("failed submission retained the circuit key")
		}
	}
	r.wait(t, r.aEvents, "closed", id)
	r.wait(t, r.aEvents, "disconnected", "")
	r.wait(t, r.bEvents, "closed", id)
	// A fresh caller can reach the same peer immediately after cleanup.
	freshEvents := make(chan Event, 8)
	fresh, err := Connect(r.ctx, r.a.Config, r.url, r.token, "", func(e Event) { freshEvents <- e })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	next, err := fresh.Dial(r.ctx, r.b.Config.Credential.Number)
	if err != nil {
		t.Fatalf("failed submission stranded peer busy: %v", err)
	}
	r.wait(t, r.bEvents, "ring", next)
	if err := r.b.Act(r.ctx, next, "reject", ""); err != nil {
		t.Fatal(err)
	}
}

func TestSubmissionCanceledDialClosesRemoteAcceptedRequest(t *testing.T) {
	r := newSubmissionRig(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodPost {
				next.ServeHTTP(w, request)
				return
			}
			raw, err := io.ReadAll(request.Body)
			if err != nil {
				http.Error(w, "test request unavailable", 400)
				return
			}
			_ = request.Body.Close()
			request.Body = io.NopCloser(bytes.NewReader(raw))
			var call struct {
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if json.Unmarshal(raw, &call) == nil && call.Params.Name == "dial" {
				// The real switch opens the circuit, but its acknowledgment is
				// withheld until the endpoint cancels its local RPC.
				next.ServeHTTP(httptest.NewRecorder(), request)
				<-request.Context().Done()
				return
			}
			next.ServeHTTP(w, request)
		})
	})
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := r.a.Dial(ctx, r.b.Config.Credential.Number)
		result <- err
	}()
	ring := r.wait(t, r.bEvents, "ring", "")
	cancel()
	select {
	case err := <-result:
		if err == nil || r.a.Connected() || delivery.From(err).Outcome != delivery.Unknown {
			t.Fatalf("ambiguous dial did not fail-stop as unknown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dial cancellation blocked on remote cleanup")
	}
	r.wait(t, r.aEvents, "closed", ring.Call)
	r.wait(t, r.aEvents, "disconnected", "")
	r.wait(t, r.bEvents, "closed", ring.Call)
}

func TestSubmissionNotSubmittedKeepsSession(t *testing.T) {
	r := newSubmissionRig(t, nil)
	id, err := r.a.Dial(r.ctx, r.b.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	r.wait(t, r.bEvents, "ring", id)
	env, err := r.a.DialSubmission(r.ctx, r.b.Config.Credential.Number)
	if err == nil || env.Outcome != delivery.NotSubmitted || !r.a.Connected() {
		t.Fatalf("busy dial %v %v connected=%v", env, err, r.a.Connected())
	}
	if err := r.a.Act(r.ctx, id, "say", "too early"); err == nil || delivery.From(err).Outcome != delivery.NotSubmitted || !r.a.Connected() {
		t.Fatal("premature say retired the session")
	}
	if err := r.b.Act(r.ctx, id, "reject", ""); err != nil {
		t.Fatal(err)
	}
}

func TestSubmissionUnknownDoesNotReplaySay(t *testing.T) {
	var says atomic.Int32
	r := newSubmissionRig(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodPost {
				next.ServeHTTP(w, request)
				return
			}
			raw, err := io.ReadAll(request.Body)
			if err != nil {
				http.Error(w, "test request unavailable", 400)
				return
			}
			_ = request.Body.Close()
			request.Body = io.NopCloser(bytes.NewReader(raw))
			var call struct {
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if json.Unmarshal(raw, &call) == nil && call.Params.Name == "say" {
				says.Add(1)
				next.ServeHTTP(httptest.NewRecorder(), request)
				<-request.Context().Done()
				return
			}
			next.ServeHTTP(w, request)
		})
	})
	id, err := r.a.Dial(r.ctx, r.b.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	r.wait(t, r.bEvents, "ring", id)
	if err := r.b.Act(r.ctx, id, "answer", ""); err != nil {
		t.Fatal(err)
	}
	r.wait(t, r.aEvents, "answer", id)
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	done := make(chan delivery.Envelope, 1)
	go func() {
		env, _ := r.a.ActSubmission(ctx, id, "say", "must not replay")
		done <- env
	}()
	deadline := time.Now().Add(2 * time.Second)
	for says.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if says.Load() == 0 {
		t.Fatal("say never reached the withheld acknowledgment")
	}
	cancel()
	select {
	case env := <-done:
		if env.Outcome != delivery.Unknown || r.a.Connected() {
			t.Fatalf("lost say ack %v connected=%v", env, r.a.Connected())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("unknown say blocked")
	}
	if _, err := r.a.ActSubmission(r.ctx, id, "say", "automatic replay"); err == nil || says.Load() != 1 {
		t.Fatalf("unknown outcome replayed say: %v count=%d", err, says.Load())
	}
}

func TestSubmissionRestartRequiresFreshCall(t *testing.T) {
	codec, switchPath := os.Getenv("COMLINK_TEST_CODEC"), os.Getenv("COMLINK_TEST_SWITCH")
	if codec == "" || switchPath == "" {
		t.Skip("COMLINK_TEST_CODEC and COMLINK_TEST_SWITCH required")
	}
	r := newSubmissionRig(t, nil)
	id, err := r.a.Dial(r.ctx, r.b.Config.Credential.Number)
	if err != nil {
		t.Fatal(err)
	}
	r.wait(t, r.bEvents, "ring", id)
	if err := r.b.Act(r.ctx, id, "answer", ""); err != nil {
		t.Fatal(err)
	}
	r.wait(t, r.aEvents, "answer", id)
	cfgA, cfgB, token := r.a.Config, r.b.Config, r.token
	r.a.Close()
	r.b.Close()
	g, err := exchange.New(r.ctx, switchPath, codec, cfgA.Roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	server := httptest.NewServer(g.Handler(token))
	t.Cleanup(server.Close)
	freshEvents := make(chan Event, 8)
	fresh, err := Connect(r.ctx, cfgA, server.URL+"/mcp", token, "", func(e Event) { freshEvents <- e })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	if env, err := fresh.ActSubmission(r.ctx, id, "say", "old call"); err == nil || env.Outcome != delivery.NotSubmitted {
		t.Fatalf("resumed old call after restart: %v %v", env, err)
	}
	peerEvents := make(chan Event, 8)
	peer, err := Connect(r.ctx, cfgB, server.URL+"/mcp", token, "", func(e Event) { peerEvents <- e })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	next, err := fresh.Dial(r.ctx, cfgB.Credential.Number)
	if err != nil || next == id {
		t.Fatalf("fresh dial after restart: %v %s", err, next)
	}
	select {
	case event := <-peerEvents:
		if event.Type != "ring" || event.Call != next {
			t.Fatalf("fresh ring %+v", event)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fresh call did not ring after restart")
	}
}

func TestSubmissionFailureCallbackCanReenterOperation(t *testing.T) {
	rig := newReceiveRig(t)
	p := rig.caller
	p.notify = func(e Event) {
		if p.Connected() {
			t.Error("callback preceded disconnection")
		}
		if err := p.Act(context.Background(), rig.state.ID, "hangup", ""); err == nil {
			t.Error("callback revived a discarded call")
		}
		p.Close()
	}
	done := make(chan struct{})
	go func() {
		p.operations.Lock()
		p.finishOperation(true)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("failure callback retained the operation mutex")
	}
}
