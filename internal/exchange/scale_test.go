package exchange_test

// Explicit opt-in benchmark of the real Go bridge, OTP switch, per-call actors,
// Nex signature validation and encrypted delivery. Optional public mode adds
// the actual HTTP MCP handler and authority, with local test-only quota overrides.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/comlink/internal/authority"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/delivery"
	"github.com/WillBeebe/comlink/internal/exchange"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestEncryptedSwitchScale(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("COMLINK_SCALE_AGENTS"))
	if n == 0 {
		t.Skip("opt-in: COMLINK_SCALE_AGENTS and real switch/codec required")
	}
	if n < 2 || n > 1000000 || n%2 != 0 {
		t.Fatal("even agent count required, <=1000000")
	}
	rounds := 10
	if raw := os.Getenv("COMLINK_SCALE_ROUNDS"); raw != "" {
		rounds, _ = strconv.Atoi(raw)
	}
	if rounds < 1 {
		t.Fatal("positive rounds required")
	}

	checkpoint := func(phase string, extra map[string]any) {
		extra["phase"] = phase
		extra["agents"] = n
		if path := os.Getenv("COMLINK_SCALE_EVIDENCE"); path != "" {
			raw, _ := json.Marshal(extra)
			if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	checkpoint("starting", map[string]any{})
	cohorts, _ := strconv.Atoi(os.Getenv("COMLINK_SCALE_COHORTS"))
	if cohorts == 0 {
		cohorts = 1
	}
	waitMeanMS, _ := strconv.Atoi(os.Getenv("COMLINK_SCALE_WAIT_MEAN_MS"))
	if cohorts < 1 || cohorts > 4 || n%(2*cohorts) != 0 || waitMeanMS < 0 || waitMeanMS > 10000 {
		t.Fatal("invalid cohort count or wait mean")
	}
	soakSeconds, _ := strconv.Atoi(os.Getenv("COMLINK_SCALE_SOAK_SECONDS"))
	if soakSeconds < 0 || soakSeconds > 1200 {
		t.Fatal("soak seconds must be 0..1200")
	}
	timeoutSeconds := 600 + soakSeconds
	if raw := os.Getenv("COMLINK_SCALE_TIMEOUT_SECONDS"); raw != "" {
		timeoutSeconds, _ = strconv.Atoi(raw)
		if timeoutSeconds < 1 || timeoutSeconds > 1800 {
			t.Fatal("timeout seconds must be 1..1800")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds)*time.Second)
	defer cancel()
	type endpoint struct {
		id         circuit.Identity
		credential circuit.Credential
		session    string
		public     *acceptanceAgent
		subscriber string
		events     chan acceptanceEvent
	}
	eps := make([]endpoint, n)
	receivers := make(map[string]chan acceptanceEvent, n)
	for i := range eps {
		eps[i].session = fmt.Sprintf("scale-%d", i)
		eps[i].events = make(chan acceptanceEvent, 4)
		receivers[eps[i].session] = eps[i].events
	}

	remoteURL := os.Getenv("COMLINK_SCALE_REMOTE_URL")
	var clientTransport http.RoundTripper = http.DefaultTransport
	if remoteURL != "" {
		clientTransport = remoteScaleTransport(t)
	}
	sameHost := remoteURL == "" && os.Getenv("COMLINK_SCALE_REMOTE_CORE") == ""
	if u, e := url.Parse(remoteURL); e == nil && net.ParseIP(u.Hostname()).IsLoopback() {
		sameHost = true
	}
	publicMode := os.Getenv("COMLINK_SCALE_PUBLIC") == "1" || remoteURL != ""
	mother, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var bridge *exchange.Bridge
	var authStore *authority.Authority
	var audience string
	var server *httptest.Server
	var gateway *exchange.Gateway
	var operation func(circuit.Identity, string, string, *admission.CallPolicy) admission.Enrollment
	if remoteURL != "" {
		audience = remoteURL
		operation = remoteScaleOperation(t, ctx, audience)
	} else if publicMode {
		server = httptest.NewUnstartedServer(nil)
		audience = "http://" + server.Listener.Addr().String() + "/mcp"
		authStore, err = authority.Open(filepath.Join(t.TempDir(), "authority"), authority.Config{Issuer: mother, Prefix: "scale000", Audience: audience, MaxSubscribers: n}, true)
		if err != nil {
			t.Fatal(err)
		}
		defer authStore.Close()
		gateway, err = exchange.New(ctx, os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC"), authStore.Roots())
		if err != nil {
			t.Fatal(err)
		}
		defer gateway.Close()
		bridge = gateway.Bridge
		limits := exchange.DefaultPublicRateLimits()
		limits.MaxSessions = n
		limits.MaxPeerSessions = n
		limits.TotalRPS = 1000000
		limits.MCPRPS = 1000000
		limits.PeerRPS = 1000000
		limits.AgentRPS = 1000000
		limits.InitializeRPS = 1000000
		limits.InitializePeerRPS = 1000000
		limits.MaxRequests = n
		limits.MaxPeerRequests = n
		server.Config.Handler, err = gateway.PublicHandlerWithLimits(authStore, limits)
		if err != nil {
			t.Fatal(err)
		}
		server.Start()
		defer server.Close()
		operation = func(id circuit.Identity, purpose, subscriber string, policy *admission.CallPolicy) admission.Enrollment {
			req, e := admission.Request(id, purpose, subscriber, audience, policy, time.Now())
			if e != nil {
				t.Fatal(e)
			}
			challenge, e := authStore.Challenge(ctx, req)
			if e != nil {
				t.Fatal(e)
			}
			complete, e := admission.Approve(id, challenge, audience, authStore.Roots(), time.Now())
			if e != nil {
				t.Fatal(e)
			}
			out, e := authStore.Complete(ctx, complete)
			if e != nil {
				t.Fatal(e)
			}
			return out
		}
	} else {
		bridge, err = exchange.Start(ctx, os.Getenv("COMLINK_TEST_SWITCH"), os.Getenv("COMLINK_TEST_CODEC"), func(session string, raw json.RawMessage) {
			var ev acceptanceEvent
			if json.Unmarshal(raw, &ev) == nil && ev.Type != "closed" {
				select {
				case receivers[session] <- ev:
				case <-ctx.Done():
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer bridge.Close()
	}
	started := time.Now()
	checkpoint("registering", map[string]any{})
	for i := range eps {
		if i > 0 && i%65536 == 0 {
			t.Logf("registration_progress=%d elapsed_s=%.3f", i, time.Since(started).Seconds())
			checkpoint("registering", map[string]any{"registered": i, "registration_s": time.Since(started).Seconds()})
		}
		ep := &eps[i]
		ep.id, err = circuit.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if publicMode {
			out := operation(ep.id, "enroll", "", nil)
			ep.credential = out.Credential
			ep.subscriber = out.SubscriberID
		} else {
			pub, e := ep.id.Public()
			if e != nil {
				t.Fatal(e)
			}
			ep.credential, err = circuit.Mint(mother, fmt.Sprintf("scale000%0120d", i), pub)
			if err != nil {
				t.Fatal(err)
			}
			_, err = bridge.Call(ctx, map[string]any{"op": "register", "session": ep.session, "credential": ep.credential})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if publicMode {
		for i := range eps {
			ep := &eps[i]
			operation(ep.id, "policy", ep.subscriber, &admission.CallPolicy{Incoming: true, Allowed: []string{eps[i^1].credential.Number}, Blocked: []string{}})
			token := operation(ep.id, "access", ep.subscriber, nil).AccessToken
			client := mcp.NewClient(&mcp.Implementation{Name: "scale-fixture", Version: "1"}, &mcp.ClientOptions{KeepAlive: 10 * time.Second, LoggingMessageHandler: func(_ context.Context, r *mcp.LoggingMessageRequest) {
				if r.Params.Logger != "comlink.events" {
					return
				}
				raw, _ := json.Marshal(r.Params.Data)
				var ev acceptanceEvent
				if json.Unmarshal(raw, &ev) == nil && ev.Type != "closed" {
					select {
					case ep.events <- ev:
					case <-ctx.Done():
					}
				}
			}})
			wire := &acceptanceWire{base: clientTransport, token: token}
			session, e := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: audience, HTTPClient: &http.Client{Transport: wire}}, nil)
			if e != nil {
				t.Fatal("connect", i, e)
			}
			defer session.Close()
			ep.session = session.ID()
			ep.public = &acceptanceAgent{identity: ep.id, credential: ep.credential, session: session, events: ep.events}
			if e = session.SetLoggingLevel(ctx, &mcp.SetLoggingLevelParams{Level: "info"}); e != nil {
				t.Fatal(e)
			}
			if e = acceptanceTool(ctx, ep.public, "register", map[string]any{"credential": ep.credential, "proof": circuit.RegistrationProof(ep.id, session.ID())}, nil); e != nil {
				t.Fatal("register", i, e)
			}
		}
	}
	registrationSeconds := time.Since(started).Seconds()
	t.Logf("registered=%d elapsed_s=%.3f", n, registrationSeconds)
	checkpoint("opening_calls", map[string]any{"registered": n, "registration_s": registrationSeconds})
	type activeCall struct {
		state circuit.State
		key   []byte
	}
	calls := make([]activeCall, n/2)
	submit := func(ep *endpoint, p circuit.Packet) (json.RawMessage, error) {
		if publicMode {
			var raw json.RawMessage
			err := acceptanceTool(ctx, ep.public, p.Type, map[string]any{"packet": p}, &raw)
			return raw, err
		}
		return bridge.Call(ctx, map[string]any{"op": "packet", "session": ep.session, "epoch": circuit.SessionEpoch(ep.session), "packet": p})
	}
	event := func(ep *endpoint) (acceptanceEvent, error) {
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
			return acceptanceEvent{}, fmt.Errorf("recipient notification not received within 30 seconds")
		case ev := <-ep.events:
			return ev, nil
		case <-ctx.Done():
			return acceptanceEvent{}, ctx.Err()
		}
	}
	setupConcurrency, _ := strconv.Atoi(os.Getenv("COMLINK_SCALE_SETUP_CONCURRENCY"))
	if setupConcurrency < 0 || setupConcurrency > n/2 {
		t.Fatal("setup concurrency must be 0..agents/2; zero means simultaneous burst")
	}
	callErrors := make([]bool, len(calls))
	parallel := func(limit int, fn func(int) error) error {
		var wg sync.WaitGroup
		errors := make(chan error, n/2)
		start := make(chan struct{})
		var slots chan struct{}
		if limit > 0 {
			slots = make(chan struct{}, limit)
		}
		for i := range calls {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				if slots != nil {
					select {
					case slots <- struct{}{}:
						defer func() { <-slots }()
					case <-ctx.Done():
						return
					}
				}
				if e := fn(i); e != nil {
					callErrors[i] = true
					errors <- e
					cancel()
				}
			}(i)
		}
		close(start)
		wg.Wait()
		close(errors)
		for e := range errors {
			return e
		}
		return nil
	}
	started = time.Now()
	err = parallel(setupConcurrency, func(i int) error {
		a, b := &eps[2*i], &eps[2*i+1]
		ak, e := circuit.Ephemeral()
		if e != nil {
			return e
		}
		bk, e := circuit.Ephemeral()
		if e != nil {
			return e
		}
		p := circuit.Packet{Kind: "comlink.circuit", Call: circuit.RandomID(), Epoch: circuit.SessionEpoch(a.session), From: a.credential.Number, To: b.credential.Number, Type: "dial", Seq: 1, Key: ak.PublicKey().Bytes()}
		p.Sign(a.id)
		raw, e := submit(a, p)
		if e != nil {
			return e
		}
		var state circuit.State
		if publicMode {
			var env delivery.Envelope
			if e = json.Unmarshal(raw, &env); e != nil || env.Outcome != delivery.SwitchAccepted || env.Call != p.Call {
				return fmt.Errorf("dial outcome %s %v", raw, e)
			}
			state, e = circuit.Open(a.credential, b.credential, p)
			if e != nil {
				return e
			}
		} else if e = json.Unmarshal(raw, &state); e != nil {
			return e
		}
		ev, e := event(b)
		if e != nil {
			return e
		}
		if ev.Type != "ring" {
			return fmt.Errorf("missing ring")
		}
		verified, e := circuit.Open(a.credential, b.credential, ev.Packet)
		if e != nil || verified.Head != state.Head {
			return fmt.Errorf("ring verification failed")
		}
		p = acceptancePacket(&acceptanceAgent{credential: b.credential}, state, "answer")
		p.Key = bk.PublicKey().Bytes()
		p.Sign(b.id)
		if _, e = submit(b, p); e != nil {
			return e
		}
		ev, e = event(a)
		if e != nil {
			return e
		}
		state, e = circuit.Apply(state, ev.Packet)
		if e != nil {
			return e
		}
		key, e := circuit.Key(ak, p.Key, state)
		if e != nil {
			return e
		}
		peerKey, e := circuit.Key(bk, state.Dial.Key, state)
		if e != nil || !bytes.Equal(key, peerKey) {
			return fmt.Errorf("key mismatch")
		}
		calls[i] = activeCall{state, key}
		return nil
	})
	if err != nil {
		t.Fatal("setup", err)
	}
	setupSeconds := time.Since(started).Seconds()
	t.Logf("established_calls=%d elapsed_s=%.3f", n/2, setupSeconds)
	checkpoint("delivering", map[string]any{"registered": n, "established_calls": n / 2, "call_setup_s": setupSeconds})
	samples := make([][]float64, len(calls))
	payload := bytes.Repeat([]byte("s"), 1024)
	started = time.Now()
	err = parallel(0, func(i int) error {
		state, key := calls[i].state, calls[i].key
		rng := rand.New(rand.NewSource(20260906 + int64(i)))
		cohort := i / (len(calls) / cohorts)
		body := payload
		if cohorts > 1 {
			body = append([]byte(fmt.Sprintf("cohort=%d;task=%d;", cohort, cohort)), payload...)
		}
		for j := 0; (soakSeconds == 0 && j < rounds) || (soakSeconds > 0 && time.Since(started) < time.Duration(soakSeconds)*time.Second); j++ {
			if waitMeanMS > 0 {
				// Uniform independent think delays. A pair alternates senders;
				// mean 2500ms corresponds to each endpoint thinking 5s, plus service time.
				mean := time.Duration(waitMeanMS) * time.Millisecond
				wait := time.Duration(rng.Int63n(int64(2 * mean)))
				if cohorts == 4 {
					switch cohort {
					case 1:
						wait = mean*9/10 + time.Duration(rng.Int63n(int64(mean/5)+1))
					case 2:
						// Both endpoints speak once per burst; unrelated task cohorts
						// should continue while this cohort wakes together.
						if j%2 == 0 {
							period := 2 * mean
							next := started.Add((time.Since(started)/period + 1) * period)
							wait = time.Until(next) + time.Duration(rng.Int63n(int64(mean/25)+1))
						} else {
							wait = 0
						}
					case 3:
						wait = time.Duration(min(rng.ExpFloat64(), 8) * float64(mean))
					}
				}
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				}
				if soakSeconds > 0 && time.Since(started) >= time.Duration(soakSeconds)*time.Second {
					break
				}
			}
			from, to := &eps[2*i+j%2], &eps[2*i+(j+1)%2]
			p := acceptancePacket(&acceptanceAgent{credential: from.credential}, state, "say")
			if e := circuit.Seal(key, body, &p, from.id); e != nil {
				return e
			}
			tick := time.Now()
			if _, e := submit(from, p); e != nil {
				return e
			}
			ev, e := event(to)
			if e != nil {
				return e
			}
			if ev.Type != "say" {
				return fmt.Errorf("missing speech")
			}
			plaintext, e := circuit.Unseal(key, ev.Packet, from.credential.Owner)
			if e != nil || !bytes.Equal(plaintext, body) {
				return fmt.Errorf("delivery decrypt mismatch")
			}
			state, e = circuit.Apply(state, ev.Packet)
			if e != nil {
				return e
			}
			samples[i] = append(samples[i], float64(time.Since(tick).Microseconds())/1000)
		}
		return nil
	})
	elapsed := time.Since(started).Seconds()
	flat := []float64{}
	for _, values := range samples {
		flat = append(flat, values...)
	}
	sort.Float64s(flat)
	result := map[string]any{"benchmark": "encrypted_switch_component_only", "agents": n, "simultaneous_calls": n / 2, "setup_concurrency_limit": setupConcurrency, "offered_concurrent_senders": n / 2, "messages": len(flat), "payload_bytes": len(payload), "requested_soak_seconds": soakSeconds, "registration_s": registrationSeconds, "call_setup_s": setupSeconds, "delivery_s": elapsed, "delivery_started_unix": float64(started.UnixMicro()) / 1e6, "delivery_finished_unix": float64(time.Now().UnixMicro()) / 1e6, "messages_per_second": float64(len(flat)) / elapsed, "client_and_server_same_host": sameHost, "includes_http_authority": publicMode, "includes_tls": strings.HasPrefix(remoteURL, "https://"), "client_keepalive_seconds": 0, "enrollment_uses_direct_authority_api": publicMode && remoteURL == ""}
	result["cohorts"] = cohorts
	result["payload_bytes_excludes_cohort_label"] = cohorts > 1
	result["wait_mean_per_pair_ms"] = waitMeanMS
	result["load_model"] = "closed_loop_one_outstanding_message_per_pair"
	if cohorts > 1 {
		metrics := []map[string]any{}
		for cohort := range cohorts {
			values := []float64{}
			failures := 0
			for i := cohort * (len(calls) / cohorts); i < (cohort+1)*(len(calls)/cohorts); i++ {
				values = append(values, samples[i]...)
				if callErrors[i] {
					failures++
				}
			}
			sort.Float64s(values)
			m := map[string]any{"cohort": cohort, "errors_or_cancellations": failures, "agents": n / cohorts, "messages": len(values), "messages_per_second": float64(len(values)) / elapsed}
			if len(values) > 0 {
				m["p50_ms"] = values[len(values)/2]
				m["p99_ms"] = values[int(float64(len(values))*.99)]
			}
			metrics = append(metrics, m)
		}
		result["cohort_metrics"] = metrics
		result["cohort_patterns"] = []string{"uniform_jitter", "narrow_jitter", "synchronized_pair_bursts", "exponential_jitter_capped_8x"}
		result["task_semantics"] = "endpoint payload labels; independent paired conversations, no group broadcast or shared task state"
	}
	if publicMode && err == nil {
		var stats authority.PublicStats
		var e error
		if remoteURL == "" {
			stats, e = authStore.Stats(ctx)
		} else {
			var response *http.Response
			response, e = (&http.Client{Transport: clientTransport, Timeout: 30 * time.Second}).Get(strings.TrimSuffix(remoteURL, "/mcp") + "/stats")
			if e == nil {
				e = json.NewDecoder(response.Body).Decode(&stats)
				response.Body.Close()
			}
		}
		if e != nil || stats.MessagesAccepted != strconv.Itoa(len(flat)) {
			err = fmt.Errorf("durable accepted-message count mismatch: %v", e)
		}
	}
	if publicMode {
		result["client_keepalive_seconds"] = 10
		result["benchmark"] = "public_http_encrypted_scale_with_test_quota_overrides"
	}
	if len(flat) > 0 {
		result["p50_ms"] = flat[len(flat)/2]
		result["p95_ms"] = flat[int(float64(len(flat))*.95)]
		result["p99_ms"] = flat[int(float64(len(flat))*.99)]
	}
	if err != nil {
		result["error"] = err.Error()
	}
	raw, _ := json.Marshal(result)
	t.Log(string(raw))
	if path := os.Getenv("COMLINK_SCALE_EVIDENCE"); path != "" {
		if e := os.WriteFile(path, append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}
