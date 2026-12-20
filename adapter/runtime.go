package adapter

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/WillBeebe/comlink/adapter/outcomepolicy"
)

// Action is a single permitted action proposed by a model callback on the current circuit.
type Action struct {
	Name string `json:"name"`
	Text string `json:"text,omitempty"`
}

// AgentHandler handles one live call event and returns up to four Actions.
type AgentHandler func(ctx context.Context, event Event, history []Event) ([]Action, error)

// AgentOptions configures an Agent runtime.
type AgentOptions struct {
	AllowedPeers     []string
	MaxTurns         int
	MaxSeconds       int
	MaxContextBytes  int
	ModelConcurrency int
	MaxCalls         int
	MaxTotalCalls    int
}

type activeCall struct {
	queue   chan Event
	history []Event
	cancel  context.CancelFunc
	timer   *time.Timer
}

// Agent is a bounded event-to-callback runtime enforcing an exact peer allowlist,
// concurrency caps, context byte bounds, and immediate fail-closed cancellation.
type Agent struct {
	link             HandsetLink
	handler          AgentHandler
	allowedPeers     map[string]bool
	maxTurns         int
	maxSeconds       int
	maxContextBytes  int
	maxCalls         int
	maxTotalCalls    int
	modelConcurrency int
	sem              chan struct{}

	mu         sync.Mutex
	calls      map[string]*activeCall
	ended      map[string]bool
	dialing    map[string]bool
	totalCalls int
	running    bool
	failure    error
	wg         sync.WaitGroup
}

// NewAgent validates options and constructs a bounded Agent.
func NewAgent(link HandsetLink, handler AgentHandler, opts AgentOptions) (*Agent, error) {
	if handler == nil {
		return nil, errors.New("handler must be non-nil")
	}
	peers := make(map[string]bool, len(opts.AllowedPeers))
	for _, p := range opts.AllowedPeers {
		if !numberRe.MatchString(p) {
			return nil, errors.New("exact peer numbers required")
		}
		peers[p] = true
	}
	if len(peers) > 128 {
		return nil, errors.New("exact peer numbers required")
	}
	maxTurns := opts.MaxTurns
	if maxTurns == 0 {
		maxTurns = 16
	}
	maxSeconds := opts.MaxSeconds
	if maxSeconds == 0 {
		maxSeconds = 300
	}
	maxContextBytes := opts.MaxContextBytes
	if maxContextBytes == 0 {
		maxContextBytes = 32768
	}
	modelConcurrency := opts.ModelConcurrency
	if modelConcurrency == 0 {
		modelConcurrency = 4
	}
	maxCalls := opts.MaxCalls
	if maxCalls == 0 {
		maxCalls = 8
	}
	if maxCalls < 1 || maxCalls > MaxCalls {
		return nil, errors.New("max_calls must be between 1 and 128")
	}
	maxTotalCalls := opts.MaxTotalCalls
	if maxTotalCalls == 0 {
		maxTotalCalls = max(100, maxCalls*16)
	} else if maxTotalCalls < maxCalls {
		return nil, errors.New("invalid max_total_calls limit")
	}
	if maxTurns < 1 || maxTurns > 16 || maxSeconds <= 0 || maxSeconds > 300 ||
		maxContextBytes < 1 || maxContextBytes > 65536 || modelConcurrency < 1 || modelConcurrency > 16 {
		return nil, errors.New("invalid runtime limits")
	}
	return &Agent{
		link:             link,
		handler:          handler,
		allowedPeers:     peers,
		maxTurns:         maxTurns,
		maxSeconds:       maxSeconds,
		maxContextBytes:  maxContextBytes,
		maxCalls:         maxCalls,
		maxTotalCalls:    maxTotalCalls,
		modelConcurrency: modelConcurrency,
		sem:              make(chan struct{}, modelConcurrency),
		calls:            make(map[string]*activeCall),
		ended:            make(map[string]bool),
		dialing:          make(map[string]bool),
	}, nil
}

// ActiveCalls returns the number of currently active circuits.
func (a *Agent) ActiveCalls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

func (a *Agent) terminal(ev Event) {
	a.mu.Lock()
	var keys []string
	if ev.Type == "disconnected" {
		for k := range a.calls {
			keys = append(keys, k)
		}
	} else if ev.Call != "" {
		keys = []string{ev.Call}
	}
	var toCancel []*activeCall
	for _, callID := range keys {
		a.ended[callID] = true
		if st, ok := a.calls[callID]; ok {
			delete(a.calls, callID)
			toCancel = append(toCancel, st)
		}
	}
	endedOverflow := len(a.ended) > max(128, a.maxCalls*4)
	link := a.link
	a.mu.Unlock()

	for _, st := range toCancel {
		if st.timer != nil {
			st.timer.Stop()
		}
		if st.cancel != nil {
			st.cancel()
		}
	}
	if endedOverflow && link != nil {
		link.Stop()
	}
}

func (a *Agent) openCall(runCtx context.Context, callID string) (*activeCall, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ended[callID] {
		return nil, nil
	}
	if st, ok := a.calls[callID]; ok {
		return st, nil
	}
	if len(a.calls) >= a.maxCalls || a.totalCalls >= a.maxTotalCalls {
		return nil, &ComlinkError{Msg: "runtime call capacity exceeded"}
	}
	a.totalCalls++
	callCtx, cancel := context.WithCancel(runCtx)
	st := &activeCall{
		queue:  make(chan Event, 8),
		cancel: cancel,
	}
	st.timer = time.AfterFunc(time.Duration(a.maxSeconds)*time.Second, func() {
		a.expire(callID)
	})
	a.calls[callID] = st
	a.wg.Add(1)
	go a.work(callCtx, callID, st)
	return st, nil
}

func (a *Agent) expire(callID string) {
	a.terminal(Event{Type: "closed", Call: callID})
	a.mu.Lock()
	link := a.link
	a.mu.Unlock()
	if link != nil {
		link.Stop()
	}
}

// Dial initiates an outgoing call to an explicitly allowed peer.
func (a *Agent) Dial(ctx context.Context, peer string) (string, error) {
	if !a.allowedPeers[peer] {
		return "", &ComlinkError{Msg: "peer not authorized locally"}
	}
	a.mu.Lock()
	a.dialing[peer] = true
	link := a.link
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.dialing, peer)
		a.mu.Unlock()
	}()
	res, err := link.Tool(ctx, "dial", map[string]any{"to": peer})
	if err != nil {
		return "", err
	}
	callID, _ := res["call"].(string)
	if !callIDRe.MatchString(callID) {
		return "", &ComlinkError{Msg: "invalid call result"}
	}
	if _, err := a.openCall(ctx, callID); err != nil {
		return "", err
	}
	return callID, nil
}

func (a *Agent) isCurrent(callID string, st *activeCall) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls[callID] == st
}

func (a *Agent) work(callCtx context.Context, callID string, st *activeCall) {
	defer a.wg.Done()
	defer func() {
		st.history = nil
		for {
			select {
			case <-st.queue:
			default:
				return
			}
		}
	}()

	failClosed := func() {
		a.mu.Lock()
		if a.failure == nil {
			a.failure = &ComlinkError{Msg: "agent callback/action failed; connection closed"}
		}
		link := a.link
		a.mu.Unlock()
		if link != nil {
			link.Stop()
		}
	}

	for turn := 0; turn < a.maxTurns; turn++ {
		var ev Event
		select {
		case <-callCtx.Done():
			return
		case ev = <-st.queue:
		}
		if !a.isCurrent(callID, st) {
			return
		}
		st.history = append(st.history, ev)
		if historyBytes(st.history) > a.maxContextBytes {
			failClosed()
			return
		}

		// Acquire model concurrency semaphore.
		select {
		case <-callCtx.Done():
			return
		case a.sem <- struct{}{}:
		}
		historyCopy := append([]Event(nil), st.history...)
		actions, err := a.handler(callCtx, ev, historyCopy)
		<-a.sem

		if callCtx.Err() != nil || !a.isCurrent(callID, st) {
			return
		}
		if err != nil {
			failClosed()
			return
		}
		if len(actions) > 4 {
			failClosed()
			return
		}

		evKind := mapEventKind(ev.Type)
		for _, act := range actions {
			actKind := mapActionKind(act.Name)
			allowed, perr := outcomepolicy.ActionAllowedForEvent(actKind, evKind, act.Text != "")
			if perr != nil || !allowed || len(act.Text) > 16384 {
				failClosed()
				return
			}
			if !a.isCurrent(callID, st) {
				return
			}
			args := map[string]any{"call": callID}
			if act.Name == "say" {
				args["text"] = act.Text
			}
			a.mu.Lock()
			link := a.link
			a.mu.Unlock()
			res, err := link.Tool(callCtx, act.Name, args)
			if err != nil || !IsDeliveryAccepted(res, act.Name, callID) {
				failClosed()
				return
			}
			if act.Name == "say" {
				st.history = append(st.history, Event{Type: "sent", Call: callID, Sender: link.Number(), Text: act.Text})
				if historyBytes(st.history) > a.maxContextBytes {
					failClosed()
					return
				}
			}
			isTerm, _ := outcomepolicy.IsTerminalAction(actKind)
			if isTerm {
				a.terminal(Event{Type: act.Name, Call: callID})
				return
			}
		}
	}
	a.expire(callID)
}

func historyBytes(history []Event) int {
	total := 0
	for _, e := range history {
		total += len(e.Text)
	}
	return total
}

// Run consumes live events on the Agent's HandsetLink until disconnect or error.
func (a *Agent) Run(ctx context.Context) error {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return &ComlinkError{Msg: "one event consumer is allowed per handset"}
	}
	link := a.link
	if link == nil || !link.SetOnTerminal(a.terminal) {
		a.mu.Unlock()
		return &ComlinkError{Msg: "one event consumer is allowed per handset"}
	}
	a.running = true
	a.mu.Unlock()

	runCtx, cancelRun := context.WithCancel(ctx)
	defer func() {
		cancelRun()
		a.terminal(Event{Type: "disconnected"})
		_ = link.Close()
		a.wg.Wait()
		link.ClearOnTerminal()
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
	}()

	if link.Number() == "" {
		if _, err := link.Register(runCtx); err != nil {
			return err
		}
	}

	for {
		select {
		case <-runCtx.Done():
			return runCtx.Err()
		case ev, ok := <-link.Events():
			if !ok || ev.Type == "disconnected" {
				a.mu.Lock()
				fail := a.failure
				a.mu.Unlock()
				return fail
			}
			a.mu.Lock()
			isEnded := a.ended[ev.Call]
			isDialing := a.dialing[ev.Sender]
			a.mu.Unlock()

			if IsTerminalEvent(ev.Type) || isEnded {
				continue
			}
			if ev.Type == "ring" && !a.allowedPeers[ev.Sender] {
				if _, err := link.Tool(runCtx, "reject", map[string]any{"call": ev.Call}); err != nil {
					return err
				}
				a.terminal(Event{Type: "reject", Call: ev.Call})
				continue
			}
			if ev.Type == "ring" || (ev.Type == "answer" && isDialing) {
				if _, err := a.openCall(runCtx, ev.Call); err != nil {
					return err
				}
			}
			a.mu.Lock()
			st := a.calls[ev.Call]
			a.mu.Unlock()
			if st == nil {
				return &ComlinkError{Msg: "event for unknown circuit"}
			}
			select {
			case st.queue <- ev:
			default:
				return &ComlinkError{Msg: "call event queue full"}
			}
		}
	}
}

func (a *Agent) resetSessionState() {
	a.mu.Lock()
	a.calls = make(map[string]*activeCall)
	a.ended = make(map[string]bool)
	a.dialing = make(map[string]bool)
	a.totalCalls = 0
	a.failure = nil
	a.mu.Unlock()
}

// RunWithReconnect runs the Agent across fresh handset sessions with bounded
// exponential backoff, clearing all call state between sessions.
func (a *Agent) RunWithReconnect(
	ctx context.Context,
	factory func() (HandsetLink, error),
	backoff *BackoffPolicy,
	onConnect func(HandsetLink),
	onDisconnect func(error),
	sleep func(context.Context, time.Duration) error,
) error {
	bp := DefaultBackoffPolicy()
	if backoff != nil {
		bp = *backoff
	}
	if err := bp.Validate(); err != nil {
		return err
	}
	if sleep == nil {
		sleep = defaultSleep
	}
	consecutiveFailures := 0
	for ctx.Err() == nil {
		a.resetSessionState()
		link, err := factory()
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.link = link
		a.mu.Unlock()

		registered := false
		var failure error

		func() {
			defer func() {
				_ = link.Close()
				if onDisconnect != nil {
					onDisconnect(failure)
				}
			}()
			if err := link.Open(ctx); err != nil {
				failure = err
				return
			}
			if link.Number() == "" {
				if _, err := link.Register(ctx); err != nil {
					failure = err
					return
				}
			}
			registered = true
			consecutiveFailures = 0
			if onConnect != nil {
				onConnect(link)
			}
			if err := a.Run(ctx); err != nil {
				failure = err
			}
		}()

		stopping := ctx.Err() != nil
		if !stopping {
			consecutiveFailures++
		}
		hasMax := bp.MaxAttempts != nil
		reached := hasMax && consecutiveFailures >= *bp.MaxAttempts
		decision, derr := outcomepolicy.ClassifyReconnect(stopping, registered, hasMax, reached)
		if derr != nil {
			return derr
		}
		switch decision {
		case outcomepolicy.ReconnectActionStopCleanly:
			return nil
		case outcomepolicy.ReconnectActionFailExhausted:
			return failure
		case outcomepolicy.ReconnectActionReconnectWithBackoff:
			delay := time.Duration(bp.DelayFor(consecutiveFailures, nil) * float64(time.Second))
			_ = sleep(ctx, delay)
		}
	}
	return nil
}
