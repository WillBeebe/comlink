package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/WillBeebe/comlink/admission"
)

// LockReceiver excludes a second receiver and concurrent onboarding, including
// during reconnect when the handset's own session lease has been released.
func LockReceiver(state string) (*os.File, error) {
	fd, err := syscall.Open(filepath.Join(state, "receiver.lock"), syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "receiver.lock")
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0077 != 0 || int(st.Uid) != os.Getuid() {
		f.Close()
		return nil, &ManagedError{Code: "unsafe_receiver_lock"}
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, &ManagedError{Code: "receiver_already_running"}
	}
	return f, nil
}

// Serve keeps the local control plane available across bounded reconnects.
// A disconnected session cannot carry calls, workers or probe results into
// the next registration.
func (r *Receiver) Serve(ctx context.Context) error {
	lock, err := LockReceiver(r.State)
	if err != nil {
		return err
	}
	defer lock.Close()
	sock := filepath.Join(r.State, "control.sock")
	if st, err := os.Lstat(sock); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return &ManagedError{Code: "unsafe_control_socket"}
		}
		conn, err := net.DialTimeout("unix", sock, time.Second)
		if err == nil {
			conn.Close()
			return &ManagedError{Code: "receiver_already_running"}
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return err
		}
		if err := os.Remove(sock); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0600); err != nil {
		return err
	}
	rc, err := NewReconnectingComlink(r.LinkFactory, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	linkCtx, pause := context.WithCancel(ctx)
	defer pause()
	go func() {
		select {
		case <-linkCtx.Done():
		case <-r.pauseCh:
			pause()
		}
	}()
	done := make(chan error, 1)
	go func() {
		err := rc.Run(linkCtx, r.session)
		// Pausing drops registration while keeping local status available.
		if linkCtx.Err() != nil {
			<-ctx.Done()
		}
		cancel()
		done <- err
	}()
	go func() {
		select {
		case <-ctx.Done():
		case <-r.stopCh:
			cancel()
		}
		ln.Close()
	}()
	var clients sync.WaitGroup
	defer func() { cancel(); clients.Wait() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				cancel()
				<-done
				return err
			}
			return <-done
		}
		clients.Go(func() { ServeUnixControlConn(ctx, r, conn) })
	}
}

func (r *Receiver) session(ctx context.Context, link HandsetLink) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	number, err := NormalizeNumber(link.Number())
	if err != nil {
		return err
	}
	path := filepath.Join(r.State, "managed-number.json")
	previous, err := ReadPrivate(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := WritePrivate(path, map[string]string{"number": number}); err != nil {
			return err
		}
	} else if err != nil || previous["number"] != number {
		return &ManagedError{Code: "managed_identity_changed"}
	}
	if err := r.refreshContacts(ctx, link); err != nil {
		return err
	}
	changed, err := r.syncPolicy(ctx)
	if err != nil {
		r.mu.Lock()
		if !r.maintenance {
			r.statusCode = "policy_sync_failed"
		}
		r.mu.Unlock()
		return err
	}
	// Applying an exchange policy invalidates the current token. Re-register
	// before permitting a call. An unchanged policy needs no update.
	if changed {
		return nil
	}

	r.mu.Lock()
	if r.stopping || r.maintenance {
		r.mu.Unlock()
		return &ManagedError{Code: "receiver_paused"}
	}
	r.sessionCtx = ctx
	r.link, r.policySynced, r.statusCode = link, true, "connected"
	r.ready = true
	close(r.readyCh)
	r.mu.Unlock()
	defer func() {
		cancel()
		r.mu.Lock()
		r.link, r.testPassed, r.policySynced = nil, false, false
		r.expectedCBNonce, r.expectedCBPeer = "", ""
		if r.ready {
			r.ready = false
			r.readyCh = make(chan struct{})
		}
		if !r.maintenance {
			r.statusCode = "connecting"
		}
		var ids []string
		for id := range r.calls {
			ids = append(ids, id)
		}
		r.mu.Unlock()
		for _, id := range ids {
			r.End(id)
		}
		r.wg.Wait()
		// Drain an outgoing operation before assigning another link.
		r.opMu.Lock()
		r.mu.Lock()
		clear(r.endedCalls)
		r.mu.Unlock()
		r.opMu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-link.Events():
			if !ok || event.Type == "disconnected" {
				return nil
			}
			if err := r.route(ctx, link, event); err != nil {
				return err
			}
		}
	}
}

func (r *Receiver) route(ctx context.Context, link HandsetLink, event Event) error {
	id, peer := event.Call, event.Sender
	if IsTerminalEvent(event.Type) {
		r.End(id)
		return nil
	}
	r.mu.Lock()
	call := r.calls[id]
	switch event.Type {
	case "ring":
		if !r.ready || r.maintenance || len(r.calls) > 0 || r.outgoingPeer != "" || !numberRe.MatchString(peer) || (!r.TestService && !r.approved[peer]) || r.endedCalls[id] {
			r.mu.Unlock()
			_, err := link.Tool(ctx, "reject", map[string]any{"call": id})
			return err
		}
		call = NewManagedCall(peer, false)
		callCtx, cancel := context.WithCancel(ctx)
		call.Cancel = cancel
		call.Queue <- event
		r.calls[id] = call
		r.mu.Unlock()
		r.wg.Go(func() { defer cancel(); r.ReceiveCall(callCtx, id, call) })
		return nil
	case "answer":
		// Native notifications can arrive before the dial response.
		if call == nil && r.outgoingPeer != "" && r.outgoingPeer == peer && len(r.calls) == 0 && !r.endedCalls[id] {
			call = NewManagedCall(peer, true)
			r.calls[id] = call
		}
		if call != nil && call.Outgoing && call.Peer == peer {
			call.markAnswered()
		}
	case "say":
		if call != nil && call.Peer == peer {
			select {
			case call.Queue <- event:
			default:
				r.mu.Unlock()
				return &ManagedError{Code: "call_queue_full"}
			}
		}
	}
	r.mu.Unlock()
	return nil
}

func (r *Receiver) refreshContacts(ctx context.Context, link HandsetLink) error {
	res, err := link.Request(ctx, "tools/call", map[string]any{"name": "contacts_list", "arguments": map[string]any{}})
	if err != nil {
		return err
	}
	value, _ := res["structuredContent"].(map[string]any)
	raw, err := json.Marshal(value["contacts"])
	var contacts []Contact
	if err != nil || res["isError"] == true || value["contacts"] == nil || json.Unmarshal(raw, &contacts) != nil || len(contacts) > 1000 {
		return &ManagedError{Code: "invalid_contacts"}
	}
	approved := 0
	numbers := map[string]bool{}
	for _, c := range contacts {
		if c.Name == "" || !numberRe.MatchString(c.Number) || numbers[c.Number] {
			return &ManagedError{Code: "invalid_contacts"}
		}
		numbers[c.Number] = true
		if c.CommunicationApproved {
			approved++
		}
	}
	if approved > admission.MaxPeers {
		return &ManagedError{Code: "too_many_approved_contacts"}
	}
	r.SetContacts(contacts)
	return nil
}

// syncPolicy preserves explicit blocks and never permits unknown callers on
// an ordinary receiver. The test service accepts only the fixed probe format.
func (r *Receiver) syncPolicy(ctx context.Context) (bool, error) {
	r.mu.Lock()
	desired := admission.CallPolicy{Incoming: len(r.approved) > 0 || r.TestService, AllowUnknown: r.TestService}
	for p := range r.approved {
		desired.Allowed = append(desired.Allowed, p)
	}
	r.mu.Unlock()
	// An injected in-memory link has no exchange policy command.
	if r.Config.Binary == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{"policy-show", "--file", filepath.Join(r.State, "handset.json"), "--roots", r.Config.Roots, "--endpoint", r.Config.Endpoint}
	if r.Config.CA != "" {
		args = append(args, "--ca", r.Config.CA)
	}
	out, err := exec.CommandContext(ctx, r.Config.Binary, args...).Output()
	var current admission.CallPolicy
	if err != nil || json.Unmarshal(out, &current) != nil || !current.Valid() {
		return false, &ManagedError{Code: "policy_read_failed"}
	}
	desired.Blocked = current.Blocked
	desired, current = desired.Canonical(), current.Canonical()
	for _, blocked := range current.Blocked {
		if slices.Contains(desired.Allowed, blocked) {
			return false, &ManagedError{Code: "approved_contact_blocked"}
		}
	}
	if desired.Incoming == current.Incoming && desired.AllowUnknown == current.AllowUnknown && slices.Equal(desired.Allowed, current.Allowed) {
		return false, nil
	}
	path := filepath.Join(r.State, "managed-policy.json")
	if err := WritePrivate(path, desired); err != nil {
		return false, err
	}
	args[0] = "policy"
	if err := exec.CommandContext(ctx, r.Config.Binary, append(args, "--policy", path)...).Run(); err != nil {
		return false, &ManagedError{Code: "policy_sync_failed"}
	}
	return true, nil
}
