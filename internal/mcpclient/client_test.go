package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func withFastReconnect(t *testing.T) {
	t.Helper()
	orig := reconnectInitialDelay
	reconnectInitialDelay = 5 * time.Millisecond
	t.Cleanup(func() { reconnectInitialDelay = orig })
}

func jsonHTTPResponse(status int, sessionID, body string) *http.Response {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	if sessionID != "" {
		h.Set(sessionIDHeader, sessionID)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func decodeBodyMap(t *testing.T, r *http.Request) map[string]json.RawMessage {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	fields, err := decodeObjectFields(body)
	if err != nil {
		t.Fatalf("decode body %q: %v", string(body), err)
	}
	return fields
}

func TestConnectHandshakeHeadersAndStateless405(t *testing.T) {
	var mu sync.Mutex
	var trace []string
	var initClientName, initClientVer, initProto string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		trace = append(trace, r.Method+" "+r.URL.Path)
		mu.Unlock()

		switch r.Method {
		case http.MethodGet:
			if r.Header.Get("Accept") != "text/event-stream" {
				t.Errorf("GET Accept = %q", r.Header.Get("Accept"))
			}
			if r.Header.Get(sessionIDHeader) != "enroll-sess-1" {
				t.Errorf("GET session = %q", r.Header.Get(sessionIDHeader))
			}
			if r.Header.Get(protocolVersionHeader) != "2025-06-18" {
				t.Errorf("GET proto = %q", r.Header.Get(protocolVersionHeader))
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		case http.MethodPost:
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("POST Content-Type = %q", r.Header.Get("Content-Type"))
			}
			if r.Header.Get("Accept") != "application/json, text/event-stream" {
				t.Errorf("POST Accept = %q", r.Header.Get("Accept"))
			}
			fields := decodeBodyMap(t, r)
			var method string
			_ = json.Unmarshal(fields["method"], &method)
			switch method {
			case "initialize":
				if r.Header.Get(sessionIDHeader) != "" || r.Header.Get(protocolVersionHeader) != "" {
					t.Errorf("unexpected session/proto headers on initialize")
				}
				var p struct {
					ProtocolVersion string     `json:"protocolVersion"`
					ClientInfo      ClientInfo `json:"clientInfo"`
				}
				if err := json.Unmarshal(fields["params"], &p); err != nil {
					t.Errorf("unmarshal init params: %v", err)
				}
				initProto = p.ProtocolVersion
				initClientName = p.ClientInfo.Name
				initClientVer = p.ClientInfo.Version
				w.Header().Set(sessionIDHeader, "enroll-sess-1")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"}}}`)
			case "notifications/initialized":
				if _, hasID := fields["id"]; hasID {
					t.Errorf("notifications/initialized must not include id, got %s", string(fields["id"]))
				}
				if r.Header.Get(sessionIDHeader) != "enroll-sess-1" {
					t.Errorf("initialized session = %q", r.Header.Get(sessionIDHeader))
				}
				if r.Header.Get(protocolVersionHeader) != "2025-06-18" {
					t.Errorf("initialized proto = %q", r.Header.Get(protocolVersionHeader))
				}
				w.WriteHeader(http.StatusAccepted)
			case "tools/call":
				var id int64
				_ = json.Unmarshal(fields["id"], &id)
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"structuredContent":{"n":9007199254740993},"content":[{"type":"text","text":"first"},{"type":"image","data":"skip"},{"type":"text","text":"second"}],"isError":false}}`, id)
			}
		case http.MethodDelete:
			if r.Header.Get(sessionIDHeader) != "enroll-sess-1" {
				t.Errorf("DELETE session = %q", r.Header.Get(sessionIDHeader))
			}
			if r.Header.Get(protocolVersionHeader) != "2025-06-18" {
				t.Errorf("DELETE proto = %q", r.Header.Get(protocolVersionHeader))
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	var customHeaderSeen atomic.Bool
	httpClient := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			r = r.Clone(r.Context())
			r.Header.Set("X-Test-Caller", "yes")
			customHeaderSeen.Store(true)
			return http.DefaultTransport.RoundTrip(r)
		}),
	}
	sess, err := Connect(context.Background(), Config{
		Endpoint:   srv.URL + "/enroll/mcp",
		HTTPClient: httpClient,
		ClientInfo: ClientInfo{Name: "comlink-enrollment-client", Version: "1.0.0"},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !customHeaderSeen.Load() {
		t.Fatal("caller HTTPClient transport was not reused")
	}
	if sess.ID() != "enroll-sess-1" {
		t.Fatalf("ID() = %q, want enroll-sess-1", sess.ID())
	}
	if initProto != "2025-06-18" || initClientName != "comlink-enrollment-client" || initClientVer != "1.0.0" {
		t.Fatalf("init mismatch: proto=%q name=%q ver=%q", initProto, initClientName, initClientVer)
	}

	res, err := sess.CallTool(context.Background(), "identity.challenge", map[string]any{"ok": true})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if got := string(res.StructuredContent); got != `{"n":9007199254740993}` {
		t.Fatalf("StructuredContent precision lost: %s", got)
	}
	if !slices.Equal(res.Text, []string{"first", "second"}) {
		t.Fatalf("Text = %#v, want [first second]", res.Text)
	}
	if res.IsError {
		t.Fatal("unexpected IsError=true")
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent Close must not send a second DELETE.
	_ = sess.Close()

	want := []string{
		"POST /enroll/mcp",
		"GET /enroll/mcp",
		"POST /enroll/mcp",
		"POST /enroll/mcp",
		"DELETE /enroll/mcp",
	}
	mu.Lock()
	got := slices.Clone(trace)
	mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("trace = %v, want %v", got, want)
	}
}

func TestCaseSensitiveJSONDecodingAndNumericPrecision(t *testing.T) {
	t.Run("reject_wrong_case_jsonrpc_and_result", func(t *testing.T) {
		for _, body := range []string{
			`{"JSONRPC":"2.0","id":1,"result":{}}`,
			`{"jsonrpc":"2.0","ID":1,"result":{}}`,
			`{"jsonrpc":"2.0","id":1,"Result":{}}`,
		} {
			if _, err := decodeIncomingMessage([]byte(body)); err == nil {
				t.Fatalf("expected error for wrong-case envelope %s", body)
			}
		}
	})

	t.Run("reject_wrong_case_protocol_version", func(t *testing.T) {
		res, err := decodeInitializeResult([]byte(`{"ProtocolVersion":"2025-06-18"}`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.ProtocolVersion != "" {
			t.Fatalf("matched wrong-case ProtocolVersion: %q", res.ProtocolVersion)
		}
	})

	t.Run("call_tool_case_sensitive_and_precision", func(t *testing.T) {
		raw := `{
			"IsError": true,
			"StructuredContent": {"wrong": true},
			"structuredContent": {"big": 123456789012345678901234567890, "f": 1.0000000000000002},
			"content": [
				{"type": "text", "Text": "wrong-case"},
				{"type": "text", "text": "exact-case"},
				{"Type": "text", "text": "wrong-type-case"}
			]
		}`
		res, err := decodeCallToolResult([]byte(raw))
		if err != nil {
			// Third element lacks lowercase "type", so strict parser rejects it.
			if !strings.Contains(err.Error(), "missing type") {
				t.Fatalf("unexpected error: %v", err)
			}
		} else {
			t.Fatalf("expected missing type error for wrong-case Type field, got %+v", res)
		}

		valid := `{
			"IsError": true,
			"StructuredContent": {"wrong": true},
			"structuredContent": {"big": 123456789012345678901234567890, "f": 1.0000000000000002},
			"content": [
				{"type": "text", "Text": "wrong-case"},
				{"type": "text", "text": "exact-case"}
			]
		}`
		res, err = decodeCallToolResult([]byte(valid))
		if err != nil {
			t.Fatalf("decodeCallToolResult: %v", err)
		}
		if res.IsError {
			t.Fatal("matched wrong-case IsError")
		}
		wantSC := `{"big": 123456789012345678901234567890, "f": 1.0000000000000002}`
		if string(res.StructuredContent) != wantSC {
			t.Fatalf("StructuredContent = %s, want %s", string(res.StructuredContent), wantSC)
		}
		if !slices.Equal(res.Text, []string{"", "exact-case"}) {
			t.Fatalf("Text = %#v, want [\"\" \"exact-case\"]", res.Text)
		}
	})

	t.Run("logging_message_case_sensitive_and_precision", func(t *testing.T) {
		msg, err := decodeLoggingMessage([]byte(`{"Logger":"wrong","logger":"comlink.events","Level":"error","data":{"seq":9007199254740993}}`))
		if err != nil {
			t.Fatalf("decodeLoggingMessage: %v", err)
		}
		if msg.Logger != "comlink.events" || msg.Level != "" {
			t.Fatalf("unexpected logging message: %+v", msg)
		}
		if string(msg.Data) != `{"seq":9007199254740993}` {
			t.Fatalf("data precision lost: %s", string(msg.Data))
		}
	})
}

func TestMalformedJSONAndInvalidRPCIDs(t *testing.T) {
	badMessages := []struct {
		name string
		body string
	}{
		{"empty", ""},
		{"truncated", `{"jsonrpc":"2.0"`},
		{"trailing_garbage", `{"jsonrpc":"2.0","id":1,"result":{}} extra`},
		{"concatenated_objects", `{"jsonrpc":"2.0","id":1,"result":{}}{"jsonrpc":"2.0","id":1,"result":{}}`},
		{"array_batch", `[{"jsonrpc":"2.0","id":1,"result":{}}]`},
		{"duplicate_key", `{"jsonrpc":"2.0","id":1,"id":2,"result":{}}`},
		{"unicode_duplicate_key", `{"jsonrpc":"2.0","id":1,"\u0069d":2,"result":{}}`},
		{"wrong_jsonrpc_version", `{"jsonrpc":"1.0","id":1,"result":{}}`},
		{"both_result_and_error", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}`},
		{"neither_result_nor_error", `{"jsonrpc":"2.0","id":1}`},
		{"missing_id", `{"jsonrpc":"2.0","result":{}}`},
		{"null_error", `{"jsonrpc":"2.0","id":1,"error":null}`},
		{"error_missing_code", `{"jsonrpc":"2.0","id":1,"error":{"message":"x"}}`},
		{"error_string_code", `{"jsonrpc":"2.0","id":1,"error":{"code":"1","message":"x"}}`},
		{"error_missing_message", `{"jsonrpc":"2.0","id":1,"error":{"code":-1}}`},
		{"method_and_result", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`},
	}
	for _, tc := range badMessages {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeIncomingMessage([]byte(tc.body)); err == nil {
				t.Fatalf("expected decode error for %s: %s", tc.name, tc.body)
			}
		})
	}

	if !matchRPCID(json.RawMessage("1"), 1) {
		t.Fatal("expected exact integer match")
	}
	for _, bad := range []string{`"1"`, `1.0`, `1e0`, `01`, `2`, `null`, ``} {
		if matchRPCID(json.RawMessage(bad), 1) {
			t.Fatalf("matchRPCID(%s, 1) unexpectedly matched", bad)
		}
	}

	// Mismatched RPC ID on POST response fails session and call.
	var step atomic.Int32
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodDelete:
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			switch step.Add(1) {
			case 1:
				return jsonHTTPResponse(200, "s1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			case 2:
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			default:
				return jsonHTTPResponse(200, "s1", `{"jsonrpc":"2.0","id":999,"result":{}}`), nil
			}
		}
		return nil, errors.New("unexpected")
	})}
	sess, err := Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if _, err := sess.CallTool(context.Background(), "whois", nil); err == nil || !strings.Contains(err.Error(), "mismatched rpc id") {
		t.Fatalf("got err=%v, want mismatched rpc id", err)
	}
}

func TestSSEFramingFilteringAndNoCallbackUnderLock(t *testing.T) {
	raw := strings.Join([]string{
		": keepalive comment",
		"event: custom",
		"data: {\"ignored\":true}",
		"",
		"id: evt-1",
		"retry: 12",
		"",
		"id: evt-2",
		"data: {\"a\":",
		"data: 1}",
		"unknown: field",
		"",
		"id: evt-3",
		"data: {\"b\":2}",
	}, "\r\n")

	var events []sseEvent
	for evt, err := range scanSSE(strings.NewReader(raw)) {
		if err != nil {
			t.Fatalf("scanSSE: %v", err)
		}
		events = append(events, evt)
	}
	if len(events) != 4 {
		t.Fatalf("len(events) = %d, want 4 (%+v)", len(events), events)
	}
	if events[0].Name != "custom" || events[1].ID != "evt-1" || events[1].Retry != "12" || len(events[1].Data) != 0 {
		t.Fatalf("unexpected events[0..1]: %+v", events[:2])
	}
	if string(events[2].Data) != "{\"a\":\n1}" || string(events[3].Data) != `{"b":2}` {
		t.Fatalf("unexpected events[2..3]: %+v", events[2:])
	}

	// Malformed line without ':' fails with errMalformedEvent.
	var sawMalformed bool
	for _, err := range scanSSE(strings.NewReader("not-an-sse-field\n\n")) {
		if errors.Is(err, errMalformedEvent) {
			sawMalformed = true
		}
	}
	if !sawMalformed {
		t.Fatal("expected errMalformedEvent")
	}

	// Standalone SSE filters non-notifications/message, delivers notifications/message
	// outside Session.mu, and allows re-entrant Close()/ID() inside OnLog without deadlock.
	pr, pw := io.Pipe()
	var step atomic.Int32
	var deleted atomic.Int32
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			h := http.Header{"Content-Type": []string{"text/event-stream"}}
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: pr}, nil
		case http.MethodDelete:
			deleted.Add(1)
			_ = pw.Close()
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			switch step.Add(1) {
			case 1:
				return jsonHTTPResponse(200, "sse-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			default:
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			}
		}
		return nil, errors.New("unexpected")
	})}

	logDone := make(chan LoggingMessage, 2)
	closeDone := make(chan struct{})
	var closeOnce sync.Once
	var sess *Session
	var err error
	sess, err = Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
		OnLog: func(_ context.Context, msg LoggingMessage) {
			// Must not deadlock calling ID() or Close() re-entrantly.
			_ = sess.ID()
			logDone <- msg
			if msg.Logger == "comlink.events" {
				_ = sess.Close()
				closeOnce.Do(func() { close(closeDone) })
			}
		},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Write split chunks: ignored notification, notification with id (ignored), then valid message.
	go func() {
		_, _ = io.WriteString(pw, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
		_, _ = io.WriteString(pw, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"notifications/message\",\"params\":{\"logger\":\"comlink.events\"}}\n\n")
		_, _ = io.WriteString(pw, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",")
		_, _ = io.WriteString(pw, "\"params\":{\"logger\":\"comlink.events\",\"level\":\"info\",\"data\":{\"type\":\"ring\",\"n\":9007199254740993}}}\n\n")
	}()

	select {
	case msg := <-logDone:
		if msg.Logger != "comlink.events" || string(msg.Data) != `{"type":"ring","n":9007199254740993}` {
			t.Fatalf("unexpected log msg: %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE notification")
	}

	waitDone := make(chan error, 1)
	go func() { waitDone <- sess.Wait() }()
	select {
	case waitErr := <-waitDone:
		if waitErr != nil {
			t.Fatalf("Wait returned error after re-entrant Close: %v", waitErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not unblock after re-entrant Close")
	}
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("re-entrant Close did not complete")
	}
	if got := deleted.Load(); got != 1 {
		t.Fatalf("DELETE count = %d, want 1", got)
	}
}

func TestPOSTSSEResponseReconnectWithLastEventIDAndNoPOSTReplay(t *testing.T) {
	withFastReconnect(t)

	var postCalls atomic.Int32
	var getAttempts atomic.Int32
	var lastEventIDs []string
	var mu sync.Mutex
	var step atomic.Int32

	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodDelete:
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodGet:
			if r.Header.Get(lastEventIDHeader) == "" {
				// Disable standalone SSE cleanly.
				return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
			}
			mu.Lock()
			lastEventIDs = append(lastEventIDs, r.Header.Get(lastEventIDHeader))
			mu.Unlock()
			n := getAttempts.Add(1)
			h := http.Header{"Content-Type": []string{"text/event-stream"}}
			if n == 1 {
				// Return another event ID with EOF to confirm progress resets retry count.
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader("id: s-2\nretry: 5\n\n"))}, nil
			}
			body := "id: s-3\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"logger\":\"comlink.events\",\"level\":\"info\",\"data\":{\"seq\":1}}}\n\n" +
				"id: s-4\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"structuredContent\":{\"ok\":true}}}\n\n"
			return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
		case http.MethodPost:
			switch step.Add(1) {
			case 1:
				return jsonHTTPResponse(200, "r-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			case 2:
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			default:
				postCalls.Add(1)
				h := http.Header{"Content-Type": []string{"text/event-stream"}}
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader("id: s-1\nretry: 5\n\n"))}, nil
			}
		}
		return nil, errors.New("unexpected")
	})}

	var logs atomic.Int32
	sess, err := Connect(context.Background(), Config{
		Endpoint:         "https://example.invalid/mcp",
		HTTPClient:       client,
		ClientInfo:       ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
		MaxStreamRetries: 1,
		OnLog: func(_ context.Context, msg LoggingMessage) {
			if msg.Logger == "comlink.events" {
				logs.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()

	res, err := sess.CallTool(context.Background(), "register", map[string]any{"x": 1})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if string(res.StructuredContent) != `{"ok":true}` {
		t.Fatalf("got %s", string(res.StructuredContent))
	}
	if postCalls.Load() != 1 {
		t.Fatalf("POST tools/call replayed: count=%d, want 1", postCalls.Load())
	}
	if logs.Load() != 1 {
		t.Fatalf("logs = %d, want 1", logs.Load())
	}
	mu.Lock()
	gotIDs := slices.Clone(lastEventIDs)
	mu.Unlock()
	if !slices.Equal(gotIDs, []string{"s-1", "s-2"}) {
		t.Fatalf("Last-Event-IDs = %v, want [s-1 s-2]", gotIDs)
	}
}

func TestStandaloneSSEReconnectBoundedAndMaxRetriesNegative(t *testing.T) {
	withFastReconnect(t)

	for _, tc := range []struct {
		name       string
		maxRetries int
		wantGets   int32
	}{
		{"negative_disables_retry", -1, 1},
		{"bounded_2", 2, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gets atomic.Int32
			var step atomic.Int32
			client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
				switch r.Method {
				case http.MethodGet:
					gets.Add(1)
					h := http.Header{"Content-Type": []string{"text/event-stream"}}
					return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(""))}, nil
				case http.MethodDelete:
					return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
				case http.MethodPost:
					if step.Add(1) == 1 {
						return jsonHTTPResponse(200, "b-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
					}
					return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
				}
				return nil, errors.New("unexpected")
			})}
			sess, err := Connect(context.Background(), Config{
				Endpoint:         "https://example.invalid/mcp",
				HTTPClient:       client,
				ClientInfo:       ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
				MaxStreamRetries: tc.maxRetries,
			})
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			defer sess.Close()
			select {
			case err := <-func() chan error {
				ch := make(chan error, 1)
				go func() { ch <- sess.Wait() }()
				return ch
			}():
				if err == nil || !strings.Contains(err.Error(), "exceeded") {
					t.Fatalf("Wait() = %v, want exceeded retries error", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Wait did not fail after retry limit")
			}
			if gets.Load() != tc.wantGets {
				t.Fatalf("GET attempts = %d, want %d", gets.Load(), tc.wantGets)
			}
		})
	}
}

func TestNonReplayOnUnknownDeliveryAndCancellation(t *testing.T) {
	var toolPosts atomic.Int32
	var step atomic.Int32
	var mode atomic.Int32

	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodDelete:
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			switch step.Add(1) {
			case 1:
				return jsonHTTPResponse(200, "nr-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			case 2:
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			default:
				toolPosts.Add(1)
				switch mode.Load() {
				case 0:
					return nil, io.ErrUnexpectedEOF
				case 1:
					return jsonHTTPResponse(http.StatusServiceUnavailable, "nr-1", "busy"), nil
				case 2:
					h := http.Header{"Content-Type": []string{"text/event-stream"}}
					return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(""))}, nil
				case 3:
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
			}
		}
		return nil, errors.New("unexpected")
	})}

	sess, err := Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()

	// Cancellation before POST sends zero requests.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sess.CallTool(canceledCtx, "say", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled CallTool err = %v, want context.Canceled", err)
	}
	if toolPosts.Load() != 0 {
		t.Fatalf("pre-canceled CallTool sent %d POSTs", toolPosts.Load())
	}

	// Unknown transport EOF: exactly 1 POST.
	mode.Store(0)
	if _, err := sess.CallTool(context.Background(), "say", nil); err == nil {
		t.Fatal("expected EOF error")
	}
	// Transient 503: HTTPError preserves status, session remains usable, exactly 1 POST.
	mode.Store(1)
	_, err = sess.CallTool(context.Background(), "say", nil)
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("got err=%v, want HTTPError 503", err)
	}
	// POST SSE EOF without event ID: no reconnect/replay, exactly 1 POST.
	mode.Store(2)
	if _, err := sess.CallTool(context.Background(), "say", nil); err == nil || !strings.Contains(err.Error(), "without response") {
		t.Fatalf("got err=%v, want without response", err)
	}
	// Cancel mid-flight: returns context.Canceled, exactly 1 POST.
	mode.Store(3)
	inFlightCtx, cancelInFlight := context.WithCancel(context.Background())
	go func() {
		time.Sleep(15 * time.Millisecond)
		cancelInFlight()
	}()
	if _, err := sess.CallTool(inFlightCtx, "say", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-flight cancel err = %v, want context.Canceled", err)
	}
	if toolPosts.Load() != 4 {
		t.Fatalf("total tool POSTs = %d, want 4 (no retries)", toolPosts.Load())
	}
}

func TestRPCErrorVsToolErrorAnd404SkipsDelete(t *testing.T) {
	var step atomic.Int32
	var deleted atomic.Int32
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodDelete:
			deleted.Add(1)
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			n := step.Add(1)
			switch n {
			case 1:
				return jsonHTTPResponse(200, "err-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			case 2:
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			case 3:
				return jsonHTTPResponse(200, "err-1", `{"jsonrpc":"2.0","id":2,"result":{"isError":true,"content":[{"type":"text","text":""},{"type":"text","text":"denied"}]}}`), nil
			case 4:
				return jsonHTTPResponse(200, "err-1", `{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"bad params","data":{"field":"x"}}}`), nil
			default:
				return jsonHTTPResponse(http.StatusNotFound, "err-1", "session not found"), nil
			}
		}
		return nil, errors.New("unexpected")
	})}
	sess, err := Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	res, err := sess.CallTool(context.Background(), "identity.challenge", nil)
	if err != nil || !res.IsError || !slices.Equal(res.Text, []string{"", "denied"}) {
		t.Fatalf("tool rejection: res=%+v err=%v", res, err)
	}
	_, err = sess.CallTool(context.Background(), "bad", nil)
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != -32602 || rpcErr.Message != "bad params" {
		t.Fatalf("rpc error: %v", err)
	}
	_, err = sess.CallTool(context.Background(), "after_expiry", nil)
	if !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("404 err = %v, want ErrSessionMissing", err)
	}
	_ = sess.Close()
	if deleted.Load() != 0 {
		t.Fatalf("DELETE sent after ErrSessionMissing: %d", deleted.Load())
	}
}

func TestShutdownDeadlineUnblocksWaitersAndBodyIgnoringCtx(t *testing.T) {
	var delBounded atomic.Bool
	var step atomic.Int32
	unblock := make(chan struct{})
	body := &blockingCloser{ch: unblock}
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: body}, nil
		case http.MethodDelete:
			deadline, ok := r.Context().Deadline()
			delBounded.Store(ok && time.Until(deadline) <= 5*time.Second)
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			if step.Add(1) == 1 {
				return jsonHTTPResponse(200, "sd-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			}
			return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
		}
		return nil, errors.New("unexpected")
	})}
	sess, err := Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sess.Wait()
		}()
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !delBounded.Load() {
		t.Fatal("DELETE did not have <=5s deadline")
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Waiters did not unblock on Close")
	}
	if !body.closed.Load() {
		t.Fatal("SSE body was not closed on shutdown")
	}
}

type blockingCloser struct {
	ch     chan struct{}
	once   sync.Once
	closed atomic.Bool
}

func (b *blockingCloser) Read([]byte) (int, error) {
	<-b.ch
	return 0, io.EOF
}

func (b *blockingCloser) Close() error {
	b.closed.Store(true)
	b.once.Do(func() { close(b.ch) })
	return nil
}

func TestPerCallConcurrencyAndMismatchingSessionID(t *testing.T) {
	var step atomic.Int32
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodDelete:
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			if step.Add(1) == 1 {
				return jsonHTTPResponse(200, "conc-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			}
			fields := decodeBodyMap(t, r)
			var method string
			_ = json.Unmarshal(fields["method"], &method)
			if method == "notifications/initialized" {
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			}
			var id int64
			_ = json.Unmarshal(fields["id"], &id)
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(fields["params"], &params)
			if params.Name == "hijack" {
				return jsonHTTPResponse(200, "conc-OTHER", fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, id)), nil
			}
			if params.Name == "delay" {
				time.Sleep(10 * time.Millisecond)
			}
			return jsonHTTPResponse(200, "conc-1", fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"structuredContent":{"id":%d,"name":%q}}}`, id, id, params.Name)), nil
		}
		return nil, errors.New("unexpected")
	})}
	sess, err := Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		name := fmt.Sprintf("tool-%d", i)
		if i%2 == 0 {
			name = "delay"
		}
		go func(tool string) {
			defer wg.Done()
			res, err := sess.CallTool(context.Background(), tool, nil)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Contains(res.StructuredContent, []byte(`"name":"`+tool+`"`)) {
				errs <- fmt.Errorf("cross-talk: got %s want tool %s", string(res.StructuredContent), tool)
			}
		}(name)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if _, err := sess.CallTool(context.Background(), "hijack", nil); err == nil || !strings.Contains(err.Error(), "mismatching session IDs") {
		t.Fatalf("got err=%v, want mismatching session IDs", err)
	}
}

func TestKeepAliveFailureClosesSession(t *testing.T) {
	var pings atomic.Int32
	var step atomic.Int32
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodDelete:
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			if step.Add(1) == 1 {
				return jsonHTTPResponse(200, "ka-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			}
			fields := decodeBodyMap(t, r)
			var method string
			_ = json.Unmarshal(fields["method"], &method)
			if method == "notifications/initialized" {
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			}
			if method == "ping" {
				if pings.Add(1) == 1 {
					return jsonHTTPResponse(200, "ka-1", fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, string(fields["id"]))), nil
				}
				return nil, errors.New("ping failed")
			}
		}
		return nil, errors.New("unexpected")
	})}
	sess, err := Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
		KeepAlive:  20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "ping failed") {
			t.Fatalf("Wait() = %v, want ping failed", err)
		}
	case <-time.After(2 * time.Second):
		_ = sess.Close()
		t.Fatal("keepalive failure did not terminate session")
	}
}

func TestGetNonSSEContentTypeClosedCleanly(t *testing.T) {
	var bodyClosed atomic.Bool
	var step atomic.Int32
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       &flagCloser{Reader: strings.NewReader("ok"), closed: &bodyClosed},
			}, nil
		case http.MethodDelete:
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		case http.MethodPost:
			if step.Add(1) == 1 {
				return jsonHTTPResponse(200, "ct-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
			}
			return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
		}
		return nil, errors.New("unexpected")
	})}
	sess, err := Connect(context.Background(), Config{
		Endpoint:   "https://example.invalid/mcp",
		HTTPClient: client,
		ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if !bodyClosed.Load() {
		t.Fatal("non-SSE GET body was not closed")
	}
}

type flagCloser struct {
	io.Reader
	closed *atomic.Bool
}

func (f *flagCloser) Close() error {
	f.closed.Store(true)
	return nil
}

func TestConnectCanceledDuringStalledGETAndSSESurvivesPostConnectCancel(t *testing.T) {
	t.Run("stalled_get_canceled", func(t *testing.T) {
		getStarted := make(chan struct{}, 1)
		getCanceled := make(chan struct{}, 1)
		var getCount, deleteCount atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				w.Header().Set(sessionIDHeader, "stalled-1")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
			case http.MethodGet:
				getCount.Add(1)
				select {
				case getStarted <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				select {
				case getCanceled <- struct{}{}:
				default:
				}
			case http.MethodDelete:
				deleteCount.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type res struct {
			sess *Session
			err  error
		}
		done := make(chan res, 1)
		go func() {
			s, err := Connect(ctx, Config{
				Endpoint:   srv.URL + "/mcp",
				HTTPClient: &http.Client{}, // Timeout == 0 (no client timeout)
				ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
			})
			done <- res{s, err}
		}()

		select {
		case <-getStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("initial GET never started")
		}
		cancel()

		select {
		case r := <-done:
			if r.sess != nil {
				_ = r.sess.Close()
				t.Fatal("expected nil session on canceled Connect")
			}
			if !errors.Is(r.err, context.Canceled) {
				t.Fatalf("Connect err = %v, want context.Canceled", r.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Connect did not unblock when ctx was canceled during stalled GET")
		}
		select {
		case <-getCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("server did not observe canceled GET")
		}
		if getCount.Load() != 1 {
			t.Fatalf("GET count = %d, want 1", getCount.Load())
		}
		if deleteCount.Load() != 1 {
			t.Fatalf("DELETE count = %d, want 1", deleteCount.Load())
		}
	})

	t.Run("stalled_get_deadline_exceeded", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				w.Header().Set(sessionIDHeader, "stalled-2")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
			case http.MethodGet:
				<-r.Context().Done()
			case http.MethodDelete:
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()

		sess, err := Connect(ctx, Config{
			Endpoint:   srv.URL + "/mcp",
			HTTPClient: &http.Client{},
			ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
		})
		if sess != nil {
			_ = sess.Close()
			t.Fatal("expected nil session on deadline exceeded")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Connect err = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("established_sse_survives_caller_cancel", func(t *testing.T) {
		sendEvent := make(chan struct{})
		releaseSSE := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				fields := decodeBodyMap(t, r)
				var method string
				_ = json.Unmarshal(fields["method"], &method)
				switch method {
				case "initialize":
					w.Header().Set(sessionIDHeader, "survive-1")
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
				case "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
				case "ping":
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, string(fields["id"]))
				}
			case http.MethodGet:
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				fl, ok := w.(http.Flusher)
				if ok {
					fl.Flush()
				}
				select {
				case <-sendEvent:
					_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"logger\":\"comlink.events\",\"level\":\"info\",\"data\":{\"alive\":true}}}\n\n")
					if ok {
						fl.Flush()
					}
				case <-r.Context().Done():
					return
				}
				select {
				case <-releaseSSE:
				case <-r.Context().Done():
				}
			case http.MethodDelete:
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer func() {
			close(releaseSSE)
			srv.Close()
		}()

		gotLog := make(chan LoggingMessage, 1)
		connectCtx, cancelConnect := context.WithCancel(context.Background())
		sess, err := Connect(connectCtx, Config{
			Endpoint:   srv.URL + "/mcp",
			HTTPClient: &http.Client{},
			ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
			OnLog: func(_ context.Context, msg LoggingMessage) {
				gotLog <- msg
			},
		})
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		defer sess.Close()

		// Cancel Connect's context after Connect returned successfully.
		cancelConnect()
		// Trigger an SSE event after cancellation and verify delivery + live Ping.
		close(sendEvent)

		select {
		case msg := <-gotLog:
			if msg.Logger != "comlink.events" || string(msg.Data) != `{"alive":true}` {
				t.Fatalf("unexpected log msg: %+v", msg)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("established SSE stream did not survive Connect context cancellation")
		}
		if err := sess.Ping(context.Background()); err != nil {
			t.Fatalf("Ping after Connect context cancel: %v", err)
		}
		waitCh := make(chan error, 1)
		go func() { waitCh <- sess.Wait() }()
		select {
		case err := <-waitCh:
			t.Fatalf("session terminated unexpectedly after Connect context cancel: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		_ = sess.Close()
	})
}

func TestPOSTRedirect307And308NeverReplay(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			var toolPosts, redirectedHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/mcp-redirected" {
					redirectedHits.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"replayed":true}}}`)
					return
				}
				switch r.Method {
				case http.MethodGet:
					w.WriteHeader(http.StatusMethodNotAllowed)
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				case http.MethodPost:
					fields := decodeBodyMap(t, r)
					var method string
					_ = json.Unmarshal(fields["method"], &method)
					switch method {
					case "initialize":
						w.Header().Set(sessionIDHeader, "redir-1")
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
					case "notifications/initialized":
						w.WriteHeader(http.StatusAccepted)
					case "tools/call":
						toolPosts.Add(1)
						w.Header().Set("Location", "/mcp-redirected")
						w.WriteHeader(status)
					}
				}
			}))
			defer srv.Close()

			// Default http.Client (CheckRedirect == nil) would follow 307/308 if GetBody were set.
			sess, err := Connect(context.Background(), Config{
				Endpoint:   srv.URL + "/mcp",
				HTTPClient: &http.Client{},
				ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
			})
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			defer sess.Close()

			_, err = sess.CallTool(context.Background(), "say", map[string]any{"msg": "once"})
			var httpErr *HTTPError
			if !errors.As(err, &httpErr) || httpErr.StatusCode != status {
				t.Fatalf("CallTool err = %v, want HTTPError %d", err, status)
			}
			if toolPosts.Load() != 1 {
				t.Fatalf("tools/call POST count = %d, want 1", toolPosts.Load())
			}
			if redirectedHits.Load() != 0 {
				t.Fatalf("redirect target received %d requests, want 0", redirectedHits.Load())
			}
		})
	}
}

func TestTerminalOutcomeOnceWithGatedInFlightKeepalivePing(t *testing.T) {
	t.Run("close_stays_nil_before_and_after_releasing_ping", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			pingErr error
		}{
			{"canceled_error", context.Canceled},
			{"transport_error", errors.New("late ping transport error")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pingStarted := make(chan struct{}, 1)
				pingCtxErr := make(chan error, 1)
				releasePing := make(chan struct{})
				pingReturned := make(chan struct{}, 1)
				var deleteCount atomic.Int32
				var step atomic.Int32

				client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
					switch r.Method {
					case http.MethodGet:
						return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
					case http.MethodDelete:
						deleteCount.Add(1)
						return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
					case http.MethodPost:
						if step.Add(1) == 1 {
							return jsonHTTPResponse(200, "ka-gate-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
						}
						fields := decodeBodyMap(t, r)
						var method string
						_ = json.Unmarshal(fields["method"], &method)
						if method == "notifications/initialized" {
							return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
						}
						if method == "ping" {
							select {
							case pingStarted <- struct{}{}:
							default:
							}
							<-r.Context().Done()
							select {
							case pingCtxErr <- r.Context().Err():
							default:
							}
							<-releasePing
							defer func() {
								select {
								case pingReturned <- struct{}{}:
								default:
								}
							}()
							return nil, tc.pingErr
						}
					}
					return nil, errors.New("unexpected")
				})}

				sess, err := Connect(context.Background(), Config{
					Endpoint:   "https://example.invalid/mcp",
					HTTPClient: client,
					ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
					KeepAlive:  500 * time.Millisecond,
				})
				if err != nil {
					t.Fatalf("Connect: %v", err)
				}

				select {
				case <-pingStarted:
				case <-time.After(3 * time.Second):
					close(releasePing)
					t.Fatal("keepalive ping did not start")
				}

				if err := sess.Close(); err != nil {
					close(releasePing)
					t.Fatalf("Close: %v", err)
				}
				select {
				case cerr := <-pingCtxErr:
					if !errors.Is(cerr, context.Canceled) {
						close(releasePing)
						t.Fatalf("ping ctx err = %v, want context.Canceled", cerr)
					}
				case <-time.After(2 * time.Second):
					close(releasePing)
					t.Fatal("in-flight keepalive ping was not canceled by Close")
				}
				if err := sess.Wait(); err != nil {
					close(releasePing)
					t.Fatalf("Wait before releasing ping = %v, want nil", err)
				}

				close(releasePing)
				select {
				case <-pingReturned:
				case <-time.After(2 * time.Second):
					t.Fatal("ping RoundTrip did not return after release")
				}
				// Allow the keepalive goroutine to process the released ping error,
				// and also exercise a direct late fail() call.
				time.Sleep(25 * time.Millisecond)
				sess.fail(errors.New("late direct failure"))

				if err := sess.Wait(); err != nil {
					t.Fatalf("Wait after releasing ping = %v, want nil", err)
				}
				if err := sess.Close(); err != nil {
					t.Fatalf("second Close: %v", err)
				}
				if deleteCount.Load() != 1 {
					t.Fatalf("DELETE count = %d, want 1", deleteCount.Load())
				}
			})
		}
	})

	t.Run("real_first_failure_remains_sticky", func(t *testing.T) {
		t.Parallel()
		pingStarted := make(chan struct{}, 1)
		pingCtxErr := make(chan error, 1)
		releasePing := make(chan struct{})
		pingReturned := make(chan struct{}, 1)
		var step atomic.Int32

		client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodGet:
				return &http.Response{StatusCode: http.StatusMethodNotAllowed, Header: http.Header{}, Body: http.NoBody}, nil
			case http.MethodDelete:
				return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
			case http.MethodPost:
				if step.Add(1) == 1 {
					return jsonHTTPResponse(200, "ka-sticky-1", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
				}
				fields := decodeBodyMap(t, r)
				var method string
				_ = json.Unmarshal(fields["method"], &method)
				if method == "notifications/initialized" {
					return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
				}
				if method == "ping" {
					select {
					case pingStarted <- struct{}{}:
					default:
					}
					<-r.Context().Done()
					select {
					case pingCtxErr <- r.Context().Err():
					default:
					}
					<-releasePing
					defer func() {
						select {
						case pingReturned <- struct{}{}:
						default:
						}
					}()
					return nil, context.Canceled
				}
			}
			return nil, errors.New("unexpected")
		})}

		sess, err := Connect(context.Background(), Config{
			Endpoint:   "https://example.invalid/mcp",
			HTTPClient: client,
			ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
			KeepAlive:  500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}

		select {
		case <-pingStarted:
		case <-time.After(3 * time.Second):
			close(releasePing)
			t.Fatal("keepalive ping did not start")
		}

		firstErr := errors.New("first real failure")
		sess.fail(firstErr)
		select {
		case cerr := <-pingCtxErr:
			if !errors.Is(cerr, context.Canceled) {
				close(releasePing)
				t.Fatalf("ping ctx err = %v, want context.Canceled", cerr)
			}
		case <-time.After(2 * time.Second):
			close(releasePing)
			t.Fatal("in-flight keepalive ping was not canceled by fail")
		}
		if err := sess.Close(); err != nil {
			close(releasePing)
			t.Fatalf("Close after fail: %v", err)
		}
		if got := sess.Wait(); !errors.Is(got, firstErr) {
			close(releasePing)
			t.Fatalf("Wait before release = %v, want %v", got, firstErr)
		}

		close(releasePing)
		select {
		case <-pingReturned:
		case <-time.After(2 * time.Second):
			t.Fatal("ping RoundTrip did not return after release")
		}
		time.Sleep(25 * time.Millisecond)
		sess.fail(errors.New("second failure"))

		if got := sess.Wait(); !errors.Is(got, firstErr) {
			t.Fatalf("Wait after release = %v, want %v", got, firstErr)
		}
	})
}

func TestStandaloneSSEInitial4xxAndReconnect404(t *testing.T) {
	t.Run("initial_4xx_sse_treated_as_unsupported", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			status      int
			contentType string
		}{
			{"404_sse", http.StatusNotFound, "text/event-stream"},
			{"403_sse", http.StatusForbidden, "text/event-stream"},
			{"400_sse", http.StatusBadRequest, "text/event-stream"},
			{"404_sse_charset", http.StatusNotFound, "text/event-stream; charset=utf-8"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wantSID := "sid-" + tc.name
				var bodyClosed atomic.Bool
				var getCount, pingCount, deleteCount atomic.Int32
				var deleteSID atomic.Value

				client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
					switch r.Method {
					case http.MethodGet:
						getCount.Add(1)
						return &http.Response{
							StatusCode: tc.status,
							Header:     http.Header{"Content-Type": []string{tc.contentType}},
							Body:       &flagCloser{Reader: strings.NewReader("unsupported"), closed: &bodyClosed},
						}, nil
					case http.MethodDelete:
						deleteCount.Add(1)
						deleteSID.Store(r.Header.Get(sessionIDHeader))
						return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
					case http.MethodPost:
						fields := decodeBodyMap(t, r)
						var method string
						_ = json.Unmarshal(fields["method"], &method)
						switch method {
						case "initialize":
							return jsonHTTPResponse(http.StatusOK, wantSID, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
						case "notifications/initialized":
							return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
						case "ping":
							pingCount.Add(1)
							return jsonHTTPResponse(http.StatusOK, "", fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{}}`, string(fields["id"]))), nil
						}
					}
					return nil, fmt.Errorf("unexpected %s", r.Method)
				})}

				sess, err := Connect(context.Background(), Config{
					Endpoint:   "https://example.invalid/mcp",
					HTTPClient: client,
					ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
				})
				if err != nil {
					t.Fatalf("Connect(%d, %q) = %v, want nil", tc.status, tc.contentType, err)
				}
				if !bodyClosed.Load() {
					t.Fatal("initial standalone SSE 4xx response body was not closed")
				}
				if err := sess.Ping(context.Background()); err != nil {
					_ = sess.Close()
					t.Fatalf("Ping after standalone SSE %d = %v, want nil", tc.status, err)
				}
				if pingCount.Load() != 1 {
					t.Fatalf("ping POST count = %d, want 1", pingCount.Load())
				}
				if err := sess.Close(); err != nil {
					t.Fatalf("Close = %v, want nil", err)
				}
				if err := sess.Wait(); err != nil {
					t.Fatalf("Wait = %v, want nil", err)
				}
				if getCount.Load() != 1 {
					t.Fatalf("GET count = %d, want 1", getCount.Load())
				}
				if deleteCount.Load() != 1 {
					t.Fatalf("DELETE count = %d, want 1", deleteCount.Load())
				}
				if got, _ := deleteSID.Load().(string); got != wantSID {
					t.Fatalf("DELETE session ID = %q, want %q", got, wantSID)
				}
			})
		}
	})

	t.Run("initial_500_sse_fails_connect", func(t *testing.T) {
		var bodyClosed atomic.Bool
		var getCount, deleteCount atomic.Int32

		client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodGet:
				getCount.Add(1)
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       &flagCloser{Reader: strings.NewReader("boom"), closed: &bodyClosed},
				}, nil
			case http.MethodDelete:
				deleteCount.Add(1)
				return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
			case http.MethodPost:
				fields := decodeBodyMap(t, r)
				var method string
				_ = json.Unmarshal(fields["method"], &method)
				if method == "initialize" {
					return jsonHTTPResponse(http.StatusOK, "sid-500", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
				}
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			}
			return nil, fmt.Errorf("unexpected %s", r.Method)
		})}

		sess, err := Connect(context.Background(), Config{
			Endpoint:   "https://example.invalid/mcp",
			HTTPClient: client,
			ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
		})
		if err == nil {
			_ = sess.Close()
			t.Fatal("Connect(500, text/event-stream) succeeded, want error")
		}
		if sess != nil {
			t.Fatal("Connect returned non-nil session on error")
		}
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusInternalServerError {
			t.Fatalf("Connect err = %v, want HTTPError 500", err)
		}
		if errors.Is(err, ErrSessionMissing) {
			t.Fatalf("Connect err = %v, must not wrap ErrSessionMissing", err)
		}
		if !bodyClosed.Load() {
			t.Fatal("initial standalone SSE 500 response body was not closed")
		}
		if getCount.Load() != 1 {
			t.Fatalf("GET count = %d, want 1", getCount.Load())
		}
		if deleteCount.Load() != 1 {
			t.Fatalf("DELETE count = %d, want 1", deleteCount.Load())
		}
	})

	t.Run("reconnect_404_sse_fails_with_session_missing_and_skips_delete", func(t *testing.T) {
		withFastReconnect(t)

		pr, pw := io.Pipe()
		dropStream := make(chan struct{})
		var dropOnce sync.Once
		closeDrop := func() { dropOnce.Do(func() { close(dropStream) }) }
		t.Cleanup(func() {
			closeDrop()
			_ = pw.Close()
			_ = pr.Close()
		})

		logCh := make(chan struct{}, 1)
		lastEventIDCh := make(chan string, 1)
		var reconnectBodyClosed atomic.Bool
		var getCount, deleteCount atomic.Int32

		client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodGet:
				switch getCount.Add(1) {
				case 1:
					go func() {
						_, _ = io.WriteString(pw, "id: ev-1\nretry: 5\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\",\"data\":\"ready\"}}\n\n")
						<-dropStream
						_ = pw.Close()
					}()
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
						Body:       pr,
					}, nil
				case 2:
					select {
					case lastEventIDCh <- r.Header.Get(lastEventIDHeader):
					default:
					}
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
						Body:       &flagCloser{Reader: strings.NewReader("gone"), closed: &reconnectBodyClosed},
					}, nil
				default:
					return nil, errors.New("unexpected extra GET")
				}
			case http.MethodDelete:
				deleteCount.Add(1)
				return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
			case http.MethodPost:
				fields := decodeBodyMap(t, r)
				var method string
				_ = json.Unmarshal(fields["method"], &method)
				if method == "initialize" {
					return jsonHTTPResponse(http.StatusOK, "sid-reconn", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`), nil
				}
				return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}, nil
			}
			return nil, fmt.Errorf("unexpected %s", r.Method)
		})}

		sess, err := Connect(context.Background(), Config{
			Endpoint:   "https://example.invalid/mcp",
			HTTPClient: client,
			ClientInfo: ClientInfo{Name: "comlink-handset", Version: "0.1.0"},
			OnLog: func(context.Context, LoggingMessage) {
				select {
				case logCh <- struct{}{}:
				default:
				}
			},
		})
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}

		select {
		case <-logCh:
		case <-time.After(2 * time.Second):
			_ = sess.Close()
			t.Fatal("initial standalone SSE event was not delivered")
		}
		closeDrop()

		waitCh := make(chan error, 1)
		go func() { waitCh <- sess.Wait() }()
		var waitErr error
		select {
		case waitErr = <-waitCh:
		case <-time.After(3 * time.Second):
			_ = sess.Close()
			t.Fatal("Wait did not return after reconnect 404")
		}
		if !errors.Is(waitErr, ErrSessionMissing) {
			t.Fatalf("Wait() = %v, want ErrSessionMissing", waitErr)
		}
		var httpErr *HTTPError
		if !errors.As(waitErr, &httpErr) || httpErr.StatusCode != http.StatusNotFound {
			t.Fatalf("Wait() = %v, want HTTPError 404", waitErr)
		}
		if !reconnectBodyClosed.Load() {
			t.Fatal("reconnect 404 SSE response body was not closed")
		}
		select {
		case gotID := <-lastEventIDCh:
			if gotID != "ev-1" {
				t.Fatalf("reconnect Last-Event-ID = %q, want %q", gotID, "ev-1")
			}
		case <-time.After(time.Second):
			t.Fatal("missing reconnect Last-Event-ID")
		}
		if err := sess.Close(); err != nil {
			t.Fatalf("Close after reconnect 404 = %v, want nil", err)
		}
		if deleteCount.Load() != 0 {
			t.Fatalf("DELETE count after reconnect 404 = %d, want 0", deleteCount.Load())
		}
		if getCount.Load() != 2 {
			t.Fatalf("GET count = %d, want 2", getCount.Load())
		}
	})
}
