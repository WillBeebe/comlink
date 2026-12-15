package handsetmcp

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/handset"
	"github.com/WillBeebe/comlink/internal/handsettest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type recordingToolPack struct {
	registered atomic.Int32
	connected  atomic.Int32
	closed     atomic.Int32
	connectErr atomic.Pointer[error]
}

func (p *recordingToolPack) RegisterTools(server *mcp.Server, _ func() (*handset.Phone, error)) {
	p.registered.Add(1)
	mcp.AddTool(server, &mcp.Tool{Name: "custom_ping", Description: "test tool"}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return nil, map[string]any{"pong": true}, nil
	})
}

func (p *recordingToolPack) OnConnect(_ context.Context, _ *handset.Phone, _ handset.Config, _ string) error {
	p.connected.Add(1)
	if ep := p.connectErr.Load(); ep != nil {
		return *ep
	}
	return nil
}

func (p *recordingToolPack) OnClose() error {
	p.closed.Add(1)
	return nil
}

func TestBareHandsetToolsAndToolPackLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dir := t.TempDir()
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}

	// Bare handset without ToolPacks exposes only the 12 core handset + contact tools.
	ct, st := mcp.NewInMemoryTransports()
	bareDone := make(chan error, 1)
	go func() {
		bareDone <- ServeTransportWithOptions(ctx, handset.Config{}, "https://example.invalid/mcp", "tok", "", st, ServeOptions{}, profilePath)
	}()
	c := mcp.NewClient(&mcp.Implementation{Name: "bare", Version: "1"}, &mcp.ClientOptions{Capabilities: handset.RuntimeCapabilities()})
	cs, err := c.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = cs.Close()
	<-bareDone
	got := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		got = append(got, tool.Name)
	}
	sort.Strings(got)
	want := []string{
		"answer", "contacts_list", "contacts_remove", "contacts_save",
		"dial", "hangup", "my_number", "register", "reject", "say",
		"update_profile", "whois",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("bare tools mismatch:\n got: %v\nwant: %v", got, want)
	}

	// ToolPack lifecycle: RegisterTools -> OnConnect on register (and error fails register) -> OnClose on exit.
	cfg, roots := mintTestConfig(t, "a")
	ex := handsettest.NewMockExchange(roots)
	httpSrv := httptest.NewServer(ex.Handler())
	defer httpSrv.Close()
	defer httpSrv.CloseClientConnections()

	pack := &recordingToolPack{}
	boom := errors.New("pack init failed")
	pack.connectErr.Store(&boom)

	ct2, st2 := mcp.NewInMemoryTransports()
	packDone := make(chan error, 1)
	go func() {
		packDone <- ServeTransportWithOptions(ctx, cfg, httpSrv.URL+"/mcp", "tok", "", st2, ServeOptions{Packs: []ToolPack{pack}}, profilePath)
	}()
	evCh := make(chan handset.LiveEvent, 16)
	c2 := mcp.NewClient(&mcp.Implementation{Name: "pack", Version: "1"}, &mcp.ClientOptions{Capabilities: handset.RuntimeCapabilities()})
	cs2, err := c2.Connect(ctx, NewLiveTestTransportForTest(ct2, evCh), nil)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := cs2.ListTools(ctx, nil)
	if err != nil || len(res2.Tools) != 13 || pack.registered.Load() != 1 {
		t.Fatalf("pack ListTools len=%d err=%v registered=%d", len(res2.Tools), err, pack.registered.Load())
	}
	regFail, err := cs2.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
	if err != nil || !regFail.IsError || pack.connected.Load() != 1 {
		t.Fatalf("expected OnConnect failure to fail register: res=%+v err=%v connected=%d", regFail, err, pack.connected.Load())
	}
	pack.connectErr.Store(nil)
	regOK, err := cs2.CallTool(ctx, &mcp.CallToolParams{Name: "register", Arguments: map[string]any{}})
	if err != nil || regOK.IsError || pack.connected.Load() != 2 {
		t.Fatalf("expected second register to succeed: res=%+v err=%v connected=%d", regOK, err, pack.connected.Load())
	}
	_ = cs2.Close()
	<-packDone
	if pack.closed.Load() != 1 {
		t.Fatalf("expected OnClose called once on exit, got %d", pack.closed.Load())
	}
}
