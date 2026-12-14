package exchange

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/comlink/internal/ownership"
)

func TestPublicOwnershipRefusesUntilActivated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ownership")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fences, err := ownership.Open(dir, 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer fences.Close()
	g := &Gateway{}
	g.BindOwnership(fences, "public", "mother00")
	if _, err = g.withOwner(context.Background(), func(context.Context) (json.RawMessage, error) { return json.RawMessage(`{}`), nil }); !errors.Is(err, ownership.ErrFenced) {
		t.Fatalf("inactive owner admitted a packet: %v", err)
	}
	if err = fences.Activate(context.Background(), ownership.Route{Partition: "public", Owner: "mother00", Epoch: 1}, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	raw, err := g.withOwner(context.Background(), func(context.Context) (json.RawMessage, error) { return json.RawMessage(`{"ok":true}`), nil })
	if err != nil || string(raw) != `{"ok":true}` {
		t.Fatalf("active owner refused: %s %v", raw, err)
	}
	fences.Close()
	reopened, err := ownership.Open(dir, 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	g.BindOwnership(reopened, "public", "mother00")
	if _, err = g.withOwner(context.Background(), func(context.Context) (json.RawMessage, error) { return nil, nil }); !errors.Is(err, ownership.ErrFenced) {
		t.Fatal("restart reactivated the previous epoch")
	}
}
