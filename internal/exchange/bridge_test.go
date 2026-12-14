package exchange

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBridgeDuplicateReadyDoesNotDeadlockAndArgsNotMutated(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-switch.sh")
	body := `#!/bin/sh
printf '{"ready":true}\n'
printf '{"ready":true}\n'
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  printf '{"id":%s,"result":{"ok":true}}\n' "$id"
done
`
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	b, err := Start(ctx, script, "unused", func(string, json.RawMessage) {})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	req := map[string]any{"op": "ping"}
	res, err := b.Call(ctx, req)
	if err != nil {
		t.Fatalf("Call after duplicate ready failed (deadlock regression): %v", err)
	}
	if _, mutated := req["id"]; mutated {
		t.Fatal("Bridge.Call mutated caller args map in place")
	}
	if string(res) != `{"ok":true}` {
		t.Fatalf("result = %s, want {\"ok\":true}", res)
	}

	b.Close()
	select {
	case <-b.Done():
	default:
		t.Fatal("Bridge.Close returned before child reader finished")
	}
}
