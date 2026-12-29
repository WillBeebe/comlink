package endpoint

import (
	"testing"
	"time"
)

func TestNewHandsetHTTPTransportScaling(t *testing.T) {
	cases := []struct {
		name            string
		maxCalls        int
		wantIdlePerHost int
		wantMinMaxIdle  int
	}{
		{name: "single_call_floor", maxCalls: 1, wantIdlePerHost: 32, wantMinMaxIdle: 64},
		{name: "medium_pool", maxCalls: 32, wantIdlePerHost: 64, wantMinMaxIdle: 128},
		{name: "max_calls_128", maxCalls: 128, wantIdlePerHost: 256, wantMinMaxIdle: 512},
		{name: "clamped_upper", maxCalls: 512, wantIdlePerHost: 256, wantMinMaxIdle: 512},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := newHandsetHTTPTransport(tc.maxCalls)
			if tr.MaxIdleConnsPerHost != tc.wantIdlePerHost {
				t.Fatalf("MaxIdleConnsPerHost = %d, want %d", tr.MaxIdleConnsPerHost, tc.wantIdlePerHost)
			}
			if tr.MaxIdleConns < tc.wantMinMaxIdle {
				t.Fatalf("MaxIdleConns = %d, want >= %d", tr.MaxIdleConns, tc.wantMinMaxIdle)
			}
			if tr.IdleConnTimeout != 90*time.Second {
				t.Fatalf("IdleConnTimeout = %v, want 90s", tr.IdleConnTimeout)
			}
		})
	}
}
